// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeDisplayFencePll.h"

namespace dodge_display27 {

namespace {
using Timer = DodgeDisplayFencePll::Timer;
using Clock = DodgeDisplayFencePll::Clock;
constexpr int kNoSlot = DodgeDpuScanout::kNoSlot;
constexpr uint64_t kFencePollNs = 200000, kIrqSafetyPollNs = 2000000;
constexpr uint64_t kLatchTimeoutNs = 100000000, kPresentHorizonNs = 1000000000;
constexpr uint64_t kPeriodToleranceNs = 250000;
constexpr uint64_t kFenceTimeoutNs = 5000000000; // 24A446 family swap-wait bound.

uint64_t add(uint64_t a, uint64_t b)
{
    return a > UINT64_MAX - b ? UINT64_MAX : a + b;
}

uint64_t elapsed(uint64_t now, uint64_t then)
{
    return now >= then ? now - then : 0;
}

class Guard {
public:
    explicit Guard(const DodgeDisplayFencePll::Lock &lock) : lock_(lock) { lock_.acquire(lock_.context); }
    ~Guard() { lock_.release(lock_.context); }
    Guard(const Guard &) = delete;
    Guard &operator=(const Guard &) = delete;
private:
    const DodgeDisplayFencePll::Lock &lock_;
};
}

DodgeLatchPll::Plan DodgeLatchPll::arm(uint64_t now, bool initial) const
{
    if (initial && anchor_ && now >= anchor_ && now - anchor_ <= 16 * period_) {
        const uint64_t remaining = period_ - (now - anchor_) % period_;
        if (remaining > kLeadNs + kPollNs && remaining < period_)
            return {add(now, remaining - kLeadNs), true};
    }
    return {add(now, kPollNs), false};
}

void DodgeLatchPll::confirmed(uint64_t edge, bool coarseOvershoot)
{
    if (coarseOvershoot) {
        reset();
        return;
    }
    if (!edge || edge <= anchor_)
        return;
    if (anchor_ && edge - anchor_ <= 16 * period_) {
        const uint64_t delta = edge - anchor_;
        const uint64_t frames = (delta + period_ / 2) / period_;
        if (frames) {
            const uint64_t measured = delta / frames;
            if (measured >= kPeriodNs - kPeriodToleranceNs && measured <= kPeriodNs + kPeriodToleranceNs)
                period_ = (7 * period_ + measured + 4) / 8;
        }
    }
    anchor_ = edge;
}

void DodgeLatchPll::reset()
{
    anchor_ = 0;
    period_ = kPeriodNs;
}

bool DodgeDisplayFencePll::validHooks() const
{
    const Lock &gate = hooks_.gate, &snapshot = hooks_.gSnapshotLock;
    return gate.acquire && gate.release && snapshot.acquire && snapshot.release &&
           (gate.context != snapshot.context || gate.acquire != snapshot.acquire) &&
           hooks_.clock && hooks_.retain && hooks_.release && hooks_.captureFence && hooks_.queryFence &&
           (!hooks_.watchFence || hooks_.unwatchFence) && hooks_.schedule && hooks_.retire &&
           hooks_.returnScanout && hooks_.vsync;
}

bool DodgeDisplayFencePll::start(const DodgeAa569Panel::Mode &mode, unsigned buffers)
{
    if (!validHooks() || !DodgeAa569Panel::supports(mode) || (buffers != 2 && buffers != 3))
        return false;
    Guard snapshotLock(hooks_.gSnapshotLock);
    Guard gate(hooks_.gate);
    if (running_ || stopping_)
        return running_ && !stopping_ && capacity_ == buffers - 1;
    if (!panel_.powerOn(mode))
        return false;
    if (!scanout_.start()) {
        panel_.powerOff();
        return false;
    }
    capacity_ = buffers - 1;
    lastTe_ = scanout_.sampleEdges().teNs;
    pll_.reset();
    running_ = true;
    return true;
}

void DodgeDisplayFencePll::schedule(Timer timer, uint64_t deadline)
{
    uint64_t &current = timers_[static_cast<unsigned>(timer)];
    if (current == deadline)
        return;
    current = deadline;
    hooks_.schedule(hooks_.context, timer, deadline);
}

bool DodgeDisplayFencePll::stop(bool sleep)
{
    if (!validHooks())
        return false;
    Guard snapshotLock(hooks_.gSnapshotLock);
    Guard gate(hooks_.gate);
    if (running_) {
        stopping_ = true;
        schedule(Timer::Fence, 0);
        schedule(Timer::Latch, 0);
        schedule(Timer::Present, 0);
        for (unsigned i = 0; i < count_; ++i)
            disarm(queued_[i]);
        if (!scanout_.stop()) {
            panel_.blank(false);
            return false;
        }
        const Clock now = hooks_.clock(hooks_.context);
        if (armed_.request.cookie)
            drop(armed_, Result::Cancelled, now);
        while (count_) {
            Job job = takeHead();
            drop(job, Result::Cancelled, now);
        }
        if (front_.surface.allocation) {
            hooks_.returnScanout(hooks_.context, front_.surface.allocation);
            releaseFront(front_);
            front_ = {};
        }
        running_ = stopping_ = coarse_ = false;
        armedAt_ = lastTe_ = 0;
        pll_.reset();
    }
    if (sleep)
        return panel_.state() == DodgeAa569Panel::State::Off || panel_.blank(true);
    return panel_.powerOff();
}

bool DodgeDisplayFencePll::setBrightness(uint32_t level, DodgeAa569Panel::BrightnessBits bits)
{
    if (!validHooks())
        return false;
    Guard gate(hooks_.gate);
    return !stopping_ && panel_.setBrightness(level, bits);
}

bool DodgeDisplayFencePll::owned(uint64_t allocation) const
{
    if (front_.surface.allocation == allocation || armed_.request.surface.allocation == allocation ||
        deferred_.previous.surface.allocation == allocation)
        return true;
    for (unsigned i = 0; i < count_; ++i) {
        if (queued_[i].request.surface.allocation == allocation)
            return true;
    }
    return false;
}

DodgeDisplayFencePll::Submit DodgeDisplayFencePll::submit(const Request &request)
{
    if (!validHooks())
        return Submit::Offline;
    Guard gate(hooks_.gate);
    if (!running_ || stopping_ || panel_.state() == DodgeAa569Panel::State::Fault)
        return Submit::Offline;
    const uint64_t allocation = request.surface.allocation;
    if (!request.cookie || (allocation && !scanout_.supports(request.surface)))
        return Submit::Invalid;
    if (blocked(allocation))
        return Submit::Quarantined;
    if (count_ + (armed_.request.cookie != 0) >= capacity_ ||
        (allocation && owned(allocation)) || armed_.request.cookie == request.cookie ||
        deferred_.completion.cookie == request.cookie)
        return Submit::Busy;
    for (unsigned i = 0; i < count_; ++i) {
        if (queued_[i].request.cookie == request.cookie)
            return Submit::Busy;
    }
    if (allocation && !hooks_.retain(hooks_.context, allocation))
        return Submit::Invalid;
    const Clock now = hooks_.clock(hooks_.context);
    queued_[count_++] = {request, {}, kNoSlot, now.absoluteNs, false, false, !allocation};
    pump(now, false);
    return Submit::Accepted;
}

void DodgeDisplayFencePll::service()
{
    if (!validHooks())
        return;
    Guard gate(hooks_.gate);
    if (running_ && !stopping_)
        pump(hooks_.clock(hooks_.context), false);
}

void DodgeDisplayFencePll::expired(Timer timer)
{
    if (!validHooks() || static_cast<unsigned>(timer) >= 3)
        return;
    Guard gate(hooks_.gate);
    const Clock now = hooks_.clock(hooks_.context);
    const uint64_t deadline = timers_[static_cast<unsigned>(timer)];
    if (running_ && !stopping_ && deadline && now.absoluteNs >= deadline) {
        timers_[static_cast<unsigned>(timer)] = 0;
        pump(now, timer == Timer::Latch);
    }
}

void DodgeDisplayFencePll::disarm(Job &job)
{
    if (!job.watching)
        return;
    hooks_.unwatchFence(hooks_.context, job.request.surface.allocation, job.fence);
    job.watching = false;
}

bool DodgeDisplayFencePll::producerReady(Job &job, uint64_t now)
{
    if (job.ready)
        return true;
    const uint64_t allocation = job.request.surface.allocation;
    const FenceState state = job.captured ? hooks_.queryFence(hooks_.context, allocation, job.fence) :
                                           hooks_.captureFence(hooks_.context, allocation, job.fence);
    if (state == FenceState::Fault) {
        recordFault(allocation, job.fence.generation);
        return false;
    }
    if (state == FenceState::Ready && job.fence.generation && job.fence.sequence) {
        disarm(job);
        schedule(Timer::Fence, 0);
        job.ready = true;
        return true;
    }
    if (state == FenceState::Pending && job.fence.generation && job.fence.sequence) {
        job.captured = true;
        if (!job.watching && hooks_.watchFence)
            job.watching = hooks_.watchFence(hooks_.context, allocation, job.fence);
    }
    if (!timers_[static_cast<unsigned>(Timer::Fence)])
        schedule(Timer::Fence, add(now, job.watching ? kIrqSafetyPollNs : kFencePollNs));
    return false;
}

bool DodgeDisplayFencePll::presentDue(const Job &job, const Clock &clock)
{
    const uint64_t target = job.request.requestedContinuousNs;
    const uint64_t period = pll_.period(), now = clock.absoluteNs;
    if (target <= clock.continuousNs || clock.continuousNs < now)
        return true;
    const uint64_t ahead = target - clock.continuousNs;
    if (ahead <= period / 2 || ahead > kPresentHorizonNs)
        return true;

    const bool recent = lastTe_ && now >= lastTe_ && now - lastTe_ < 2 * period;
    const uint64_t next = recent ? period - (now - lastTe_) % period : period;
    if ((recent && ahead <= next + period / 2) ||
        (!recent && add(now, ahead) <= add(job.accepted, period + period / 16)))
        return true;
    schedule(Timer::Present, add(now, ahead - period / 2 - (recent ? next : 0)));
    return false;
}

DodgeDisplayFencePll::Job DodgeDisplayFencePll::takeHead()
{
    Job job = queued_[0];
    queued_[0] = queued_[1];
    queued_[1] = {};
    --count_;
    return job;
}

DodgeDisplayFencePll::Completion DodgeDisplayFencePll::completion(
    const Job &job, Result result, uint64_t at, const Clock &clock, uint64_t returned) const
{
    return {job.request.cookie, result, at, add(at, elapsed(clock.continuousNs, clock.absoluteNs)),
            job.request.requestedContinuousNs, job.request.completionWord, returned};
}

void DodgeDisplayFencePll::releaseFront(const Front &front)
{
    if (front.surface.allocation) {
        scanout_.release(front.slot);
        hooks_.release(hooks_.context, front.surface.allocation);
    }
}

void DodgeDisplayFencePll::retire(const Completion &done, const Front &previous)
{
    releaseFront(previous);
    hooks_.retire(hooks_.context, done);
}

void DodgeDisplayFencePll::drop(Job &job, Result result, const Clock &clock)
{
    disarm(job);
    if (job.request.surface.allocation)
        releaseFront({job.request.surface, job.slot});
    hooks_.retire(hooks_.context, completion(job, result, clock.absoluteNs, clock));
    job = {};
}

void DodgeDisplayFencePll::armLatch(uint64_t now, bool initial)
{
    const auto plan = pll_.arm(now, initial);
    coarse_ = plan.coarse;
    schedule(Timer::Latch, plan.deadline);
}

void DodgeDisplayFencePll::confirm(const DodgeDpuScanout::Latch &latch, const Clock &clock, bool overshot)
{
    const Front previous = front_;
    front_ = {armed_.request.surface, latch.shown, armed_.fence.generation};
    const auto done = completion(armed_, Result::Presented, latch.teNs, clock, previous.surface.allocation);
    armed_ = {};
    armedAt_ = 0;
    schedule(Timer::Latch, 0);
    pll_.confirmed(latch.teNs, overshot);
    coarse_ = false;
    if (panel_.state() == DodgeAa569Panel::State::Idle)
        panel_.unblank(true);

    // Completing the next swap gives the prior allocation back to the producer.
    // Keep both its slot and retirement protected while a snapshot reads it.
    if (pinned_ != kNoSlot && (pinned_ == latch.previous || pinned_ == latch.shown))
        deferred_ = {done, previous};
    else
        retire(done, previous);
}

bool DodgeDisplayFencePll::recoverScanout(const Clock &clock)
{
    const bool frontFault = blocked(front_.surface.allocation);
    const bool armedFault = blocked(armed_.request.surface.allocation);
    const bool timedOut = armedAt_ && elapsed(clock.absoluteNs, armedAt_) >= kLatchTimeoutNs;
    const bool hwFault = scanout_.faulted() || panel_.state() == DodgeAa569Panel::State::Fault;
    if (!frontFault && !armedFault && !timedOut && !hwFault)
        return true;

    if (panel_.state() == DodgeAa569Panel::State::Lit)
        panel_.blank(false);
    if (pinned_ != kNoSlot || !scanout_.park()) {
        armLatch(clock.absoluteNs, false);
        return false;
    }
    armedAt_ = 0;
    schedule(Timer::Latch, 0);
    pll_.reset();
    if (front_.surface.allocation) {
        hooks_.returnScanout(hooks_.context, front_.surface.allocation);
        releaseFront(front_);
        front_ = {};
    }
    if (armed_.request.cookie && (armedFault || timedOut || hwFault))
        drop(armed_, armedFault ? Result::ProducerFault : timedOut ? Result::TimedOut : Result::ScanoutFailure, clock);
    return true;
}

void DodgeDisplayFencePll::pump(const Clock &clock, bool latchTimer)
{
    const uint64_t now = clock.absoluteNs;
    if (!now)
        return;
    const auto edges = scanout_.sampleEdges();
    if (edges.teNs > lastTe_ && edges.teNs <= now) {
        lastTe_ = edges.teNs;
        hooks_.vsync(hooks_.context, lastTe_);
        if (panel_.state() == DodgeAa569Panel::State::Lit &&
            !blocked(front_.surface.allocation) && !blocked(armed_.request.surface.allocation))
            panel_.advanceBrightness();
    }
    DodgeDpuScanout::Latch latch;
    if (armedAt_ && !blocked(front_.surface.allocation) && !blocked(armed_.request.surface.allocation) &&
        scanout_.complete(edges, now, latch))
        confirm(latch, clock, latchTimer && coarse_);
    if (!recoverScanout(clock))
        return;
    if (armedAt_ && !timers_[static_cast<unsigned>(Timer::Latch)])
        armLatch(now, false);

    if (armed_.request.cookie && !armedAt_ && !deferred_.completion.cookie) {
        if (!scanout_.commit(armed_.slot, now))
            drop(armed_, Result::ScanoutFailure, clock);
        else {
            armedAt_ = now;
            armLatch(now, true);
        }
    }
    if (scanout_.faulted() && !recoverScanout(clock))
        return;

    while (count_) {
        Job &head = queued_[0];
        const uint64_t allocation = head.request.surface.allocation;
        const bool canCommit = !armed_.request.cookie && !deferred_.completion.cookie;
        const bool hwFault = panel_.state() == DodgeAa569Panel::State::Fault;
        if ((!allocation && (!canCommit || pinned_ != kNoSlot)) ||
            (!hwFault && !blocked(allocation) && head.slot == kNoSlot && !presentDue(head, clock)))
            return;
        schedule(Timer::Present, 0);

        const bool ready = !hwFault && !blocked(allocation) && producerReady(head, now);
        const bool faulted = blocked(allocation);
        if (!ready && (!canCommit || (!hwFault && !faulted && elapsed(now, head.accepted) < kFenceTimeoutNs)))
            return;
        if (!ready) {
            Job job = takeHead();
            schedule(Timer::Fence, 0);
            drop(job, faulted ? Result::ProducerFault : hwFault ? Result::ScanoutFailure : Result::TimedOut, clock);
            continue;
        }

        if (!allocation) {
            const bool dark = panel_.blank(false);
            if (!scanout_.park()) {
                armLatch(now, false);
                return;
            }
            schedule(Timer::Latch, 0);
            const Front previous = front_;
            front_ = {};
            const Job blank = takeHead();
            retire(completion(blank, dark ? Result::Blanked : Result::ScanoutFailure, now, clock,
                              previous.surface.allocation), previous);
            continue;
        }
        if (head.slot == kNoSlot)
            head.slot = scanout_.stage(head.request.surface);
        if (!canCommit)
            return;
        Job job = takeHead();
        if (job.slot == kNoSlot || !scanout_.commit(job.slot, now)) {
            drop(job, Result::ScanoutFailure, clock);
            if (scanout_.faulted() && !recoverScanout(clock))
                return;
            continue;
        }
        armed_ = job;
        armedAt_ = now;
        armLatch(now, true);
    }
}

bool DodgeDisplayFencePll::blocked(uint64_t allocation) const
{
    if (!allocation)
        return false;
    if (quarantineFull_)
        return true;
    for (const auto &entry : quarantine_) {
        if (entry.allocation == allocation)
            return true;
    }
    return false;
}

bool DodgeDisplayFencePll::recordFault(uint64_t allocation, uint64_t generation)
{
    Quarantine *free = nullptr;
    for (auto &entry : quarantine_) {
        if (entry.allocation == allocation) {
            if (generation > entry.generation)
                entry.generation = generation;
            return true;
        }
        if (!entry.allocation && !free)
            free = &entry;
    }
    if (!free) {
        // Tracking can no longer identify all faulted allocations. Park the
        // route and keep intake closed for the rest of this instance's life.
        quarantineFull_ = true;
        return false;
    }
    *free = {allocation, generation};
    return true;
}

bool DodgeDisplayFencePll::gpuFault(uint64_t allocation, uint64_t generation)
{
    if (!validHooks() || !allocation || !generation)
        return false;
    Guard gate(hooks_.gate);
    if (generation < restartGeneration_) {
        if ((!owned(allocation) && !blocked(allocation)) ||
            (front_.surface.allocation == allocation && front_.generation > generation) ||
            (armed_.request.surface.allocation == allocation && armed_.fence.generation > generation))
            return false;
        for (unsigned i = 0; i < count_; ++i) {
            if (queued_[i].request.surface.allocation == allocation && queued_[i].fence.generation > generation)
                return false;
        }
    }
    const bool recorded = recordFault(allocation, generation);
    if (running_ && !stopping_)
        pump(hooks_.clock(hooks_.context), false);
    return recorded;
}

void DodgeDisplayFencePll::gpuRestarted(uint64_t generation)
{
    if (!validHooks())
        return;
    Guard gate(hooks_.gate);
    if (generation > restartGeneration_)
        restartGeneration_ = generation;
}

bool DodgeDisplayFencePll::recoverSurface(uint64_t allocation, uint64_t generation)
{
    if (!validHooks() || !allocation || !generation)
        return false;
    Guard gate(hooks_.gate);
    if (quarantineFull_ || generation != restartGeneration_ || owned(allocation))
        return false;
    for (auto &entry : quarantine_) {
        if (entry.allocation != allocation || generation <= entry.generation)
            continue;
        Fence fence = {};
        if (hooks_.captureFence(hooks_.context, allocation, fence) != FenceState::Ready ||
            fence.generation != generation || !fence.sequence)
            return false;
        entry = {};
        return true;
    }
    return false;
}

bool DodgeDisplayFencePll::snapshot(bool (*copy)(void *, const DodgeDpuScanout::Surface &), void *context)
{
    if (!copy || !validHooks())
        return false;
    Guard snapshotLock(hooks_.gSnapshotLock);
    DodgeDpuScanout::Surface surface;
    {
        Guard gate(hooks_.gate);
        if (!running_ || stopping_ || !front_.surface.allocation || blocked(front_.surface.allocation))
            return false;
        pinned_ = front_.slot;
        surface = front_.surface;
    }
    const bool copied = copy(context, surface);
    {
        Guard gate(hooks_.gate);
        pinned_ = kNoSlot;
        if (deferred_.completion.cookie) {
            retire(deferred_.completion, deferred_.previous);
            deferred_ = {};
        }
        pump(hooks_.clock(hooks_.context), false);
    }
    return copied;
}

} // namespace dodge_display27
