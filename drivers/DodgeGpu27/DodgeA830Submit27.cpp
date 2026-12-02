// SPDX-License-Identifier: MIT
#include "DodgeA830Submit27.h"
#ifdef KERNEL
#include <IOKit/IOMapTypes.h>
#endif

namespace DodgeGpu27 {
namespace {
constexpr uint32_t StatusReadOnlyOptions = 0x1001; // XNU kIOMapAnywhere | kIOMapReadOnly.
#ifdef KERNEL
static_assert(StatusReadOnlyOptions == (kIOMapAnywhere | kIOMapReadOnly));
static_assert((kIOMapReadOnly & kIOMapUserOptionsMask) == 0);
#endif
constexpr unsigned AccessMask = NativeAdrenoAccessFlagRead | NativeAdrenoAccessFlagWrite;
static_assert(offsetof(NativeAdrenoAbiSubmitManifest, accesses) == 3120);
static_assert(sizeof(NativeAdrenoAbiSubmitManifest) == 4080);

void release(const Backing &backing)
{
    if (backing.lease && backing.release) backing.release(backing.lease);
}
void store(uint32_t &word, uint32_t value)
{
    __atomic_store_n(&word, value, __ATOMIC_RELAXED);
}
}

Result DodgeA830Submit27::start(const DodgeA830Board27 &board, DodgeA830Smmu27 &smmu, const SubmitOps &ops)
{
    if (attached_) return Result::Busy;
    if (!board.ready()) return Result::NoHardware;
    if (!smmu.ready()) return Result::NotReady;
    if (!ops.importSurface || !ops.queueRing || !ops.seal || !ops.acquire ||
        !ops.readRing || !ops.kick || !ops.nowUs || !ops.stopAndDrain || !ops.restart ||
        !ops.kernelStatusPage || (reinterpret_cast<uintptr_t>(ops.kernelStatusPage) & (PageBytes - 1)) ||
        !ops.retainStatusDescriptor || !ops.hangUs || (ops.dualRing && (!ops.preemptPending || !ops.preemptUs)))
        return Result::Invalid;
    for (unsigned ring = 0; ring <= unsigned(ops.dualRing); ++ring)
        if (!smmu.privilegedFenceStorage(ops.rings[ring].memptrs, 16) || !fifo_[ring].hardware.bind(ops.rings[ring]))
            return Result::Invalid;
    if (ops.dualRing && (ops.rings[0].memptrs == ops.rings[1].memptrs ||
                         ops.rings[0].words == ops.rings[1].words))
        return Result::Invalid;
    ops_ = ops;
    smmu_ = &smmu;
    singleRing_ = !ops.dualRing;
    for (auto &fifo : fifo_) fifo.gpuDone = 0;
    // The platform owns descriptor lifetime and supplies a fresh page on attachment.
    __builtin_memset(ops.kernelStatusPage, 0, PageBytes);
    store(ops.kernelStatusPage->magic, NativeAdrenoStatusPageMagic);
    store(ops.kernelStatusPage->version, NativeAdrenoStatusPageVer);
    attached_ = true;
    publish();
    return Result::Ok;
}

Result DodgeA830Submit27::stop()
{
    if (!attached_) return Result::Ok;
    if (clientCount_ || recovering_) return Result::Busy;
    const auto result = ops_.stopAndDrain(ops_.cookie);
    if (result != Result::Ok) return result;
    attached_ = false;
    active_ = nullptr;
    publish(true);
    return Result::Ok;
}

Result DodgeA830Submit27::shutdown()
{
    if (!attached_) return Result::Ok;
    removing_ = true;
    beginRecovery();
    const auto stopped = drain();
    if (stopped != Result::Ok) return stopped;
    const auto unmapped = smmu_->shutdown();
    if (unmapped != Result::Ok) return unmapped;
    for (auto &client : clients_) {
        if (client) client->identity_ = 0;
        client = nullptr;
    }
    clientCount_ = 0;
    surfaces_.dropReferences();
    attached_ = recovering_ = drained_ = removing_ = preemptTiming_ = false;
    publish(true);
    return Result::Ok;
}

bool DodgeA830Submit27::owns(const Client &client, Task task) const
{
    return attached_ && task && client.identity_ && smmu_->bindings(client.vm_, task);
}

Result DodgeA830Submit27::open(Client &client, Task task)
{
    if (!attached_ || recovering_) return Result::NotReady;
    if (client.identity_ || !task) return Result::Invalid;
    if (nextClient_ == UINTPTR_MAX) return Result::Capacity;
    const auto result = smmu_->create(client.vm_, task);
    if (result != Result::Ok) return result;
    for (auto &entry : clients_)
        if (!entry) { entry = &client; break; }
    client.identity_ = ++nextClient_;
    ++clientCount_;
    return Result::Ok;
}

Result DodgeA830Submit27::close(Client &client, Task task)
{
    if (!owns(client, task)) return Result::Denied;
    if (recovering_ || client.inFlight_) return Result::Busy;
    unsigned count = 0;
    for (unsigned i = 0; i < DodgeA830Smmu27::MaxBindings; ++i) {
        const auto &binding = smmu_->bindings(client.vm_, task)[i];
        if (binding.handle && binding.backing.surface) closing_[count++] = binding.backing.surface;
    }
    const auto result = smmu_->destroy(client.vm_, task);
    if (result != Result::Ok) {
        if (smmu_->poisoned()) fault(false);
        return result;
    }
    for (unsigned i = 0; i < count; ++i) surfaces_.release(closing_[i]);
    if (active_ == &client) active_ = nullptr;
    client.identity_ = 0;
    for (auto &entry : clients_)
        if (entry == &client) { entry = nullptr; break; }
    --clientCount_;
    return Result::Ok;
}

Result DodgeA830Submit27::map(Client &client, Task task, const ArmSmmu4KRange *ranges, size_t count,
                             const Backing &backing, uint64_t *out)
{
    // This consumes the authorized lease on every path.
    if (recovering_ || !smmu_->ready()) { release(backing); return Result::NotReady; }
    if (fifo_[0].count || fifo_[1].count) { release(backing); return Result::Busy; }
    if (nextHandle_ == UINT64_MAX || (backing.surface && !surfaces_.retain(backing.surface))) {
        release(backing);
        return Result::Capacity;
    }
    const uint64_t handle = ++nextHandle_;
    bool transferred = false;
    const auto result = smmu_->map(client.vm_, task, handle, ranges, count, backing, &transferred);
    if (!transferred) {
        surfaces_.release(backing.surface);
        release(backing);
    }
    // Aliased views are never installed. Invalidate prior optimization tokens
    // conservatively when an import exposed any partial backing overlap.
    if (result == Result::Alias && backing.surface) surfaces_.invalidate();
    if (smmu_->poisoned()) fault(false);
    if (result == Result::Ok) *out = handle;
    return result;
}

Result DodgeA830Submit27::mapBuffer(Client &client, Task task, const ArmSmmu4KRange *ranges, size_t count,
                                   const Backing &backing, uint64_t *handle)
{
    if (!handle) return Result::Invalid;
    *handle = 0;
    if (!owns(client, task)) return Result::Denied;
    if (backing.surface) return Result::Invalid;
    return map(client, task, ranges, count, backing, handle);
}

Result DodgeA830Submit27::importSurface(Client &client, Task task, uint32_t id, uint64_t iova,
                                      unsigned permissions, uint64_t *handle)
{
    if (!handle) return Result::Invalid;
    *handle = 0;
    if (!owns(client, task)) return Result::Denied;
    if (recovering_ || !smmu_->ready()) return Result::NotReady;
    if (fifo_[0].count || fifo_[1].count) return Result::Busy;
    if (!id || (iova & (PageBytes - 1)) || iova < ClientVaStart || iova >= ClientVaEnd ||
        (permissions != ArmSmmu4KRead && permissions != (ArmSmmu4KRead | ArmSmmu4KWrite)))
        return Result::Invalid;
    SurfaceImport imported{};
    const auto result = ops_.importSurface(ops_.cookie, task, id, iova, permissions, &imported);
    if (result != Result::Ok) { release(imported.backing); return result; }
    if (!imported.backing.lease || !imported.backing.release || !imported.backing.surface ||
        !imported.ranges || !imported.count || imported.ranges[0].iova != iova ||
        imported.ranges[0].permissions != permissions) {
        release(imported.backing);
        return Result::Invalid;
    }
    return map(client, task, imported.ranges, imported.count, imported.backing, handle);
}

Result DodgeA830Submit27::unmap(Client &client, Task task, uint64_t handle)
{
    if (!owns(client, task)) return Result::Denied;
    if (recovering_ || fifo_[0].count || fifo_[1].count) return Result::Busy;
    const auto *binding = smmu_->lookup(client.vm_, task, handle);
    if (!binding) return Result::Invalid;
    const uint64_t surface = binding->backing.surface;
    const auto result = smmu_->unmap(client.vm_, task, handle);
    if (result == Result::Ok) surfaces_.release(surface);
    if (smmu_->poisoned()) fault(false);
    return result;
}

Result DodgeA830Submit27::mapStatus(const Client &client, Task task, uint32_t type, StatusMapping *mapping) const
{
    if (!mapping || type != NativeAdrenoStatusPageType) return Result::Invalid;
    *mapping = {};
    if (!owns(client, task)) return Result::Denied;
    void *descriptor = ops_.retainStatusDescriptor(ops_.cookie);
    if (!descriptor) return Result::NotReady;
    *mapping = {descriptor, StatusReadOnlyOptions, PageBytes};
    return Result::Ok;
}

Result DodgeA830Submit27::dispatch(Client &client, Task task, unsigned selector, const void *input, size_t bytes,
                                  void *output, size_t outBytes)
{
    if (!owns(client, task)) return Result::Denied;
    if (!input) return Result::Invalid;
    switch (selector) {
    case NativeAdrenoMethodSubmit:
    case NativeAdrenoMethodSubmitManifest: {
        const bool manifest = selector == NativeAdrenoMethodSubmitManifest;
        if (bytes != (manifest ? sizeof(request_) : sizeof(request_.base)) ||
            !output || outBytes != sizeof(NativeAdrenoAbiSubmitReply)) return Result::Invalid;
        __builtin_memcpy(&request_, input, bytes);
        NativeAdrenoAbiSubmitReply reply{};
        const auto result = submit(client, task, request_.base, manifest ? &request_ : nullptr, &reply.fence);
        __builtin_memcpy(output, &reply, sizeof reply);
        return result;
    }
    case NativeAdrenoMethodGetSurfaceGen: {
        if (bytes != sizeof(NativeAdrenoAbiSurfaceGenQuery) ||
            !output || outBytes != sizeof(NativeAdrenoAbiSurfaceGenReply)) return Result::Invalid;
        NativeAdrenoAbiSurfaceGenQuery query{};
        __builtin_memcpy(&query, input, sizeof query);
        const auto *binding = smmu_->lookup(client.vm_, task, query.handle);
        const NativeAdrenoAbiSurfaceGenReply reply{
            binding && smmu_->ready() && !recovering_ ? surfaces_.generation(binding->backing.surface) : 0};
        __builtin_memcpy(output, &reply, sizeof reply);
        return Result::Ok;
    }
    case NativeAdrenoMethodWaitFence: {
        if (bytes != sizeof(NativeAdrenoAbiWaitFence) || outBytes) return Result::Invalid;
        NativeAdrenoAbiWaitFence query{};
        __builtin_memcpy(&query, input, sizeof query);
        return wait(client, query.fence, query.timeout_ns);
    }
    default:
        return Result::Unsupported;
    }
}

void DodgeA830Submit27::writeTarget(Job &job, uint64_t surface, bool verified)
{
    if (!surface) return;
    for (unsigned i = 0; i < job.writeCount; ++i) {
        auto &write = job.writes[i];
        if (write.surface == surface) { write.verified |= verified; return; }
    }
    job.writes[job.writeCount++] = {surface, verified};
}

void DodgeA830Submit27::writeTargets(Client &client, Task task, Job &job)
{
    job.writeCount = 0;
    for (unsigned i = 0; i < sealed_.writeCount; ++i) {
        const auto *binding = smmu_->lookup(client.vm_, task, sealed_.writtenHandles[i]);
        writeTarget(job, binding->backing.surface, true);
    }
    if (sealed_.allWritesKnown) return;
    const auto *bindings = smmu_->bindings(client.vm_, task);
    for (unsigned i = 0; i < DodgeA830Smmu27::MaxBindings; ++i)
        if (bindings[i].handle && (bindings[i].permissions & ArmSmmu4KWrite))
            writeTarget(job, bindings[i].backing.surface, false);
}

Result DodgeA830Submit27::submit(Client &client, Task task, const NativeAdrenoAbiSubmit &base,
                               const NativeAdrenoAbiSubmitManifest *manifest, uint64_t *out)
{
    if (recovering_ || !smmu_->ready()) return Result::NotReady;
    if (!base.buffer_count || base.buffer_count > NativeAdrenoAbiMaxBuffers || base.reserved)
        return Result::Invalid;
    const auto *view = base.buffers;
    for (unsigned i = 0; i < base.buffer_count; ++i) {
        const auto &buffer = view[i];
        const auto *binding = smmu_->lookup(client.vm_, task, buffer.handle);
        if (!binding || (buffer.iova & 3) || !buffer.bytes || (buffer.bytes & 3) ||
            buffer.bytes / 4 > MaxIndirectWords || buffer.iova < binding->iova ||
            buffer.iova - binding->iova >= binding->bytes ||
            buffer.bytes > binding->bytes - (buffer.iova - binding->iova))
            return Result::Invalid;
    }

    unsigned accessCount = 0;
    bool complete = false;
    if (manifest) {
        const unsigned flags = manifest->manifest_flags;
        const bool tagged = flags & NativeAdrenoManifestFlagHasCpuTags;
        const unsigned limit = tagged ? NativeAdrenoAbiMaxManifestAccesses : NativeAdrenoAbiMaxManifestLegacyAccesses;
        if ((flags & ~NativeAdrenoManifestFlagKnownMask) || manifest->access_count > limit) return Result::Invalid;
        complete = (flags & NativeAdrenoManifestFlagHasManifest) && (flags & NativeAdrenoManifestFlagComplete) &&
                   !(flags & (NativeAdrenoManifestReasonMask << NativeAdrenoManifestReasonShift));
        const size_t stride = tagged ? sizeof(NativeAdrenoAbiSubmitAccess) : sizeof(NativeAdrenoAbiSubmitAccessLegacy);
        const auto *wire = reinterpret_cast<const uint8_t *>(manifest->accesses);
        for (unsigned i = 0; i < manifest->access_count; ++i) {
            NativeAdrenoAbiSubmitAccess access{};
            __builtin_memcpy(&access, wire + i * stride, stride);
            const auto *binding = smmu_->lookup(client.vm_, task, access.handle);
            const uint64_t offset = uint64_t(access.offset_pages) * PageBytes;
            const uint64_t length = uint64_t(access.pages_and_flags & NativeAdrenoAccessPageCountMask) * PageBytes;
            if (!binding || !length || !(access.pages_and_flags & AccessMask) || offset >= binding->bytes ||
                length > binding->bytes - offset ||
                ((access.pages_and_flags & NativeAdrenoAccessFlagWrite) && !(binding->permissions & ArmSmmu4KWrite))) {
                complete = false;
                continue;
            }
            accesses_[accessCount++] = access;
        }
    }
    unsigned ring = 0;
    if (!ops_.queueRing(ops_.cookie, task, client.vm_, base.queue, &ring) || ring >= 2)
        return Result::Denied;
    if (singleRing_) ring = 0;
    if (base.wait_fence) {
        const auto waited = wait(client, base.wait_fence, base.wait_timeout_ns);
        if (waited != Result::Ok) return waited;
    }
    const auto polled = poll();
    if (polled != Result::Ok) return polled;
    if (singleRing_) ring = 0;
    auto &queue = fifo_[ring];
    if (queue.count == FifoDepth || (active_ != &client && (fifo_[0].count || fifo_[1].count))) return Result::Busy;
    // CP wait-timestamp and userspace fence comparators use signed differences.
    if (issued_ == INT32_MAX) return Result::Capacity;
    for (const auto &fifo : fifo_)
        if (fifo.count && issued_ - fifo.jobs[fifo.head].fence >= HistoryLength - 1) return Result::Busy;

    const auto activated = smmu_->activate(client.vm_, task);
    if (activated != Result::Ok) {
        if (smmu_->poisoned()) fault(false);
        return activated;
    }
    active_ = &client;
    uint32_t read = 0;
    const auto sampled = sample(ring, &read);
    if (sampled != Result::Ok) { fault(false); return sampled; }
    publish();

    __builtin_memset(&sealed_, 0, sizeof sealed_);
    const SubmitView snapshot{task, &client.vm_, base.queue, manifest ? manifest->manifest_seq : 0,
                              view, accesses_, base.buffer_count, accessCount, complete};
    auto result = ops_.seal(ops_.cookie, snapshot, &sealed_);
    if (result != Result::Ok) { release(sealed_.commands); return result; }
    if (!sealed_.commands.lease || !sealed_.commands.release || !sealed_.ibCount ||
        sealed_.ibCount > NativeAdrenoAbiMaxBuffers || sealed_.writeCount > DodgeA830Smmu27::MaxBindings) {
        release(sealed_.commands);
        return Result::Denied;
    }
    for (unsigned i = 0; i < sealed_.ibCount; ++i) {
        const auto &ib = sealed_.ibs[i];
        if (!smmu_->privilegedCommandStorage(ib.iova, uint64_t(ib.words) * 4)) {
            release(sealed_.commands);
            return Result::Denied;
        }
    }
    for (unsigned i = 0; i < sealed_.writeCount; ++i) {
        const auto *binding = smmu_->lookup(client.vm_, task, sealed_.writtenHandles[i]);
        if (!binding || !(binding->permissions & ArmSmmu4KWrite)) {
            release(sealed_.commands);
            return Result::Denied;
        }
    }

    const uint32_t fence = issued_ + 1;
    uint32_t end = 0;
    result = queue.hardware.stage(read, sealed_.ibs, sealed_.ibCount, client.identity_, base.queue, fence, &end);
    if (result != Result::Ok) { release(sealed_.commands); return result; }
    auto &job = queue.jobs[(queue.head + queue.count) % FifoDepth];
    job.client = &client;
    job.commands = sealed_.commands;
    job.started = ops_.nowUs(ops_.cookie);
    job.fence = fence;
    writeTargets(client, task, job);
    if (!sealed_.allWritesKnown) surfaces_.invalidate();
    for (unsigned i = 0; i < job.writeCount; ++i) surfaces_.issued(job.writes[i].surface, ring, fence);
    ++client.inFlight_;
    ++queue.count;
    issued_ = fence;
    history_[fence % HistoryLength] = {client.identity_, fence, Result::Busy};

    const uint32_t start = queue.hardware.writePointer();
    queue.hardware.commit(client.identity_, base.queue, fence, end);
    result = ops_.kick(ops_.cookie, ring, start, end);
    if (result != Result::Ok) { fault(false); return result; }
    publish();
    *out = fence;
    return Result::Ok;
}

Result DodgeA830Submit27::fenceOutcome(const Client &client, uint64_t fence) const
{
    if (!fence || fence > issued_) return Result::Invalid;
    const auto &outcome = history_[fence % HistoryLength];
    if (outcome.fence != fence) return Result::Stale;
    if (outcome.client != client.identity_) return Result::Denied;
    return outcome.result;
}

Result DodgeA830Submit27::wait(Client &client, uint64_t fence, uint64_t timeoutNs)
{
    const auto start = ops_.nowUs(ops_.cookie);
    const auto us = timeoutNs / 1000 + (timeoutNs % 1000 != 0);
    for (unsigned i = 0; i < MaxPolls; ++i) {
        auto result = fenceOutcome(client, fence);
        if (result != Result::Busy) return result;
        result = poll();
        if (result != Result::Ok && result != Result::Fault && result != Result::Timeout) return result;
        result = fenceOutcome(client, fence);
        if (result != Result::Busy || !us) return result;
        if (expired(ops_.nowUs(ops_.cookie), start, us)) break;
    }
    return Result::Timeout;
}

bool DodgeA830Submit27::expired(uint64_t now, uint64_t start, uint64_t limit)
{
    return now >= start && now - start >= limit;
}

void DodgeA830Submit27::finish(unsigned ring, Result result)
{
    auto &queue = fifo_[ring];
    auto &job = queue.jobs[queue.head];
    for (unsigned i = 0; i < job.writeCount; ++i)
        surfaces_.retired(job.writes[i].surface, ring, job.fence, result == Result::Ok && job.writes[i].verified);
    release(job.commands);
    --job.client->inFlight_;
    auto &outcome = history_[job.fence % HistoryLength];
    if (outcome.fence == job.fence) outcome.result = result;
    queue.retired = job.fence;
    queue.head = (queue.head + 1) % FifoDepth;
    --queue.count;
}

Result DodgeA830Submit27::sample(unsigned ring, uint32_t *read)
{
    auto &queue = fifo_[ring];
    uint32_t timestamp = 0;
    const auto result = ops_.readRing(ops_.cookie, ring, read, &timestamp);
    if (result != Result::Ok || *read >= ops_.rings[ring].capacity) return Result::Fault;
    if (timestamp == queue.gpuDone) return Result::Ok;
    if (timestamp < queue.gpuDone) return Result::Fault;
    // A report must be a timestamp actually issued on this ring.
    unsigned count = 0;
    while (count < queue.count && queue.jobs[(queue.head + count) % FifoDepth].fence < timestamp) ++count;
    if (count == queue.count || queue.jobs[(queue.head + count) % FifoDepth].fence != timestamp)
        return Result::Fault;
    for (unsigned i = 0; i <= count; ++i) {
        const auto &job = queue.jobs[queue.head];
        if (ops_.acquire(ops_.cookie, job.client->vm_, job.commands.lease) != Result::Ok) {
            if (i) publish();
            return Result::Fault;
        }
        queue.gpuDone = job.fence;
        finish(ring, Result::Ok);
    }
    return Result::Ok;
}

Result DodgeA830Submit27::poll()
{
    if (!attached_) return Result::NotReady;
    if (recovering_) return restore();
    if (!smmu_->ready()) return Result::NotReady;
    const auto now = ops_.nowUs(ops_.cookie);
    for (unsigned ring = 0; ring < (singleRing_ ? 1u : 2u); ++ring) {
        uint32_t read = 0;
        if (sample(ring, &read) != Result::Ok) { fault(false); return Result::Fault; }
    }

    if (!singleRing_ && ops_.preemptPending(ops_.cookie)) {
        if (!preemptTiming_) { preemptTiming_ = true; preemptSince_ = now; }
        if (expired(now, preemptSince_, ops_.preemptUs)) { fault(true); return Result::Timeout; }
    } else {
        preemptTiming_ = false;
    }
    for (unsigned ring = 0; ring < (singleRing_ ? 1u : 2u); ++ring) {
        const auto &fifo = fifo_[ring];
        if (fifo.count && expired(now, fifo.jobs[fifo.head].started, ops_.hangUs)) {
            fault(false);
            return Result::Timeout;
        }
    }
    publish();
    return Result::Ok;
}

Result DodgeA830Submit27::fault(bool preemptionFailed)
{
    if (!attached_) return Result::NotReady;
    if (preemptionFailed) singleRing_ = true;
    beginRecovery();
    return restore();
}

void DodgeA830Submit27::beginRecovery()
{
    if (recovering_) return;
    recovering_ = true;
    ++faults_;
    ++recoveryEpoch_;
    surfaces_.invalidate();
    for (auto &queue : fifo_) {
        for (unsigned i = 0; i < queue.count; ++i) {
            const auto &job = queue.jobs[(queue.head + i) % FifoDepth];
            for (unsigned w = 0; w < job.writeCount; ++w) surfaces_.fault(job.writes[w].surface, job.fence);
        }
    }
    publish(true);
}

Result DodgeA830Submit27::drain()
{
    if (drained_) return Result::Ok;
    const auto result = ops_.stopAndDrain(ops_.cookie);
    if (result != Result::Ok) return result;
    drained_ = true;
    for (unsigned ring = 0; ring < 2; ++ring) {
        while (fifo_[ring].count) finish(ring, Result::Fault);
        fifo_[ring].gpuDone = 0;
        fifo_[ring].hardware.reset();
    }
    active_ = nullptr;
    ++suspends_;
    publish();
    return Result::Ok;
}

Result DodgeA830Submit27::restore()
{
    if (removing_) return Result::NotReady;
    const auto stopped = drain();
    if (stopped != Result::Ok) return stopped;
    const auto parked = smmu_->park();
    if (parked != Result::Ok) return parked;
    const auto result = ops_.restart(ops_.cookie, !singleRing_);
    if (result != Result::Ok) {
        // A failed start can have partially enabled fetch. Prove DMA stopped
        // again before a subsequent restart attempt.
        drained_ = false;
        return result;
    }
    recovering_ = drained_ = preemptTiming_ = false;
    publish(true);
    return Result::Ok;
}

bool DodgeA830Submit27::producer(uint64_t surface, SurfaceFence &out) const
{
    return surfaces_.producer(surface, out);
}

void DodgeA830Submit27::publish(bool recovery)
{
    uint32_t global = issued_;
    for (const auto &ring : fifo_)
        if (ring.count && ring.jobs[ring.head].fence <= global) global = ring.jobs[ring.head].fence - 1;
    const FenceProgress fences{{fifo_[0].retired, fifo_[1].retired}, global};
    if (auto *page = ops_.kernelStatusPage) {
        const uint32_t seq = __atomic_load_n(&page->seq, __ATOMIC_RELAXED);
        __atomic_store_n(&page->seq, seq + 1, __ATOMIC_RELAXED);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        uint32_t flags = 0;
        if (recovering_ || !attached_ || !smmu_->ready()) flags |= NativeAdrenoStatusPoisoned;
        else if (ops_.irqRetire) flags |= NativeAdrenoStatusIrqRetire;
        if (attached_ && !singleRing_) flags |= NativeAdrenoStatusPreemption;
        store(page->flags, flags);
        store(page->submitted, issued_);
        store(page->global_retired, global);
        store(page->ring_retired[0], fences.ring[0]);
        store(page->ring_retired[1], fences.ring[1]);
        store(page->fault_epoch, faults_);
        store(page->suspends, suspends_);
        store(page->recovery_epoch, recoveryEpoch_);
        __atomic_store_n(&page->seq, seq + 2, __ATOMIC_RELEASE);
    }
    watch_.publish(fences, recovery);
}

} // namespace DodgeGpu27
