// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeDpuScanout.h"

namespace dodge_display27 {

class DodgeLatchPll {
public:
    static constexpr uint64_t kPeriodNs = 1000000000ull / DodgeAa569Panel::kRefreshHz;
    static constexpr uint64_t kPollNs = 150000, kLeadNs = 300000;
    struct Plan { uint64_t deadline; bool coarse; };

    Plan arm(uint64_t now, bool initial) const;
    void confirmed(uint64_t edge, bool coarseOvershoot);
    void reset();
    uint64_t anchor() const { return anchor_; }
    uint64_t period() const { return period_; }

private:
    uint64_t anchor_ = 0, period_ = kPeriodNs;
};

class DodgeDisplayFencePll {
public:
    struct Clock { uint64_t absoluteNs, continuousNs; };
    struct Fence { uint64_t generation, sequence; };
    enum class FenceState { Unknown, Pending, Ready, Fault };
    enum class Timer { Fence, Latch, Present };
    enum class Result { Presented, Blanked, ProducerFault, ScanoutFailure, Cancelled, TimedOut };
    enum class Submit { Accepted, Offline, Invalid, Busy, Quarantined };
    struct Request {
        uintptr_t cookie;
        DodgeDpuScanout::Surface surface; // Zero allocation denotes a black swap.
        uint64_t requestedContinuousNs;
        uint32_t completionWord;
    };
    struct Completion {
        uintptr_t cookie;
        Result result;
        uint64_t absoluteNs, continuousNs, requestedContinuousNs;
        uint32_t completionWord;
        uint64_t returnedAllocation;
    };

    struct Lock {
        void *context;
        void (*acquire)(void *);
        void (*release)(void *);
    };
    struct Hooks {
        void *context;
        Lock gate, gSnapshotLock;
        Clock (*clock)(void *);
        bool (*retain)(void *, uint64_t allocation);
        void (*release)(void *, uint64_t allocation);
        FenceState (*captureFence)(void *, uint64_t allocation, Fence &);
        FenceState (*queryFence)(void *, uint64_t allocation, const Fence &);
        bool (*watchFence)(void *, uint64_t allocation, const Fence &);
        void (*unwatchFence)(void *, uint64_t allocation, const Fence &);
        void (*schedule)(void *, Timer, uint64_t absoluteNs); // 0 cancels.
        void (*retire)(void *, const Completion &);
        void (*returnScanout)(void *, uint64_t allocation);
        void (*vsync)(void *, uint64_t absoluteNs);
    };

    // Call service/expiry from a work loop, including work posted by hard IRQs.
    // Hooks called inside the gate must defer callbacks into this instance.
    // The two locks belong to the board owner and must outlive this instance.
    // Use a monotonic nanosecond clock and drain external sources before destroying it.
    DodgeDisplayFencePll(DodgeAa569Panel &panel, DodgeDpuScanout &scanout, Hooks hooks)
        : panel_(panel), scanout_(scanout), hooks_(hooks) {}
    DodgeDisplayFencePll(const DodgeDisplayFencePll &) = delete;
    DodgeDisplayFencePll &operator=(const DodgeDisplayFencePll &) = delete;

    bool start(const DodgeAa569Panel::Mode &mode, unsigned buffers);
    bool stop(bool sleep = false);
    bool setBrightness(uint32_t level, DodgeAa569Panel::BrightnessBits bits);
    Submit submit(const Request &request);
    void service();
    void expired(Timer timer);
    bool gpuFault(uint64_t allocation, uint64_t generation);
    void gpuRestarted(uint64_t generation);
    bool recoverSurface(uint64_t allocation, uint64_t generation);

    // The copy runs without the work-loop gate while holding the teardown lock.
    // It must not call snapshot, start or stop on this instance.
    bool snapshot(bool (*copy)(void *, const DodgeDpuScanout::Surface &), void *context);

private:
    struct Job {
        Request request = {};
        Fence fence = {};
        int slot = DodgeDpuScanout::kNoSlot;
        uint64_t accepted = 0;
        bool captured = false, watching = false, ready = false;
    };
    struct Front {
        DodgeDpuScanout::Surface surface = {};
        int slot = DodgeDpuScanout::kNoSlot;
        uint64_t generation = 0;
    };
    struct Deferred { Completion completion = {}; Front previous = {}; };
    struct Quarantine { uint64_t allocation, generation; };

    bool validHooks() const;
    void pump(const Clock &clock, bool latchTimer);
    void confirm(const DodgeDpuScanout::Latch &latch, const Clock &clock, bool coarseOvershoot);
    bool recoverScanout(const Clock &clock);
    void disarm(Job &job);
    bool producerReady(Job &job, uint64_t now);
    bool presentDue(const Job &job, const Clock &clock);
    void schedule(Timer timer, uint64_t deadline);
    void armLatch(uint64_t now, bool initial);
    Job takeHead();
    void drop(Job &job, Result result, const Clock &clock);
    Completion completion(const Job &job, Result result, uint64_t at, const Clock &clock,
                          uint64_t returned = 0) const;
    void retire(const Completion &done, const Front &previous);
    void releaseFront(const Front &front);
    bool recordFault(uint64_t allocation, uint64_t generation);
    bool blocked(uint64_t allocation) const;
    bool owned(uint64_t allocation) const;

    DodgeAa569Panel &panel_;
    DodgeDpuScanout &scanout_;
    Hooks hooks_;
    DodgeLatchPll pll_;
    Job queued_[2] = {}, armed_ = {};
    Front front_ = {};
    Deferred deferred_ = {};
    Quarantine quarantine_[32] = {};
    unsigned count_ = 0, capacity_ = 0;
    int pinned_ = DodgeDpuScanout::kNoSlot;
    uint64_t restartGeneration_ = 0, lastTe_ = 0, armedAt_ = 0;
    uint64_t timers_[3] = {};
    bool running_ = false, stopping_ = false, coarse_ = false, quarantineFull_ = false;
};

} // namespace dodge_display27
