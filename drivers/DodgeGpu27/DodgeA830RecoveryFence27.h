// SPDX-License-Identifier: MIT
#pragma once

#include "DodgeA830Board27.h"

namespace DodgeGpu27 {

struct FenceProgress { uint32_t ring[2], global; };
class DodgeA830RecoveryFence27 {
public:
    using Wake = void (*)(void *);
    // One display owner serializes register/arm/disarm/unregister. A callback
    // may signal its workloop from either the arm or retirement path.
    bool registerWake(Wake, void *);
    bool unregisterWake(); // Retry until true before releasing the callback context.
    void arm(uint32_t ring0, uint32_t ring1, uint32_t global, bool useSurface);
    void disarm();
    // One serialized GPU workloop publishes retirement and recovery.
    void publish(const FenceProgress &, bool recovery);

private:
    void evaluate();
    Wake wake_{};
    void *cookie_{};
    uint64_t ticket_{}; // Unique arm sequence, bit zero means armed.
    uint32_t inFlight_{};
    uint32_t target_[2]{}, globalTarget_{}, useSurface_{}, armedEpoch_{};
    uint32_t seq_{}, retired_[2]{}, globalRetired_{}, recovery_{};
};

struct SurfaceFence {
    uint32_t producer[2];
    bool quarantined;
};

class SurfaceGenTable {
public:
    bool retain(uint64_t surface);
    void release(uint64_t surface);
    void dropReferences();
    void backingDestroyed(uint64_t surface);
    void invalidate();
    uint64_t generation(uint64_t surface) const;
    bool producer(uint64_t surface, SurfaceFence &) const;
    void issued(uint64_t surface, unsigned ring, uint32_t fence);
    void retired(uint64_t surface, unsigned ring, uint32_t fence, bool verifiedWrite);
    void fault(uint64_t surface, uint32_t fence);

private:
    static constexpr unsigned Capacity = 512;
    struct Entry {
        uint64_t surface;
        unsigned references;
        uint32_t generation, producer[2], failedFence;
    };
    Entry *find(uint64_t);
    const Entry *find(uint64_t) const;
    Entry entries_[Capacity]{};
    uint32_t overflow_{1};
};

} // namespace DodgeGpu27
