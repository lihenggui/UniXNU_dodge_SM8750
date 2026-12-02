// SPDX-License-Identifier: MIT
#pragma once

#include "DodgeA830Board27.h"
#include "ArmSmmu4KLive.h"
#include "ArmSmmu4KStreams.h"

namespace DodgeGpu27 {

constexpr uint64_t PageBytes = 4096;
constexpr uint64_t ClientVaStart = 0x20000000;
constexpr uint64_t ClientVaEnd = 0x100000000;

struct SmmuOps {
    void *cookie;
    ArmSmmu4KIo io;
    // Owns the powered GPU bank, exact stream slots, ASID range and fault IRQs.
    Result (*claim)(void *, unsigned firstAsid, unsigned asidCount);
    void (*release)(void *);
    Result (*quiesce)(void *);
    // Fault/drain both masters and disable/flush the owned bank before returning Ok.
    Result (*resetAndDrain)(void *);
    int (*allocate)(void *, uint64_t *, volatile uint64_t **);
    void (*free)(void *, uint64_t, volatile uint64_t *);
    int (*publish)(void *, volatile uint64_t *, size_t);
    // Immutable, audited kernel TTBR1 region for privileged command/fence storage.
    const ArmSmmu4KLiveRegion *upper;
    unsigned firstAsid, outputBits;
    bool coherentWalk;
};

// A retained, DMA-wired kernel object. A surface identity is stable across
// authorized clients and unique for the backing's lifetime, including ID reuse.
struct Backing {
    void *lease;
    void (*release)(void *);
    uint64_t surface;
};
struct Binding {
    uint64_t handle, iova, bytes;
    unsigned permissions, ranges;
    Backing backing;
};

class DodgeA830Smmu27 {
public:
    static constexpr unsigned MaxSpaces = 16;
    static constexpr unsigned MaxBindings = 128;
    static constexpr unsigned MaxRanges = 4096;
    static constexpr unsigned MaxTablePages = 1800; // 1792 L3 tables plus the sparse upper levels.

    class Space {
    public:
        Space() = default;
        Space(const Space &) = delete;
        Space &operator=(const Space &) = delete;
        Task owner() const { return owner_; }
    private:
        friend class DodgeA830Smmu27;
        struct Page { uint64_t physical; volatile uint64_t *cpu; };
        DodgeA830Smmu27 *manager_{};
        Task owner_{};
        unsigned asid_{}, pageCount_{}, rangeCount_{};
        ArmSmmu4KTablePages provider_{};
        ArmSmmu4KLiveArena arena_{};
        ArmSmmu4KLiveState live_{};
        Page pages_[MaxTablePages];
        ArmSmmu4KRange ranges_[MaxRanges];
        Binding bindings_[MaxBindings]{};
    };

    DodgeA830Smmu27() = default;
    DodgeA830Smmu27(const DodgeA830Smmu27 &) = delete;
    DodgeA830Smmu27 &operator=(const DodgeA830Smmu27 &) = delete;

    // All methods are serialized by the driver's command gate. Space objects
    // and the manager live in kernel-owned storage, with stable addresses.
    Result start(const SmmuOps &);
    Result create(Space &, Task);
    Result activate(Space &, Task);
    Result park();
    Result destroy(Space &, Task);
    Result shutdown();
    bool ready() const { return enabled_ && !poisoned_; }
    bool poisoned() const { return poisoned_; }
    bool privilegedFenceStorage(uint64_t address, uint64_t bytes) const;
    bool privilegedCommandStorage(uint64_t address, uint64_t bytes) const;

    Result map(Space &, Task, uint64_t handle, const ArmSmmu4KRange *, size_t,
               const Backing &, bool *transferred);
    Result unmap(Space &, Task, uint64_t handle);
    const Binding *lookup(const Space &, Task, uint64_t handle) const;
    const Binding *bindings(const Space &, Task) const;

private:
    static int allocate(void *, uint64_t *, volatile uint64_t **);
    static volatile uint64_t *find(void *, uint64_t);
    static int overlaps(void *, uint64_t, uint64_t);
    static bool overlapsTables(const Space &, uint64_t, uint64_t);

    Result prepare(Space &, unsigned asid);
    ArmSmmu4KContextConfig context(const Space &) const;
    void retire(Space &);
    bool owns(const Space &space, Task task) const;
    bool touchesTables(uint64_t pa, uint64_t bytes) const;
    bool touchesResources(uint64_t pa, uint64_t bytes) const;
    Result checkAliases(const ArmSmmu4KRange *, size_t, uint64_t surface) const;
    Result update(Space &, const ArmSmmu4KRange *, size_t, bool map);
    Result switchTo(Space &);
    bool privilegedStorage(uint64_t, uint64_t, bool write) const;
    static unsigned rangeIndex(const Space &, uint64_t iova);

    SmmuOps ops_{};
    ArmSmmu4KRange unmapScratch_[MaxRanges];
    const ArmSmmu4KRange *pending_{};
    size_t pendingCount_{};
    ArmSmmu4KStreamState streams_{};
    Space anchor_;
    Space *spaces_[MaxSpaces]{};
    Space *active_{};
    uint64_t contextOffset_{};
    bool claimed_{}, enabled_{}, poisoned_{};
};

} // namespace DodgeGpu27
