// SPDX-License-Identifier: MIT
#pragma once

#include "DodgeA830RecoveryFence27.h"
#include "DodgeA830Ring27.h"
#include "DodgeA830Smmu27.h"
#include "NativeAdrenoABI.h"

namespace DodgeGpu27 {

struct SurfaceImport {
    Backing backing;
    const ArmSmmu4KRange *ranges;
    size_t count;
};
struct SubmitView {
    Task task;
    const DodgeA830Smmu27::Space *space;
    uint64_t queue, sequence;
    const NativeAdrenoAbiSubmitBuffer *buffers;
    const NativeAdrenoAbiSubmitAccess *accesses;
    unsigned bufferCount, accessCount;
    bool complete;
};
struct SealedSubmit {
    Backing commands;
    IndirectBuffer ibs[NativeAdrenoAbiMaxBuffers];
    uint64_t writtenHandles[DodgeA830Smmu27::MaxBindings];
    unsigned ibCount, writeCount;
    bool allWritesKnown;
};

struct SubmitOps {
    void *cookie;
    // Acquire through the caller's IOSurface client namespace. The global
    // IOSurface numeric ID alone conveys no authority. Return wired pages.
    Result (*importSurface)(void *, Task, uint32_t id, uint64_t iova, unsigned permissions, SurfaceImport *);
    // Validate the queue on this connection and select its preferred ring.
    bool (*queueRing)(void *, Task, const DodgeA830Smmu27::Space &, uint64_t queue, unsigned *ring);
    // Validate and seal all PM4 and nested references in private, GPU-RO
    // storage. Enforce CP protection, task ownership and cache visibility.
    // Each writtenHandles entry certifies a writer. allWritesKnown certifies
    // that the list accounts for every potential surface write.
    // The command lease owns any producer/cache grants and remains held until
    // acquire() succeeds or stopAndDrain() has proved that the GPU is idle.
    Result (*seal)(void *, const SubmitView &, SealedSubmit *);
    // Perform CPU visibility work for completed DMA before fence publication.
    Result (*acquire)(void *, const DodgeA830Smmu27::Space &, void *commandLease);
    // Read the BR cache-clean timestamp and ring RPTR with device ordering.
    Result (*readRing)(void *, unsigned ring, uint32_t *read, uint32_t *timestamp);
    // Cache-clean the newly staged circular span, then do the fenced WPTR write.
    // A failure may have run some or all of the span.
    Result (*kick)(void *, unsigned ring, uint32_t start, uint32_t end);
    uint64_t (*nowUs)(void *);
    bool (*preemptPending)(void *);
    // Stop command fetch and drain DMA. Reinitialize CP and both BR/BV records
    // to zero without dropping the published service, bank lease or VM objects.
    Result (*stopAndDrain)(void *);
    Result (*restart)(void *, bool dualRing);
    // Return the retained IOMemoryDescriptor for the same wired status page.
    void *(*retainStatusDescriptor)(void *);
    RingMemory rings[2];
    NativeAdrenoSharedStatus *kernelStatusPage; // Writable kernel alias of one dedicated 4 KiB page.
    uint64_t hangUs, preemptUs;
    bool dualRing, irqRetire;
};

struct StatusMapping {
    void *descriptor;
    uint32_t options;
    size_t bytes;
};

class DodgeA830Submit27 {
public:
    class Client {
    public:
        Client() = default;
        Client(const Client &) = delete;
        Client &operator=(const Client &) = delete;
    private:
        friend class DodgeA830Submit27;
        DodgeA830Smmu27::Space vm_;
        uintptr_t identity_{};
        unsigned inFlight_{};
    };

    DodgeA830Submit27() = default;
    DodgeA830Submit27(const DodgeA830Submit27 &) = delete;
    DodgeA830Submit27 &operator=(const DodgeA830Submit27 &) = delete;

    // User methods, kernel callbacks and IRQ retirement run on the command gate.
    // Display watch registration/arming can run on the display workloop.
    Result start(const DodgeA830Board27 &, DodgeA830Smmu27 &, const SubmitOps &);
    Result stop();
    // Terminal device removal. Retains resources if DMA quiescence cannot be proved.
    Result shutdown();
    Result open(Client &, Task);
    Result close(Client &, Task);
    // Kernel entry for already authorized, wired ordinary BO backing.
    // Keeps the lease with the caller on a null output, denied task or surface
    // backing. A well-formed call passes ownership to the driver.
    Result mapBuffer(Client &, Task, const ArmSmmu4KRange *, size_t, const Backing &, uint64_t *handle);
    Result importSurface(Client &, Task, uint32_t id, uint64_t iova, unsigned permissions, uint64_t *handle);
    Result unmap(Client &, Task, uint64_t handle);

    // Wire buffers must be the IOKit-owned input/output copies, with stable
    // contents through dispatch. Authorization uses the actual invoking task.
    Result dispatch(Client &, Task, unsigned selector, const void *input, size_t inputBytes,
                    void *output, size_t outputBytes);
    Result mapStatus(const Client &, Task, uint32_t type, StatusMapping *) const;
    Result poll();
    Result fault(bool preemptionFailed);
    bool producer(uint64_t surface, SurfaceFence &out) const;
    void backingDestroyed(uint64_t surface) { surfaces_.backingDestroyed(surface); }
    DodgeA830RecoveryFence27 &displayWatch() { return watch_; }

private:
    static constexpr unsigned FifoDepth = 16, HistoryLength = 256;
    struct Write { uint64_t surface; bool verified; };
    struct Job {
        Client *client;
        Backing commands;
        uint64_t started;
        uint32_t fence;
        unsigned writeCount;
        Write writes[DodgeA830Smmu27::MaxBindings];
    };
    struct Fifo {
        DodgeA830Ring27 hardware;
        Job jobs[FifoDepth];
        unsigned head{}, count{};
        uint32_t gpuDone{}, retired{};
    };
    struct Outcome { uintptr_t client; uint32_t fence; Result result; };

    bool owns(const Client &, Task) const;
    Result map(Client &, Task, const ArmSmmu4KRange *, size_t, const Backing &, uint64_t *);
    Result submit(Client &, Task, const NativeAdrenoAbiSubmit &, const NativeAdrenoAbiSubmitManifest *, uint64_t *);
    Result wait(Client &, uint64_t fence, uint64_t timeoutNs);
    Result fenceOutcome(const Client &, uint64_t) const;
    Result sample(unsigned ring, uint32_t *read);
    void beginRecovery();
    Result drain();
    Result restore();
    void finish(unsigned ring, Result);
    void writeTargets(Client &, Task, Job &);
    void writeTarget(Job &, uint64_t, bool);
    void publish(bool recovery = false);
    static bool expired(uint64_t now, uint64_t start, uint64_t limit);

    DodgeA830Smmu27 *smmu_{};
    SubmitOps ops_{};
    SurfaceGenTable surfaces_;
    DodgeA830RecoveryFence27 watch_;
    Fifo fifo_[2];
    Outcome history_[HistoryLength]{};
    NativeAdrenoAbiSubmitManifest request_;
    NativeAdrenoAbiSubmitAccess accesses_[NativeAdrenoAbiMaxManifestLegacyAccesses];
    SealedSubmit sealed_;
    uint64_t closing_[DodgeA830Smmu27::MaxBindings];
    Client *clients_[DodgeA830Smmu27::MaxSpaces]{};
    Client *active_{};
    uintptr_t nextClient_{};
    uint64_t nextHandle_{}, preemptSince_{};
    uint32_t issued_{}, faults_{}, suspends_{}, recoveryEpoch_{};
    unsigned clientCount_{};
    bool attached_{}, recovering_{}, drained_{}, removing_{}, singleRing_{}, preemptTiming_{};
};

} // namespace DodgeGpu27
