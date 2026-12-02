// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeAa569Panel.h"

namespace dodge_display27 {

class DodgeDpuScanout {
public:
    static constexpr uint64_t kMdpBase = 0x0ae00000, kAppsSmmuBase = 0x15000000;
    static constexpr uint32_t kMdssStream = 0x800, kMdssStreamMask = 0x2;
    static constexpr unsigned kSlotCount = 4, kPageBytes = 4096;
    static constexpr uint32_t kSlotBytes = 32u << 20;
    static constexpr size_t kTableBytes = (1 + kSlotCount * (kSlotBytes >> 21)) * kPageBytes;
    static constexpr int kNoSlot = -1;

    enum class Layout { LinearBgra8888, TiledBgra8888 };
    struct Surface {
        // Canonical backing identity, shared by any IOSurface aliases.
        uint64_t allocation;
        uint32_t width, height;
        uint64_t stride, bytes, descriptorBytes;
        Layout layout;
    };

    struct Route {
        // Board-owned, verified command-mode route (with DSC, mixers and tear checks
        // already configured). A second VIG may supply the rest of the line.
        uint32_t ctl, vig[2], firstWidth;
        uint32_t contextBankOffset; // Offset of the exclusively owned MDSS Stage-1 bank.
        uint32_t iovaBase;
        bool tiledFetch;
    };

    struct Tables {
        uint64_t *entries;
        uint64_t physical;
        size_t bytes;
    };

    struct Edges {
        // The latest TE plus a pair captured together by this route's pingpong
        // transfer-complete IRQ. The pair survives later TE interrupts.
        uint64_t teNs, doneNs, doneTeNs;
    };

    struct Io {
        void *context;
        bool (*acquireRoute)(void *, const Route &); // Verify both SIDs and acquire with fetch drained.
        void (*releaseRoute)(void *);
        bool (*enableFetch)(void *, bool); // Enabling arms the route for CTL_START; disabling drains DMA.
        uint32_t (*read32)(void *, uint64_t);
        void (*write32)(void *, uint64_t, uint32_t);
        void (*barrier)(void *);
        void (*cleanTables)(void *, const void *, size_t);
        bool (*physicalPage)(void *, uint64_t allocation, uint32_t page, uint64_t &physical);
        Edges (*sampleEdges)(void *);
    };

    struct Latch {
        uint64_t teNs, doneNs;
        int shown, previous;
    };

    DodgeDpuScanout(Io io, Route route, Tables tables) : io_(io), route_(route), tables_(tables) {}
    bool start();
    bool park();
    bool stop();

    static bool surfaceBytes(const Surface &surface, uint64_t &bytes);
    bool supports(const Surface &surface) const;
    int stage(const Surface &surface);
    void release(int slot);
    bool commit(int slot, uint64_t nowNs);
    bool complete(const Edges &edges, uint64_t nowNs, Latch &latch);
    bool faulted() const;
    Edges sampleEdges() const { return io_.sampleEdges(io_.context); }

private:
    bool validConfiguration() const;
    bool validContextBank() const;
    bool flushTlb();
    void restoreBank();
    void programPipe(uint32_t pipe, uint32_t x, uint32_t width, const Surface &surface, uint32_t iova);
    uint64_t bank() const { return kAppsSmmuBase + route_.contextBankOffset; }
    uint32_t iova(int slot) const { return route_.iovaBase + static_cast<uint32_t>(slot) * kSlotBytes; }
    uint64_t *slotTable(int slot) const
    {
        return tables_.entries + (kPageBytes + static_cast<unsigned>(slot) * (kSlotBytes / 512)) / 8;
    }

    Io io_;
    Route route_;
    Tables tables_;
    Surface slots_[kSlotCount] = {};
    uint32_t oldRegisters_[5] = {};
    uint32_t oldSctlr_ = 0;
    bool started_ = false, fetching_ = false, fetchReady_ = false;
    int armed_ = kNoSlot, front_ = kNoSlot;
    uint64_t armedAt_ = 0;
    Edges baseline_ = {};
};

} // namespace dodge_display27
