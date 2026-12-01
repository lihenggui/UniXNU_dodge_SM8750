#pragma once

#include "Sm8750Io.h"

namespace dodge::sm8750 {

struct alignas(4096) TablePage {
    uint64_t entries[512];
};
static_assert(sizeof(TablePage) == 4096);

struct TablePool {
    TablePage *pages;
    uint64_t physical;
    unsigned count;
};

enum class PageAccess { readOnly, readWrite };
class AppsSmmu;

// Keep the context object and its coherent table pool alive until release
// succeeds. The pool is an exclusive, pinned DMA allocation.
class SmmuContext {
public:
    SmmuContext() = default;
    SmmuContext(const SmmuContext &) = delete;
    SmmuContext &operator=(const SmmuContext &) = delete;

private:
    friend class AppsSmmu;
    static constexpr unsigned MaxPages = 256;
    AppsSmmu *owner_ = nullptr;
    TablePool pool_{};
    uint64_t used_[MaxPages / 64]{};
    uint64_t leafTables_[MaxPages / 64]{};
    unsigned bank_ = 0, asid_ = 0;
    unsigned retired_[2]{}, retireCount_ = 0;
    bool ready_ = false, dirty_ = false;
};

class AppsSmmu {
public:
    explicit AppsSmmu(Mmio regs) : regs_(regs) {}
    // A 39-bit input range with three levels of 4 KiB tables. Operates
    // within firmware's enabled, fault-on-unmatched APPS SMMU configuration.
    // If programming fails after reserving the context, call release().
    Status allocate(SmmuContext &context, TablePool pool, unsigned polls);
    Status release(SmmuContext &context, unsigned polls);
    Status bindStream(SmmuContext &context, uint16_t streamId, unsigned polls);
    Status unbindStream(SmmuContext &context, uint16_t streamId, unsigned polls);
    Status mapPage(SmmuContext &context, uint64_t iova, uint64_t physical,
                   PageAccess access, unsigned polls);
    // Quiesce relevant DMA before unmapping. On a TLB timeout, retain the
    // unmapped backing page until synchronize() or release() succeeds.
    Status unmapPage(SmmuContext &context, uint64_t iova, unsigned polls);
    Status synchronize(SmmuContext &context, unsigned polls);
    Status translate(SmmuContext &context, uint64_t iova, uint64_t &physical);
    Status contextBank(SmmuContext &context, unsigned &bank);

private:
    static constexpr unsigned MaxBanks = 128, MaxStreams = 128;
    struct Geometry { unsigned streams, banks, s2Banks, stride, pages, outputCode, sidMask; };
    struct Stream {
        SmmuContext *context;
        uint32_t oldSmr, oldS2cr;
        uint16_t sid;
        bool live;
    };
    struct Walk { unsigned pages[3], index[3], depth; };
    Status geometry();
    uint32_t bankOffset(unsigned bank) const { return (geometry_.pages + bank) * geometry_.stride; }
    Status program(SmmuContext &c, unsigned polls);
    Status contextSync(SmmuContext &c, unsigned polls);
    Status globalSync(unsigned polls);
    Status waitTlb(uint32_t offset, unsigned polls) const;
    Status unroute(unsigned slot, unsigned polls);
    Status walk(SmmuContext &c, uint64_t iova, Walk &path) const;
    unsigned newPage(SmmuContext &c);
    void freePage(SmmuContext &c, unsigned page);
    bool poolOverlaps(uint64_t physical, uint64_t bytes) const;
    Status checkPool(TablePool pool) const;

    Mmio regs_;
    TryLock lock_;
    Geometry geometry_{};
    SmmuContext *contexts_[MaxBanks]{};
    Stream streams_[MaxStreams]{};
};

} // namespace dodge::sm8750
