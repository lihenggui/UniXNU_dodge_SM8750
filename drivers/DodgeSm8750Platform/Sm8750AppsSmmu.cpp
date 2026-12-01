#include "Sm8750AppsSmmu.h"
#include "Sm8750BoardMap.h"

namespace dodge::sm8750 {

namespace {
constexpr uint64_t AddressMask = 0x0000fffffffff000ull;
constexpr uint64_t IovaLimit = 1ull << 39;
constexpr uint64_t ValidPage = 3;
constexpr uint64_t LeafFlags = ValidPage | (1u << 2) | (1u << 6) | (3u << 8) |
                               (1u << 10) | (1u << 11) | (3ull << 53);
constexpr uint32_t SmrValid = 1u << 31, S2crType = 3u << 16, S2crFault = 2u << 16;
constexpr uint32_t FsrFaults = 0xc00001fe;
constexpr unsigned Width[] = {32, 36, 40, 42, 44, 48};

bool validPolls(unsigned polls) { return polls && polls <= MaxPolls; }
constexpr uint32_t smr(unsigned slot) { return 0x800 + slot * 4; }
constexpr uint32_t s2cr(unsigned slot) { return 0xc00 + slot * 4; }

bool empty(const TablePage &page) {
    for (auto entry : page.entries) if (entry) return false;
    return true;
}
}

Status AppsSmmu::geometry() {
    if (!regs_.has(0, 0x78) || !regs_.delay || !regs_.read64 || !regs_.write64)
        return Status::invalid;
    const uint32_t id0 = regs_.get(0x20), id1 = regs_.get(0x24), id2 = regs_.get(0x28);
    const uint32_t control = regs_.get(0);
    const unsigned stride = (id1 >> 31) ? 65536 : 4096;
    const unsigned pages = 1u << (((id1 >> 28) & 7) + 1);
    const unsigned banks = id1 & 0xff;
    const unsigned s2Banks = (id1 >> 16) & 0xff;
    const unsigned streams = id0 & 0xff;
    const unsigned va = (id2 >> 8) & 15, pa = (id2 >> 4) & 15;
    const unsigned sidBits = (id0 >> 9) & 15;

    if ((id0 & 0x48000000) != 0x48000000 || !(id2 & (1u << 12)) ||
        (control & ((1u << 10) | (1u << 3) | 1u)) != (1u << 10) || !sidBits ||
        va < 2 || va >= sizeof Width / sizeof Width[0] || pa >= sizeof Width / sizeof Width[0] ||
        !streams || !banks || banks > MaxBanks || banks > pages || s2Banks >= banks ||
        (pages + banks) * stride > board::AppsSmmu.bytes ||
        !regs_.has((pages + banks - 1) * stride, 0x7f8)) return Status::unsupported;
    // Qualcomm's APPS SMMU exposes at most 128 usable matching groups.
    const Geometry current{streams > MaxStreams ? MaxStreams : streams, banks, s2Banks,
                           stride, pages, pa, (1u << sidBits) - 1};
    if (geometry_.banks && (geometry_.streams != current.streams || geometry_.banks != current.banks ||
        geometry_.s2Banks != current.s2Banks || geometry_.stride != current.stride ||
        geometry_.pages != current.pages || geometry_.outputCode != current.outputCode ||
        geometry_.sidMask != current.sidMask)) return Status::conflict;
    geometry_ = current;
    return Status::ok;
}

bool AppsSmmu::poolOverlaps(uint64_t physical, uint64_t bytes) const {
    const board::Range request{physical, bytes};
    for (const auto *c : contexts_)
        if (c && request.overlaps({c->pool_.physical, uint64_t(c->pool_.count) * sizeof(TablePage)}))
            return true;
    return false;
}

Status AppsSmmu::checkPool(TablePool pool) const {
    const uint64_t bytes = uint64_t(pool.count) * sizeof(TablePage);
    const board::Range physical{pool.physical, bytes};
    const board::Range virtualRange{reinterpret_cast<uintptr_t>(pool.pages), bytes};
    if (!virtualRange.valid()) return Status::invalid;
    if (poolOverlaps(pool.physical, bytes)) return Status::conflict;
    for (const auto *active : contexts_) {
        if (!active) continue;
        if (active->dirty_) return Status::busy;
        if (virtualRange.overlaps({reinterpret_cast<uintptr_t>(active->pool_.pages),
                                   uint64_t(active->pool_.count) * sizeof(TablePage)})) return Status::conflict;
        for (unsigned page = 0; page < active->pool_.count; ++page) {
            if (!(active->leafTables_[page / 64] & (1ull << (page % 64)))) continue;
            for (auto entry : active->pool_.pages[page].entries)
                if (entry && physical.overlaps({entry & AddressMask, sizeof(TablePage)}))
                    return Status::conflict;
        }
    }
    return Status::ok;
}

Status AppsSmmu::allocate(SmmuContext &c, TablePool pool, unsigned polls) {
    if (!validPolls(polls) || !pool.pages || !pool.count || pool.count > SmmuContext::MaxPages ||
        ((reinterpret_cast<uintptr_t>(pool.pages) | pool.physical) & 4095)) return Status::invalid;
    const uint64_t bytes = uint64_t(pool.count) * sizeof(TablePage);
    if (!board::usableDram({pool.physical, bytes})) return Status::denied;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_) return Status::conflict;
    auto result = checkPool(pool);
    if (result != Status::ok) return result;
    result = geometry();
    if (result != Status::ok) return result;
    if (!fits(pool.physical, bytes, 1ull << Width[geometry_.outputCode])) return Status::unsupported;

    bool used[MaxBanks]{};
    bool asidUsed[256]{};
    for (unsigned i = 0; i < geometry_.streams; ++i) {
        const auto route = regs_.get(s2cr(i));
        if (!(regs_.get(smr(i)) & SmrValid) || (route & S2crType)) continue;
        const auto bank = route & 0xff;
        if (bank >= geometry_.banks) return Status::corrupt;
        used[bank] = true;
    }
    unsigned bank = geometry_.banks;
    for (unsigned i = 0; i < geometry_.banks; ++i) {
        const auto cb = bankOffset(i);
        const unsigned attr = geometry_.stride + i * 4;
        const bool configured = regs_.get(attr) || regs_.get(attr + 0x800) ||
                                regs_.get(cb) || (regs_.get(cb + 0x58) & FsrFaults);
        if (contexts_[i]) asidUsed[contexts_[i]->asid_] = true;
        if (configured || used[i]) {
            if (regs_.get(attr + 0x800) & 1 || regs_.get(cb + 0x30) & (1u << 31)) {
                const auto a0 = regs_.read64(regs_.context, cb + 0x20) >> 48;
                const auto a1 = regs_.read64(regs_.context, cb + 0x28) >> 48;
                if (a0 < 256) asidUsed[a0] = true;
                if (a1 < 256) asidUsed[a1] = true;
            } else {
                asidUsed[regs_.get(cb + 0x34) & 0xff] = true;
            }
        }
        // Bank zero is reserved for the firmware handoff.
        if (i && i >= geometry_.s2Banks && !contexts_[i] && !configured && !used[i] &&
            bank == geometry_.banks) bank = i;
    }
    unsigned asid = 1;
    while (asid < 256 && asidUsed[asid]) ++asid;
    if (bank == geometry_.banks || asid == 256) return Status::noSpace;

    c.owner_ = this;
    c.bank_ = bank;
    c.asid_ = asid;
    c.pool_ = pool;
    contexts_[bank] = &c;
    (void)newPage(c); // Page zero is the root of a fresh pool.
    result = program(c, polls);
    c.ready_ = result == Status::ok;
    return result;
}

Status AppsSmmu::program(SmmuContext &c, unsigned polls) {
    const auto cb = bankOffset(c.bank_);
    const auto attr = geometry_.stride + c.bank_ * 4;
    constexpr uint32_t cbar = 0x1f300, cba2r = 1;
    constexpr uint32_t tcr = (2u << 30) | (1u << 23) | 0x3500 | (64 - 39);
    const uint32_t tcr2 = (7u << 15) | (1u << 4) | geometry_.outputCode;
    const uint64_t asid = uint64_t(c.asid_) << 48;
    const uint64_t ttbr0 = asid | c.pool_.physical;
    constexpr uint32_t mair0 = 0xff44, sctlr = 0x1027;

    regs_.put(attr + 0x800, cba2r);
    regs_.put(attr, cbar);
    regs_.put(cb + 0x10, tcr2);
    regs_.put(cb + 0x30, tcr);
    regs_.write64(regs_.context, cb + 0x20, ttbr0);
    regs_.write64(regs_.context, cb + 0x28, asid);
    regs_.put(cb + 0x38, mair0);
    regs_.put(cb + 0x3c, 0);
    regs_.put(cb + 0x58, FsrFaults);
    const auto result = contextSync(c, polls);
    if (result != Status::ok) return result;
    if (regs_.get(attr) != cbar || regs_.get(attr + 0x800) != cba2r ||
        regs_.get(cb + 0x30) != tcr || (regs_.get(cb + 0x10) & ~0x60u) != tcr2 ||
        regs_.read64(regs_.context, cb + 0x20) != ttbr0 ||
        regs_.read64(regs_.context, cb + 0x28) != asid ||
        regs_.get(cb + 0x38) != mair0 || regs_.get(cb + 0x3c) || regs_.get(cb) ||
        (regs_.get(cb + 0x58) & FsrFaults)) return Status::ioError;
    regs_.put(cb, sctlr);
    deviceBarrier();
    return (regs_.get(cb) & ~0x1000u) == (sctlr & ~0x1000u) ? Status::ok : Status::ioError;
}

Status AppsSmmu::waitTlb(uint32_t offset, unsigned polls) const {
    for (unsigned i = 0; i < polls; ++i) {
        if (!(regs_.get(offset) & 1)) {
            deviceBarrier();
            return Status::ok;
        }
        regs_.wait();
    }
    return Status::timeout;
}

Status AppsSmmu::contextSync(SmmuContext &c, unsigned polls) {
    const auto cb = bankOffset(c.bank_);
    if (c.dirty_) {
        const auto drained = waitTlb(cb + 0x7f4, polls);
        if (drained != Status::ok) return drained;
    }
    c.dirty_ = true;
    deviceBarrier();
    regs_.put(cb + 0x610, c.asid_);
    regs_.put(cb + 0x7f0, UINT32_MAX);
    deviceBarrier();
    const auto result = waitTlb(cb + 0x7f4, polls);
    if (result == Status::ok) {
        c.dirty_ = false;
        for (unsigned i = 0; i < c.retireCount_; ++i) freePage(c, c.retired_[i]);
        c.retireCount_ = 0;
    }
    return result;
}

Status AppsSmmu::globalSync(unsigned polls) {
    const auto drained = waitTlb(0x74, polls);
    if (drained != Status::ok) return drained;
    deviceBarrier();
    regs_.put(0x68, UINT32_MAX);
    regs_.put(0x70, UINT32_MAX);
    deviceBarrier();
    return waitTlb(0x74, polls);
}

Status AppsSmmu::bindStream(SmmuContext &c, uint16_t sid, unsigned polls) {
    if (!validPolls(polls)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this || !c.ready_ || sid > geometry_.sidMask) return Status::invalid;
    if (c.dirty_) return Status::busy;
    auto result = geometry();
    if (result != Status::ok) return result;
    unsigned slot = geometry_.streams;
    for (unsigned i = 0; i < geometry_.streams; ++i) {
        const auto existing = regs_.get(smr(i));
        if (streams_[i].context && streams_[i].sid == sid) {
            if (streams_[i].context == &c && streams_[i].live) return globalSync(polls);
            return Status::conflict;
        }
        if (existing & SmrValid) {
            const auto mask = (existing >> 16) & geometry_.sidMask;
            if (!((existing ^ sid) & geometry_.sidMask & ~mask)) return Status::conflict;
        } else if (slot == geometry_.streams && !streams_[i].context) slot = i;
    }
    if (slot == geometry_.streams) return Status::noSpace;
    auto &lease = streams_[slot];
    lease = {&c, regs_.get(smr(slot)), regs_.get(s2cr(slot)), sid, false};
    regs_.put(s2cr(slot), c.bank_);
    if ((regs_.get(s2cr(slot)) & (S2crType | 0xff)) != c.bank_) return Status::ioError;
    deviceBarrier();
    regs_.put(smr(slot), SmrValid | sid);
    if (regs_.get(smr(slot)) != (SmrValid | sid)) return Status::ioError;
    lease.live = true;
    return globalSync(polls);
}

Status AppsSmmu::unroute(unsigned slot, unsigned polls) {
    auto &lease = streams_[slot];
    lease.live = false;
    regs_.put(s2cr(slot), S2crFault);
    if ((regs_.get(s2cr(slot)) & S2crType) != S2crFault) return Status::ioError;
    regs_.put(smr(slot), lease.oldSmr);
    if (regs_.get(smr(slot)) & SmrValid) return Status::ioError;
    const auto result = globalSync(polls);
    if (result != Status::ok) return result;
    regs_.put(s2cr(slot), lease.oldS2cr);
    deviceBarrier();
    if (regs_.get(s2cr(slot)) != lease.oldS2cr) return Status::ioError;
    lease = {};
    return Status::ok;
}

Status AppsSmmu::unbindStream(SmmuContext &c, uint16_t sid, unsigned polls) {
    if (!validPolls(polls)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this) return Status::invalid;
    for (unsigned i = 0; i < geometry_.streams; ++i)
        if (streams_[i].context == &c && streams_[i].sid == sid) return unroute(i, polls);
    return Status::missing;
}

Status AppsSmmu::release(SmmuContext &c, unsigned polls) {
    if (!validPolls(polls)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this) return Status::invalid;
    c.ready_ = false;
    for (unsigned i = 0; i < geometry_.streams; ++i) {
        if (streams_[i].context != &c) continue;
        const auto result = unroute(i, polls);
        if (result != Status::ok) return result;
    }
    const auto cb = bankOffset(c.bank_);
    regs_.put(cb, 0);
    deviceBarrier();
    if (regs_.get(cb)) return Status::ioError;
    const auto result = contextSync(c, polls);
    if (result != Status::ok) return result;
    regs_.write64(regs_.context, cb + 0x20, 0);
    regs_.write64(regs_.context, cb + 0x28, 0);
    const auto attr = geometry_.stride + c.bank_ * 4;
    regs_.put(attr, 0);
    regs_.put(attr + 0x800, 0);
    deviceBarrier();
    if (regs_.get(attr) || regs_.get(attr + 0x800) ||
        regs_.read64(regs_.context, cb + 0x20) || regs_.read64(regs_.context, cb + 0x28))
        return Status::ioError;
    contexts_[c.bank_] = nullptr;
    c.owner_ = nullptr;
    c.pool_ = {};
    for (auto &word : c.used_) word = 0;
    for (auto &word : c.leafTables_) word = 0;
    return Status::ok;
}

unsigned AppsSmmu::newPage(SmmuContext &c) {
    for (unsigned i = 0; i < c.pool_.count; ++i) {
        const uint64_t bit = 1ull << (i % 64);
        if (c.used_[i / 64] & bit) continue;
        c.used_[i / 64] |= bit;
        for (auto &entry : c.pool_.pages[i].entries) entry = 0;
        return i;
    }
    return c.pool_.count;
}

void AppsSmmu::freePage(SmmuContext &c, unsigned page) {
    const uint64_t mask = ~(1ull << (page % 64));
    c.used_[page / 64] &= mask;
    c.leafTables_[page / 64] &= mask;
}

Status AppsSmmu::walk(SmmuContext &c, uint64_t iova, Walk &path) const {
    path = {{0, 0, 0}, {unsigned(iova >> 30), unsigned((iova >> 21) & 511),
                       unsigned((iova >> 12) & 511)}, 1};
    for (unsigned level = 0; level < 2; ++level) {
        const auto entry = c.pool_.pages[path.pages[level]].entries[path.index[level]];
        if (!entry) return Status::missing;
        const uint64_t physical = entry & AddressMask;
        if ((entry & ~AddressMask) != ValidPage || physical <= c.pool_.physical) return Status::corrupt;
        const auto child = (physical - c.pool_.physical) >> 12;
        if (child >= c.pool_.count || !(c.used_[child / 64] & (1ull << (child % 64))) ||
            child == path.pages[level]) return Status::corrupt;
        path.pages[path.depth++] = unsigned(child);
    }
    return Status::ok;
}

Status AppsSmmu::mapPage(SmmuContext &c, uint64_t iova, uint64_t physical,
                         PageAccess access, unsigned polls) {
    if (!validPolls(polls) || iova >= IovaLimit || ((iova | physical) & 4095) ||
        (access != PageAccess::readOnly && access != PageAccess::readWrite)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this || !c.ready_) return Status::invalid;
    if (c.dirty_) return Status::busy;
    if (!board::usableDram({physical, 4096}) || !fits(physical, 4096, 1ull << Width[geometry_.outputCode]) ||
        poolOverlaps(physical, 4096)) return Status::denied;

    Walk path;
    const auto result = walk(c, iova, path);
    if (result != Status::ok && result != Status::missing) return result;
    const auto previous = path.depth;
    for (; path.depth < 3; ++path.depth) {
        const auto page = newPage(c);
        if (page == c.pool_.count) {
            while (path.depth > previous) freePage(c, path.pages[--path.depth]);
            return Status::noSpace;
        }
        path.pages[path.depth] = page;
    }
    const auto leafPage = path.pages[2];
    auto &leaf = c.pool_.pages[leafPage].entries[path.index[2]];
    if (leaf) return Status::conflict;
    leaf = physical | LeafFlags | (access == PageAccess::readOnly ? 1u << 7 : 0);
    c.leafTables_[leafPage / 64] |= 1ull << (leafPage % 64);
    for (unsigned level = 2; level >= previous; --level) {
        deviceBarrier();
        const uint64_t next = c.pool_.physical + uint64_t(path.pages[level]) * sizeof(TablePage);
        c.pool_.pages[path.pages[level - 1]].entries[path.index[level - 1]] = next | ValidPage;
    }
    return contextSync(c, polls);
}

Status AppsSmmu::unmapPage(SmmuContext &c, uint64_t iova, unsigned polls) {
    if (!validPolls(polls) || iova >= IovaLimit || (iova & 4095)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this || !c.ready_) return Status::invalid;
    if (c.dirty_) return Status::busy;
    Walk path;
    const auto result = walk(c, iova, path);
    if (result != Status::ok) return result;
    auto &leaf = c.pool_.pages[path.pages[2]].entries[path.index[2]];
    if (!leaf) return Status::missing;
    leaf = 0;
    for (unsigned level = 2; level > 0; --level) {
        if (!empty(c.pool_.pages[path.pages[level]])) break;
        c.pool_.pages[path.pages[level - 1]].entries[path.index[level - 1]] = 0;
        c.retired_[c.retireCount_++] = path.pages[level];
    }
    return contextSync(c, polls);
}

Status AppsSmmu::synchronize(SmmuContext &c, unsigned polls) {
    if (!validPolls(polls)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this || !c.ready_) return Status::invalid;
    return contextSync(c, polls);
}

Status AppsSmmu::translate(SmmuContext &c, uint64_t iova, uint64_t &physical) {
    if (iova >= IovaLimit) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this || !c.ready_) return Status::invalid;
    if (c.dirty_) return Status::busy;
    Walk path;
    const auto result = walk(c, iova, path);
    if (result != Status::ok) return result;
    const uint64_t leaf = c.pool_.pages[path.pages[2]].entries[path.index[2]];
    if ((leaf & 3) != ValidPage) return leaf ? Status::corrupt : Status::missing;
    physical = (leaf & AddressMask) | (iova & 4095);
    return Status::ok;
}

Status AppsSmmu::contextBank(SmmuContext &c, unsigned &bank) {
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (c.owner_ != this) return Status::invalid;
    bank = c.bank_;
    return Status::ok;
}

} // namespace dodge::sm8750
