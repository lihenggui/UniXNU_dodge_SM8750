// SPDX-License-Identifier: MIT
#include "DodgeA830Smmu27.h"

namespace DodgeGpu27 {
namespace {
Result translate(ArmSmmu4KStatus status)
{
    switch (status) {
    case ArmSmmu4KSuccess: return Result::Ok;
    case ArmSmmu4KArgument: case ArmSmmu4KBadRange: return Result::Invalid;
    case ArmSmmu4KOverlap: return Result::Alias;
    case ArmSmmu4KCapacity: case ArmSmmu4KBudget: return Result::Capacity;
    case ArmSmmu4KUnsupported: return Result::Unsupported;
    case ArmSmmu4KBusy: return Result::Busy;
    case ArmSmmu4KTimeout: return Result::Timeout;
    default: return Result::Fault;
    }
}

bool intersects(uint64_t a, uint64_t aSize, uint64_t b, uint64_t bSize)
{
    return a <= b ? b - a < aSize : a - b < bSize;
}

bool samePages(const ArmSmmu4KRange *a, size_t na, const ArmSmmu4KRange *b, size_t nb)
{
    size_t i = 0, j = 0;
    uint64_t ai = 0, bj = 0;
    while (i < na && j < nb) {
        if (a[i].physical + ai != b[j].physical + bj ||
            a[i].writeback != b[j].writeback || a[i].shareability != b[j].shareability)
            return false;
        const uint64_t step = a[i].bytes - ai < b[j].bytes - bj ? a[i].bytes - ai : b[j].bytes - bj;
        ai += step;
        bj += step;
        if (ai == a[i].bytes) { ++i; ai = 0; }
        if (bj == b[j].bytes) { ++j; bj = 0; }
    }
    return i == na && j == nb;
}
}

int DodgeA830Smmu27::allocate(void *cookie, uint64_t *physical, volatile uint64_t **mapping)
{
    auto &space = *static_cast<Space *>(cookie);
    auto &smmu = *space.manager_;
    if (space.pageCount_ == MaxTablePages) return 1;
    if (smmu.ops_.allocate(smmu.ops_.cookie, physical, mapping)) return 1;
    if (!*mapping || (reinterpret_cast<uintptr_t>(*mapping) & 7) ||
        !*physical || (*physical & (PageBytes - 1)) ||
        *physical >= (UINT64_C(1) << smmu.ops_.outputBits) ||
        overlaps(&space, *physical, PageBytes) || smmu.touchesTables(*physical, PageBytes) ||
        smmu.touchesResources(*physical, PageBytes)) {
        smmu.ops_.free(smmu.ops_.cookie, *physical, *mapping);
        return 1;
    }
    for (unsigned i = 0; i < PageBytes / sizeof(uint64_t); ++i) (*mapping)[i] = 0;
    space.pages_[space.pageCount_++] = {*physical, *mapping};
    return 0;
}

volatile uint64_t *DodgeA830Smmu27::find(void *cookie, uint64_t physical)
{
    auto &space = *static_cast<Space *>(cookie);
    for (unsigned i = 0; i < space.pageCount_; ++i)
        if (space.pages_[i].physical == physical) return space.pages_[i].cpu;
    return nullptr;
}

int DodgeA830Smmu27::overlaps(void *cookie, uint64_t physical, uint64_t bytes)
{
    return overlapsTables(*static_cast<Space *>(cookie), physical, bytes);
}

bool DodgeA830Smmu27::overlapsTables(const Space &space, uint64_t physical, uint64_t bytes)
{
    for (unsigned i = 0; i < space.pageCount_; ++i)
        if (intersects(physical, bytes, space.pages_[i].physical, PageBytes)) return 1;
    return 0;
}

bool DodgeA830Smmu27::touchesTables(uint64_t pa, uint64_t bytes) const
{
    if (overlapsTables(anchor_, pa, bytes)) return true;
    for (auto *space : spaces_)
        if (space && overlapsTables(*space, pa, bytes)) return true;
    const auto *upper = ops_.upper;
    return upper && upper->arena->pages->overlaps(upper->arena->pages->cookie, pa, bytes);
}

bool DodgeA830Smmu27::touchesResources(uint64_t pa, uint64_t bytes) const
{
    for (size_t i = 0; i < pendingCount_; ++i)
        if (intersects(pa, bytes, pending_[i].physical, pending_[i].bytes)) return true;
    for (auto *space : spaces_)
        if (space)
            for (unsigned i = 0; i < space->rangeCount_; ++i)
                if (intersects(pa, bytes, space->ranges_[i].physical, space->ranges_[i].bytes)) return true;
    const auto *upper = ops_.upper;
    if (upper)
        for (size_t i = 0; i < upper->count; ++i)
            if (intersects(pa, bytes, upper->ranges[i].physical, upper->ranges[i].bytes)) return true;
    return false;
}

Result DodgeA830Smmu27::prepare(Space &space, unsigned asid)
{
    space.manager_ = this;
    space.asid_ = asid;
    space.provider_ = {&space, allocate, find, overlaps};
    uint64_t root = 0;
    volatile uint64_t *mapping = nullptr;
    if (allocate(&space, &root, &mapping)) return Result::Capacity;
    space.arena_ = {{48, ops_.outputBits, root, (ClientVaEnd - ClientVaStart) / PageBytes},
                    ClientVaStart, ClientVaEnd - ClientVaStart, 0, &space.provider_, nullptr, 0};
    auto result = ArmSmmu4KLivePrepare(&space.arena_, &space.live_);
    if (result != ArmSmmu4KSuccess) return translate(result);
    if (ops_.publish(ops_.cookie, mapping, PageBytes)) return Result::Fault;
    return Result::Ok;
}

ArmSmmu4KContextConfig DodgeA830Smmu27::context(const Space &space) const
{
    ArmSmmu4KContextConfig config{};
    config.lower = &space.arena_.config;
    config.lower_tables = &space.live_.tables;
    if (ops_.upper) {
        config.upper = &ops_.upper->arena->config;
        config.upper_tables = &ops_.upper->state->tables;
    }
    config.asid = space.asid_;
    config.coherent_walk = ops_.coherentWalk;
    config.ttbr0_switched = 1;
    return config;
}

Result DodgeA830Smmu27::start(const SmmuOps &ops)
{
    if (claimed_) return Result::Busy;
    if (!ops.claim || !ops.release || !ops.quiesce || !ops.resetAndDrain ||
        !ops.allocate || !ops.free || !ops.publish || !ops.io.read32 || !ops.io.read64 ||
        !ops.io.write32 || !ops.io.write64 || !ops.io.barrier ||
        ops.io.register_bytes < boardFacts().windows[Smmu].bytes ||
        !ops.firstAsid || ops.firstAsid > 65535 - MaxSpaces ||
        (ops.outputBits != 36 && ops.outputBits != 40 && ops.outputBits != 42 &&
         ops.outputBits != 44 && ops.outputBits != 48) ||
        (ops.upper && (!ops.upper->arena || !ops.upper->state || !ops.upper->arena->pages ||
                       !ops.upper->arena->pages->overlaps || (ops.upper->count && !ops.upper->ranges))))
        return Result::Invalid;

    auto result = ops.claim(ops.cookie, ops.firstAsid, MaxSpaces + 1);
    if (result != Result::Ok) return result;
    ops_ = ops;
    claimed_ = true;
    result = ops_.quiesce(ops_.cookie);
    if (result == Result::Ok) result = prepare(anchor_, ops_.firstAsid);
    if (result != Result::Ok) { shutdown(); return result; }

    const auto &facts = boardFacts();
    const ArmSmmu4KStream routes[] = {{facts.gpuSlot, facts.gpuSid}, {facts.lpacSlot, facts.lpacSid}};
    ArmSmmu4KStreamResult streamResult{};
    auto status = ArmSmmu4KCheckFaultedStreams(&ops_.io, routes, 2, facts.gpuBank, &streamResult);
    if (status != ArmSmmu4KSuccess) { shutdown(); return translate(status); }
    auto config = context(anchor_);
    const ArmSmmu4KLiveRegion lower{&anchor_.arena_, &anchor_.live_, nullptr, 0};
    ArmSmmu4KLiveResult audited{};
    status = ArmSmmu4KLiveAuditContext(&config, &lower, ops_.upper, &audited);
    if (status != ArmSmmu4KSuccess) { shutdown(); return translate(status); }

    uint32_t id1 = 0;
    auto &io = ops_.io;
    if (io.read32(io.cookie, 0x24, &id1)) { shutdown(); return Result::Fault; }
    const unsigned stride = id1 >> 31 ? 16 : 12;
    const unsigned banks = id1 & 255;
    const uint64_t pages = UINT64_C(1) << (((id1 >> 28) & 7) + 1);
    const uint64_t cb = (pages + facts.gpuBank) << stride;
    uint32_t control = 0;
    if (facts.gpuBank >= banks || facts.gpuBank < ((id1 >> 16) & 255) ||
        (2 * pages << stride) > io.register_bytes ||
        cb + 8 > io.register_bytes || io.read32(io.cookie, cb, &control) || control)
    { shutdown(); return Result::Fault; }

    // The lease prevents concurrent bank changes while the disabled bank receives ACTLR.
    if (io.write32(io.cookie, cb + 4, facts.actlr) || io.barrier(io.cookie))
    { shutdown(); return Result::Fault; }

    ArmSmmu4KProgramResult programmed{};
    status = ArmSmmu4KProgramDisabledContext(&io, facts.gpuBank, &config, MaxPolls, &programmed);
    if (status != ArmSmmu4KSuccess) {
        poisoned_ = programmed.writes && programmed.must_retain_tables;
        shutdown();
        return translate(status);
    }
    enabled_ = true;
    contextOffset_ = programmed.context_offset;
    active_ = &anchor_;
    status = ArmSmmu4KAttachStreams(&io, &streams_, routes, 2, facts.gpuBank, &config, &streamResult);
    if (status != ArmSmmu4KSuccess) {
        poisoned_ = streams_.attempted;
        shutdown();
    }
    return translate(status);
}

bool DodgeA830Smmu27::owns(const Space &space, Task task) const
{
    return task && space.manager_ == this && space.owner_ == task;
}

Result DodgeA830Smmu27::create(Space &space, Task task)
{
    if (!ready()) return Result::NotReady;
    if (!task || space.manager_) return Result::Invalid;
    for (unsigned i = 0; i < MaxSpaces; ++i) {
        if (spaces_[i]) continue;
        auto result = prepare(space, ops_.firstAsid + i + 1);
        if (result != Result::Ok) { retire(space); return result; }
        space.live_.context_offset = contextOffset_;
        space.live_.detached = 1;
        space.owner_ = task;
        spaces_[i] = &space;
        return Result::Ok;
    }
    return Result::Capacity;
}

Result DodgeA830Smmu27::switchTo(Space &space)
{
    if (active_ == &space) return Result::Ok;
    auto result = ops_.quiesce(ops_.cookie);
    if (result != Result::Ok) return result;
    const auto config = context(anchor_);
    ArmSmmu4KStreamResult observed{};
    auto status = ArmSmmu4KObserveOwnedStreams(&ops_.io, &streams_, &config, &observed);
    if (status != ArmSmmu4KSuccess) { poisoned_ = true; return translate(status); }
    ArmSmmu4KProgramResult switched{};
    const auto ttbr = (uint64_t(space.asid_) << 48) | space.arena_.config.table_physical;
    status = ArmSmmu4KWriteContextTtbr0(&ops_.io, contextOffset_, ttbr, &switched);
    if (status != ArmSmmu4KSuccess) { poisoned_ = true; return translate(status); }
    active_ = &space;
    return Result::Ok;
}

Result DodgeA830Smmu27::activate(Space &space, Task task)
{
    if (!ready()) return Result::NotReady;
    if (!owns(space, task)) return Result::Denied;
    return switchTo(space);
}

Result DodgeA830Smmu27::park()
{
    return ready() ? switchTo(anchor_) : Result::NotReady;
}

unsigned DodgeA830Smmu27::rangeIndex(const Space &space, uint64_t iova)
{
    unsigned lo = 0, hi = space.rangeCount_;
    while (lo < hi) {
        const unsigned mid = lo + (hi - lo) / 2;
        if (space.ranges_[mid].iova < iova) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

Result DodgeA830Smmu27::checkAliases(const ArmSmmu4KRange *ranges, size_t count, uint64_t surface) const
{
    for (size_t i = 0; i < count; ++i) {
        const auto &candidate = ranges[i];
        if (touchesTables(candidate.physical, candidate.bytes)) return Result::Alias;
        for (size_t j = 0; j < i; ++j)
            if (intersects(candidate.physical, candidate.bytes, ranges[j].physical, ranges[j].bytes))
                return Result::Alias;
        if (ops_.upper)
            for (size_t j = 0; j < ops_.upper->count; ++j)
                if (intersects(candidate.physical, candidate.bytes,
                               ops_.upper->ranges[j].physical, ops_.upper->ranges[j].bytes))
                    return Result::Alias;
    }
    for (auto *space : spaces_) {
        if (!space) continue;
        for (const auto &binding : space->bindings_) {
            if (!binding.handle) continue;
            const auto *existing = space->ranges_ + rangeIndex(*space, binding.iova);
            if (surface && binding.backing.surface == surface) {
                if (!samePages(ranges, count, existing, binding.ranges)) return Result::Alias;
                continue;
            }
            for (unsigned i = 0; i < binding.ranges; ++i)
                for (size_t j = 0; j < count; ++j)
                    if (intersects(existing[i].physical, existing[i].bytes, ranges[j].physical, ranges[j].bytes))
                        return Result::Alias;
        }
    }
    return Result::Ok;
}

Result DodgeA830Smmu27::update(Space &space, const ArmSmmu4KRange *changes, size_t count, bool map)
{
    // Keep the edited TTBR0 detached for the entire transaction. The bank's
    // immutable TTBR1 and anchor share a reserved ASID.
    auto result = active_ == &space ? switchTo(anchor_) : ops_.quiesce(ops_.cookie);
    if (result != Result::Ok) return result;
    const auto &facts = boardFacts();
    const auto config = context(space);
    const ArmSmmu4KLiveRegion region{&space.arena_, &space.live_, space.ranges_, space.rangeCount_};
    const ArmSmmu4KLiveVisibility visibility{ops_.cookie, ops_.publish};
    ArmSmmu4KLiveResult updated{};
    if (map) { pending_ = changes; pendingCount_ = count; }
    const auto status = map ? ArmSmmu4KLiveMapContextBatchExclusive(&ops_.io, facts.gpuBank, &config, &region,
        ops_.upper, 0, &visibility, changes, count, MaxPolls, &updated) :
        ArmSmmu4KLiveUpdateContextBatch(&ops_.io, facts.gpuBank, &config, &region,
        ops_.upper, 0, &visibility, changes, count, 0, MaxPolls, &updated);
    pending_ = nullptr;
    pendingCount_ = 0;
    if (space.live_.poisoned || (ops_.upper && ops_.upper->state->poisoned)) poisoned_ = true;
    return translate(status);
}

Result DodgeA830Smmu27::map(Space &space, Task task, uint64_t handle, const ArmSmmu4KRange *ranges,
                           size_t count, const Backing &backing, bool *transferred)
{
    if (!transferred) return Result::Invalid;
    *transferred = false;
    if (!ready()) return Result::NotReady;
    if (!owns(space, task)) return Result::Denied;
    if (!handle || !ranges || !count || !backing.lease || !backing.release) return Result::Invalid;
    if (count > MaxRanges - space.rangeCount_) return Result::Capacity;
    Binding *slot = nullptr;
    for (auto &binding : space.bindings_) {
        if (binding.handle == handle) return Result::Invalid;
        if (!binding.handle && !slot) slot = &binding;
    }
    if (!slot) return Result::Capacity;

    const uint64_t start = ranges[0].iova;
    uint64_t end = start;
    const auto permissions = ranges[0].permissions;
    const uint64_t physicalLimit = UINT64_C(1) << ops_.outputBits;
    for (size_t i = 0; i < count; ++i) {
        const auto &range = ranges[i];
        if (range.iova != end || end < ClientVaStart || end >= ClientVaEnd ||
            !range.bytes || range.bytes > ClientVaEnd - end ||
            ((range.iova | range.physical | range.bytes) & (PageBytes - 1)) ||
            !range.physical || range.physical >= physicalLimit || range.bytes > physicalLimit - range.physical ||
            (permissions != ArmSmmu4KRead && permissions != (ArmSmmu4KRead | ArmSmmu4KWrite)) ||
            range.permissions != permissions || range.writeback > 1 ||
            (range.shareability != 2 && range.shareability != 3))
            return Result::Invalid;
        end += range.bytes;
    }
    const unsigned at = rangeIndex(space, start);
    if ((at && space.ranges_[at - 1].iova + space.ranges_[at - 1].bytes > start) ||
        (at < space.rangeCount_ && end > space.ranges_[at].iova))
        return Result::Alias;
    auto result = checkAliases(ranges, count, backing.surface);
    if (result != Result::Ok) return result;

    result = update(space, ranges, count, true);
    if (result != Result::Ok && !space.live_.poisoned) return result;
    for (unsigned i = space.rangeCount_; i > at; --i) space.ranges_[i - 1 + count] = space.ranges_[i - 1];
    for (size_t i = 0; i < count; ++i) space.ranges_[at + i] = ranges[i];
    space.rangeCount_ += static_cast<unsigned>(count);
    *slot = {handle, start, end - start, permissions, static_cast<unsigned>(count), backing};
    *transferred = true;
    return result;
}

Result DodgeA830Smmu27::unmap(Space &space, Task task, uint64_t handle)
{
    if (!ready()) return Result::NotReady;
    if (!owns(space, task)) return Result::Denied;
    for (auto &binding : space.bindings_) {
        if (!handle || binding.handle != handle) continue;
        const unsigned at = rangeIndex(space, binding.iova);
        // The live kit requires a disjoint change array, even for exact unmaps.
        // The reserved scratch lives with the command gate, outside the kernel stack.
        for (unsigned i = 0; i < binding.ranges; ++i) unmapScratch_[i] = space.ranges_[at + i];
        const auto result = update(space, unmapScratch_, binding.ranges, false);
        if (result != Result::Ok) return result;
        for (unsigned i = at + binding.ranges; i < space.rangeCount_; ++i)
            space.ranges_[i - binding.ranges] = space.ranges_[i];
        space.rangeCount_ -= binding.ranges;
        const auto backing = binding.backing;
        binding = {};
        backing.release(backing.lease);
        return Result::Ok;
    }
    return Result::Invalid;
}

const Binding *DodgeA830Smmu27::bindings(const Space &space, Task task) const
{
    return owns(space, task) ? space.bindings_ : nullptr;
}

const Binding *DodgeA830Smmu27::lookup(const Space &space, Task task, uint64_t handle) const
{
    if (!handle || !owns(space, task)) return nullptr;
    for (const auto &binding : space.bindings_)
        if (binding.handle == handle) return &binding;
    return nullptr;
}

bool DodgeA830Smmu27::privilegedFenceStorage(uint64_t address, uint64_t bytes) const
{
    return privilegedStorage(address, bytes, true);
}

bool DodgeA830Smmu27::privilegedCommandStorage(uint64_t address, uint64_t bytes) const
{
    return privilegedStorage(address, bytes, false);
}

bool DodgeA830Smmu27::privilegedStorage(uint64_t address, uint64_t bytes, bool write) const
{
    if (!ready() || !ops_.upper || !bytes) return false;
    const unsigned permissions = ArmSmmu4KRead | ArmSmmu4KPrivileged | (write ? ArmSmmu4KWrite : 0);
    for (size_t i = 0; i < ops_.upper->count; ++i) {
        const auto &range = ops_.upper->ranges[i];
        if ((range.permissions & (ArmSmmu4KRead | ArmSmmu4KPrivileged | ArmSmmu4KWrite)) == permissions &&
            address >= range.iova && address - range.iova < range.bytes &&
            bytes <= range.bytes - (address - range.iova))
            return true;
    }
    return false;
}

void DodgeA830Smmu27::retire(Space &space)
{
    for (auto &binding : space.bindings_) {
        if (binding.handle) binding.backing.release(binding.backing.lease);
        binding = {};
    }
    while (space.pageCount_) {
        const auto &page = space.pages_[--space.pageCount_];
        ops_.free(ops_.cookie, page.physical, page.cpu);
    }
    space.rangeCount_ = 0;
    space.manager_ = nullptr;
    space.owner_ = 0;
    space.live_ = {};
}

Result DodgeA830Smmu27::destroy(Space &space, Task task)
{
    if (!ready()) return Result::NotReady;
    if (!owns(space, task)) return Result::Denied;
    auto result = active_ == &space ? switchTo(anchor_) : ops_.quiesce(ops_.cookie);
    if (result != Result::Ok) return result;
    ArmSmmu4KProgramResult synced{};
    const auto status = ArmSmmu4KSyncContextTlb(&ops_.io, contextOffset_, space.asid_, 0, MaxPolls, &synced);
    if (status != ArmSmmu4KSuccess) { poisoned_ = true; return translate(status); }
    for (auto &entry : spaces_)
        if (entry == &space) { entry = nullptr; break; }
    retire(space);
    return Result::Ok;
}

Result DodgeA830Smmu27::shutdown()
{
    if (!claimed_) return Result::Ok;
    if (enabled_ && !poisoned_) {
        auto result = ops_.quiesce(ops_.cookie);
        if (result != Result::Ok) return result;
        const auto config = context(anchor_);
        const unsigned bank = boardFacts().gpuBank;
        ArmSmmu4KStreamResult faulted{};
        ArmSmmu4KProgramResult synced{};
        if ((streams_.attached && ArmSmmu4KFaultStreams(&ops_.io, &streams_, &faulted) != ArmSmmu4KSuccess) ||
            ArmSmmu4KInvalidateAllOwnedContext(&ops_.io, bank, &config, MaxPolls, &synced) != ArmSmmu4KSuccess ||
            ArmSmmu4KDisableOwnedContext(&ops_.io, bank, &config, MaxPolls, &synced) != ArmSmmu4KSuccess)
            poisoned_ = true;
    }
    if (poisoned_) {
        auto result = ops_.resetAndDrain(ops_.cookie);
        if (result != Result::Ok) return result;
    }
    for (auto &space : spaces_) {
        if (space) retire(*space);
        space = nullptr;
    }
    retire(anchor_);
    ops_.release(ops_.cookie);
    streams_ = {};
    active_ = nullptr;
    contextOffset_ = 0;
    claimed_ = enabled_ = poisoned_ = false;
    return Result::Ok;
}

} // namespace DodgeGpu27
