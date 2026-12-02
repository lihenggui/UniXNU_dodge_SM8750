// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeDpuScanout.h"

namespace dodge_display27 {

namespace {
constexpr uint32_t kSctlr = 0x0, kTcr2 = 0x10, kTtbr0Low = 0x20, kTtbr0High = 0x24;
constexpr uint32_t kTcr = 0x30, kMair0 = 0x38, kTlbiall = 0x618, kTlbSync = 0x7f0, kTlbStatus = 0x7f4;
constexpr uint32_t kFsr = 0x58, kResume = 0x8, kFaultBits = 0xc00001fe;
constexpr uint32_t kTcr2SepUpstream = 7u << 15; // Preserve zero extension when SSPP IOVA bit 31 is set.
constexpr uint32_t kTcr2Value = kTcr2SepUpstream | 5u; // 48-bit output PA
constexpr uint32_t kTcrValue = (1u << 23) | 32u; // TTBR0 only, 4 KiB, 32-bit input
constexpr uint32_t kSctlrEnable = 1u | (1u << 5) | (1u << 6);
constexpr uint64_t kPaLimit = 1ull << 48;
constexpr uint64_t kReadOnlyPage = 3u | (1u << 6) | (1u << 7) | (1u << 10) | (1ull << 53) | (1ull << 54);
constexpr uint32_t kCtlFlush = 0x18, kCtlStart = 0x1c, kCtlPrepare = 0xd0;
constexpr uint32_t kRegisterOffsets[] = {kTtbr0Low, kTtbr0High, kTcr2, kTcr, kMair0};
constexpr uint32_t kTilePitchAlignment = 128, kTileHeight = 4;
constexpr uint32_t kSspFormat = 0x000237ff; // Four tightly packed 8-bit components, with alpha.
constexpr uint32_t kBgraUnpack = 0x03020001;
constexpr uint32_t kTileFetch = 1u << 30;

bool vigOffset(uint32_t offset)
{
    return offset >= 0x4000 && offset <= 0xa000 && (offset & 0x1fff) == 0;
}

uint32_t vigFlush(uint32_t offset)
{
    return 1u << ((offset - 0x4000) / 0x2000);
}
}

bool DodgeDpuScanout::surfaceBytes(const Surface &surface, uint64_t &bytes)
{
    const bool tiled = surface.layout == Layout::TiledBgra8888;
    const uint64_t alignment = tiled ? kTilePitchAlignment : 4;
    if ((surface.layout != Layout::LinearBgra8888 && !tiled) || !surface.allocation ||
        surface.width < DodgeAa569Panel::kWidth || surface.width > 8192 ||
        surface.height < DodgeAa569Panel::kHeight || surface.height > UINT16_MAX ||
        surface.stride < surface.width * 4ull || surface.stride > UINT16_MAX ||
        (surface.stride & (alignment - 1)) || surface.bytes > surface.descriptorBytes)
        return false;
    const uint64_t rows = tiled ? (surface.height + kTileHeight - 1) & ~(kTileHeight - 1) : surface.height;
    const uint64_t required = surface.stride * rows;
    // A complete final 4 KiB leaf must be backed by the descriptor.
    if (required > surface.bytes || required > kSlotBytes ||
        ((required + kPageBytes - 1) & ~(kPageBytes - 1ull)) > surface.descriptorBytes)
        return false;
    bytes = required;
    return true;
}

bool DodgeDpuScanout::supports(const Surface &surface) const
{
    uint64_t bytes;
    return surfaceBytes(surface, bytes) &&
           (surface.layout == Layout::LinearBgra8888 || route_.tiledFetch);
}

bool DodgeDpuScanout::validConfiguration() const
{
    const uint64_t first = route_.iovaBase;
    const uint64_t last = first + kSlotCount * kSlotBytes - 1;
    const uint32_t width = route_.firstWidth;
    return io_.acquireRoute && io_.releaseRoute && io_.enableFetch && io_.read32 && io_.write32 &&
           io_.barrier && io_.cleanTables && io_.physicalPage && io_.sampleEdges &&
           tables_.entries && !(reinterpret_cast<uintptr_t>(tables_.entries) & (kPageBytes - 1)) &&
           tables_.physical && !(tables_.physical & (kPageBytes - 1)) &&
           tables_.physical <= kPaLimit - kTableBytes && tables_.bytes >= kTableBytes &&
           first >= kSlotBytes && !(first & (kSlotBytes - 1)) && last <= UINT32_MAX &&
           (first >> 30) == (last >> 30) && ((first >> 21) & 511) >= 4 &&
           route_.contextBankOffset >= 0x2000 && route_.contextBankOffset <= 0xff000 &&
           !(route_.contextBankOffset & (kPageBytes - 1)) &&
           route_.ctl >= 0x15000 && route_.ctl <= 0x1a000 && !(route_.ctl & 0xfff) &&
           vigOffset(route_.vig[0]) && width > 0 && width <= DodgeAa569Panel::kWidth &&
           (width == DodgeAa569Panel::kWidth ? route_.vig[1] == 0 :
            vigOffset(route_.vig[1]) && route_.vig[1] != route_.vig[0]);
}

bool DodgeDpuScanout::flushTlb()
{
    io_.barrier(io_.context);
    io_.write32(io_.context, bank() + kTlbiall, 0);
    io_.write32(io_.context, bank() + kTlbSync, 0);
    io_.barrier(io_.context);
    for (unsigned attempt = 0; attempt < 10000; ++attempt) {
        if (!(io_.read32(io_.context, bank() + kTlbStatus) & 1u))
            return true;
    }
    return false;
}

bool DodgeDpuScanout::validContextBank() const
{
    const auto read = [&](uint32_t reg) { return io_.read32(io_.context, kAppsSmmuBase + reg); };
    const uint32_t id0 = read(0x20), id1 = read(0x24);
    const unsigned groups = id0 & 0xff, banks = id1 & 0xff;
    const unsigned globalPages = 1u << (((id1 >> 28) & 7u) + 1);
    const unsigned page = route_.contextBankOffset / kPageBytes;
    if (!groups || groups > 128 || (id1 & (1u << 31)) ||
        page < globalPages || page - globalPages >= banks)
        return false;
    const unsigned index = page - globalPages;
    const uint32_t cbar = read(0x1000 + index * 4), cba2r = read(0x1800 + index * 4);
    if (((cbar >> 16) & 3) != 1 || !(cba2r & 1))
        return false;
    bool found = false;
    for (unsigned i = 0; i < groups; ++i) {
        const uint32_t smr = read(0x800 + i * 4);
        if (!(smr & (1u << 31)))
            continue;
        const uint32_t s2cr = read(0xc00 + i * 4);
        const uint32_t mask = (smr >> 16) & 0x7fff;
        const uint32_t sid = smr & 0x7fff;
        const bool match = ((sid ^ kMdssStream) & ~mask) == 0 ||
                           ((sid ^ (kMdssStream | kMdssStreamMask)) & ~mask) == 0;
        const bool directsToBank = (s2cr & 0xff) == index && !((s2cr >> 16) & 3);
        if (match || directsToBank) {
            if (!directsToBank || mask != kMdssStreamMask || (sid & ~mask) != kMdssStream || found)
                return false;
            found = true;
        }
    }
    return found;
}

void DodgeDpuScanout::restoreBank()
{
    io_.write32(io_.context, bank() + kSctlr, 0);
    io_.barrier(io_.context);
    for (unsigned i = 0; i < 5; ++i)
        io_.write32(io_.context, bank() + kRegisterOffsets[i], oldRegisters_[i]);
    io_.barrier(io_.context);
    io_.write32(io_.context, bank() + kSctlr, oldSctlr_);
    io_.barrier(io_.context);
}

bool DodgeDpuScanout::start()
{
    if (started_)
        return true;
    if (!validConfiguration() || !io_.acquireRoute(io_.context, route_))
        return false;
    oldSctlr_ = io_.read32(io_.context, bank() + kSctlr);
    if ((oldSctlr_ & 1) || !validContextBank() || (io_.read32(io_.context, bank() + kFsr) & kFaultBits)) {
        io_.releaseRoute(io_.context);
        return false;
    }
    for (unsigned i = 0; i < 5; ++i)
        oldRegisters_[i] = io_.read32(io_.context, bank() + kRegisterOffsets[i]);

    const uint64_t pa = tables_.physical;
    uint64_t *const root = tables_.entries;
    for (size_t i = 0; i < kTableBytes / sizeof(*root); ++i)
        root[i] = 0;
    // Share the upper levels as in the SM8750 display handoff. Entry zero
    // also accommodates the Qualcomm walker entering at level zero.
    root[0] = pa | 3;
    root[route_.iovaBase >> 30] = pa | 3;
    const unsigned firstTable = (route_.iovaBase >> 21) & 511u;
    for (unsigned i = 0; i < kSlotCount * (kSlotBytes >> 21); ++i)
        root[firstTable + i] = (pa + (i + 1ull) * kPageBytes) | 3;
    io_.cleanTables(io_.context, root, kTableBytes);

    const uint32_t values[] = {static_cast<uint32_t>(pa), static_cast<uint32_t>(pa >> 32),
                               kTcr2Value, kTcrValue, 0x44};
    io_.barrier(io_.context);
    for (unsigned i = 0; i < 5; ++i)
        io_.write32(io_.context, bank() + kRegisterOffsets[i], values[i]);
    io_.barrier(io_.context);
    bool verified = true;
    for (unsigned i = 0; i < 5; ++i)
        verified &= io_.read32(io_.context, bank() + kRegisterOffsets[i]) == values[i];
    if (verified && flushTlb()) {
        io_.write32(io_.context, bank() + kSctlr, kSctlrEnable);
        io_.barrier(io_.context);
        if (io_.read32(io_.context, bank() + kSctlr) == kSctlrEnable) {
            started_ = true;
            return true;
        }
    }
    restoreBank();
    io_.releaseRoute(io_.context);
    return false;
}

bool DodgeDpuScanout::park()
{
    if (fetching_ && !io_.enableFetch(io_.context, false))
        return false;
    fetching_ = fetchReady_ = false;
    armed_ = front_ = kNoSlot;
    if (started_) {
        const uint32_t faults = io_.read32(io_.context, bank() + kFsr) & kFaultBits;
        if (faults & (1u << 30))
            io_.write32(io_.context, bank() + kResume, 1);
        if (faults)
            io_.write32(io_.context, bank() + kFsr, faults);
        io_.barrier(io_.context);
    }
    return true;
}

bool DodgeDpuScanout::stop()
{
    if (!started_)
        return true;
    if (!park())
        return false;
    restoreBank();
    for (unsigned slot = 0; slot < kSlotCount; ++slot)
        release(static_cast<int>(slot));
    io_.releaseRoute(io_.context);
    started_ = false;
    return true;
}

int DodgeDpuScanout::stage(const Surface &surface)
{
    uint64_t bytes;
    if (!started_ || !surfaceBytes(surface, bytes) ||
        (surface.layout == Layout::TiledBgra8888 && !route_.tiledFetch))
        return kNoSlot;
    int slot = 0;
    while (slot < static_cast<int>(kSlotCount) && slots_[slot].allocation)
        ++slot;
    if (slot == static_cast<int>(kSlotCount))
        return kNoSlot;

    uint64_t *const table = slotTable(slot);
    const uint32_t pages = static_cast<uint32_t>((bytes + kPageBytes - 1) / kPageBytes);
    for (uint32_t page = 0; page < pages; ++page) {
        uint64_t address = 0;
        if (!io_.physicalPage(io_.context, surface.allocation, page, address) ||
            !address || address >= kPaLimit || (address & (kPageBytes - 1))) {
            for (uint32_t clear = 0; clear < page; ++clear)
                table[clear] = 0;
            return kNoSlot;
        }
        table[page] = address | kReadOnlyPage;
    }
    io_.cleanTables(io_.context, table, pages * sizeof(*table));
    slots_[slot] = surface;
    return slot;
}

void DodgeDpuScanout::release(int slot)
{
    if (slot < 0 || slot >= static_cast<int>(kSlotCount) || slot == front_ || slot == armed_ ||
        !slots_[slot].allocation)
        return;
    uint64_t *const table = slotTable(slot);
    for (size_t i = 0; i < kSlotBytes / kPageBytes; ++i)
        table[i] = 0;
    io_.cleanTables(io_.context, table, (kSlotBytes / kPageBytes) * sizeof(*table));
    slots_[slot] = {};
}

void DodgeDpuScanout::programPipe(uint32_t pipe, uint32_t x, uint32_t width,
                                 const Surface &surface, uint32_t address)
{
    const uint64_t base = kMdpBase + pipe;
    const uint32_t size = (DodgeAa569Panel::kHeight << 16) | width;
    const bool tiled = surface.layout == Layout::TiledBgra8888;
    io_.write32(io_.context, base + 0x00, size); // Source size
    io_.write32(io_.context, base + 0x08, x);    // Source X crop
    io_.write32(io_.context, base + 0x0c, size); // Output size
    io_.write32(io_.context, base + 0x14, address);
    io_.write32(io_.context, base + 0x18, 0);
    io_.write32(io_.context, base + 0x1c, 0);
    io_.write32(io_.context, base + 0x20, 0);
    io_.write32(io_.context, base + 0x24, static_cast<uint32_t>(surface.stride));
    io_.write32(io_.context, base + 0x28, 0);
    io_.write32(io_.context, base + 0x30, kSspFormat | (tiled ? kTileFetch : 0));
    io_.write32(io_.context, base + 0x34, kBgraUnpack);
    io_.write32(io_.context, base + 0x38, 0); // Solo, uncompressed, no rotation or pixel extension override.
}

bool DodgeDpuScanout::commit(int slot, uint64_t nowNs)
{
    if (!started_ || faulted() || !nowNs || armed_ != kNoSlot || slot < 0 || slot == front_ ||
        slot >= static_cast<int>(kSlotCount) || !slots_[slot].allocation || !flushTlb())
        return false;
    if (!fetching_) {
        // Even a partial enabling failure must be drained before releasing the route.
        fetching_ = true;
        fetchReady_ = io_.enableFetch(io_.context, true);
        if (!fetchReady_) {
            park();
            return false;
        }
    }

    const uint64_t ctl = kMdpBase + route_.ctl;
    uint32_t mask = vigFlush(route_.vig[0]);
    if (route_.vig[1])
        mask |= vigFlush(route_.vig[1]);
    if ((io_.read32(io_.context, ctl + kCtlFlush) & mask) ||
        (io_.read32(io_.context, ctl + kCtlStart) & 1u))
        return false;
    baseline_ = sampleEdges();
    armedAt_ = nowNs;
    armed_ = slot;
    programPipe(route_.vig[0], 0, route_.firstWidth, slots_[slot], iova(slot));
    if (route_.vig[1])
        programPipe(route_.vig[1], route_.firstWidth, DodgeAa569Panel::kWidth - route_.firstWidth,
                    slots_[slot], iova(slot));
    io_.barrier(io_.context);
    io_.write32(io_.context, ctl + kCtlPrepare, 1);
    io_.write32(io_.context, ctl + kCtlFlush, mask);
    io_.barrier(io_.context);
    io_.write32(io_.context, ctl + kCtlStart, 1);
    io_.barrier(io_.context);
    return true;
}

bool DodgeDpuScanout::complete(const Edges &edges, uint64_t nowNs, Latch &latch)
{
    if (armed_ == kNoSlot || faulted() || edges.doneTeNs <= baseline_.teNs ||
        edges.doneTeNs < armedAt_ || edges.doneTeNs > edges.teNs ||
        edges.doneNs <= baseline_.doneNs || edges.doneNs < edges.doneTeNs || edges.doneNs > nowNs ||
        edges.doneNs - edges.doneTeNs >= 1000000000ull / DodgeAa569Panel::kRefreshHz)
        return false;
    uint32_t mask = vigFlush(route_.vig[0]);
    if (route_.vig[1])
        mask |= vigFlush(route_.vig[1]);
    if (io_.read32(io_.context, kMdpBase + route_.ctl + kCtlFlush) & mask)
        return false;
    latch = {edges.doneTeNs, edges.doneNs, armed_, front_};
    front_ = armed_;
    armed_ = kNoSlot;
    return true;
}

bool DodgeDpuScanout::faulted() const
{
    return started_ && ((fetching_ && !fetchReady_) || (io_.read32(io_.context, bank() + kFsr) & kFaultBits));
}

} // namespace dodge_display27
