// SPDX-License-Identifier: MIT
#include "DodgeA830Submit27.h"
#include "AdrenoPM4.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <thread>
#include <unordered_map>
#include <vector>

using namespace DodgeGpu27;

#define CHECK(expression) do { if (!(expression)) { \
    std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression); std::abort(); \
} } while (false)

namespace {
constexpr Task TaskA = 0xabc, TaskB = 0xdef;
constexpr unsigned RW = ArmSmmu4KRead | ArmSmmu4KWrite;
constexpr uint64_t Upper = UINT64_C(0xffff000000200000);
constexpr uint64_t SurfaceA = 1100, SurfaceB = 2200;
std::vector<uint8_t> images[FirmwareCount];
Firmware firmware[FirmwareCount];

struct BoardPeer {
    Result detected = Result::Ok, voteResult = Result::Ok;
    uint32_t soc = 618, chip = 0x44050001;
    int fuse = 190, sku = -1, temperatures[8]{};
    unsigned starts = 0, stops = 0, votes = 0, sensorMask = 0, lastLevel = 0;
    Opp lastVote{};
    bool ids = false;
    BoardPeer() { for (auto &temp : temperatures) temp = 46000; }
    BoardOps ops() {
        return {this,
            [](void *p, uint32_t *soc, uint32_t *chip, int *fuse, int *sku) {
                auto &b = *static_cast<BoardPeer *>(p);
                *soc = b.soc; *chip = b.chip; *fuse = b.fuse; *sku = b.sku;
                return b.detected;
            },
            [](void *p, const BoardFacts &facts, const Firmware *fw, const OppTable &opps) {
                ++static_cast<BoardPeer *>(p)->starts;
                CHECK(facts.actlr == 0x32b && facts.gpuSid == 0 && facts.lpacSid == 1 && facts.gmuSid == 5);
                CHECK(facts.windows[Gpu].base == 0x3d00000 && facts.windows[Smmu].bytes == 0x40000);
                CHECK(facts.gpuIrq == 332 && facts.contextIrqs[0] == 710);
                CHECK(fw[3].length == 12088 && opps.count >= 11);
                return Result::Ok;
            },
            [](void *p, unsigned index, const Opp &opp, unsigned budget) {
                auto &b = *static_cast<BoardPeer *>(p);
                CHECK(budget == MaxPolls);
                ++b.votes; b.lastLevel = index; b.lastVote = opp;
                return b.voteResult;
            },
            [](void *p, unsigned sensor, int *temperature) {
                auto &b = *static_cast<BoardPeer *>(p);
                CHECK(sensor >= 1 && sensor <= 8);
                b.sensorMask |= 1u << (sensor - 1);
                *temperature = b.temperatures[sensor - 1];
                return true;
            },
            [](void *p, const uint8_t *vendor, const uint8_t *device) {
                const uint8_t qcom[]{0x43, 0x51, 0, 0}, a830[]{1, 0, 5, 0x44};
                CHECK(!std::memcmp(vendor, qcom, 4) && !std::memcmp(device, a830, 4));
                static_cast<BoardPeer *>(p)->ids = true;
                return true;
            },
            [](void *p) { ++static_cast<BoardPeer *>(p)->stops; }
        };
    }
};

void boardFirmware()
{
    BoardPeer peer;
    DodgeA830Board27 board;
    CHECK(board.start(peer.ops(), firmware) == Result::Ok && peer.ids);
    board.stop();
    peer.soc = 639;
    CHECK(board.start(peer.ops(), firmware) == Result::Ok);
    board.stop();
    peer.soc = 617;
    CHECK(board.start(peer.ops(), firmware) == Result::Unsupported);
    peer.soc = 618; peer.chip ^= 1;
    CHECK(board.start(peer.ops(), firmware) == Result::Unsupported);
    peer.chip ^= 1;
    for (unsigned i = 0; i < FirmwareCount; ++i) {
        CHECK(verifyFirmware(i, firmware[i]));
        CHECK(!verifyFirmware(i, {firmware[i].data, firmware[i].length - 1}));
        images[i][firmware[i].length / 2] ^= 0x80;
        CHECK(!verifyFirmware(i, firmware[i]));
        CHECK(board.start(peer.ops(), firmware) == Result::Denied);
        images[i][firmware[i].length / 2] ^= 0x80;
    }
    CHECK(!verifyFirmware(FirmwareCount, firmware[0]));
    CHECK(peer.starts == 2 && peer.stops == 2);
}

void boardDcvs()
{
    constexpr int fuses[]{190, 221, 232, -1, 242, -1};
    constexpr int skus[]{-1, -1, -1, 2, -1, 3};
    constexpr uint32_t tops[]{900000, 1050000, 1100000, 1100000, 1150000, 1200000};
    for (unsigned i = 0; i < BinCount; ++i) {
        BoardPeer peer;
        DodgeA830Board27 board;
        peer.fuse = fuses[i];
        peer.sku = skus[i];
        CHECK(board.start(peer.ops(), firmware) == Result::Ok);
        const auto &table = board.opps();
        CHECK(table.bin == static_cast<int>(i) && peer.lastLevel == table.initial + 1);
        CHECK(board.scale(160000, UINT32_MAX) == Result::Ok);
        CHECK(peer.sensorMask == 0xff && peer.lastVote.khz == tops[i] && peer.lastLevel == table.count);
        CHECK(peer.lastVote.acd && peer.lastVote.bus <= peer.lastVote.busMax);
        peer.temperatures[7] = 96000;
        peer.voteResult = Result::Timeout;
        CHECK(board.scale(160000, tops[i]) == Result::Timeout && board.level() == table.count - 1);
        peer.voteResult = Result::Ok;
        CHECK(board.scale(160000, tops[i]) == Result::Ok && peer.lastVote.khz == 160000);
        CHECK(board.scale(400000, 200000) == Result::Invalid);
        board.stop();
    }
    CHECK(selectOpps(1, -1).count == 11 && selectOpps(1, -1).bin == -1);
    CHECK(selectOpps(-1, 0).bin == 5);
    CHECK(gmuOpps()[1].khz == 650000 && ddrVotes()[11] == 18597656 && cnocVotes()[1] == 100);
}

struct Mmio {
    static constexpr size_t Bytes = 0x40000, Cb = 0x20000;
    static constexpr uint64_t UpperPhys = 0x3000000;
    uint32_t words[Bytes / 4]{};
    alignas(PageBytes) uint64_t upperPages[4 * 512]{};
    ArmSmmu4KTablePages provider{};
    ArmSmmu4KLiveArena upper{};
    ArmSmmu4KLiveState state{};
    ArmSmmu4KRange kernel[2]{
        {Upper, 0x4000000, PageBytes, RW | ArmSmmu4KPrivileged, 1, 3},
        {Upper + PageBytes, 0x4001000, PageBytes, ArmSmmu4KRead | ArmSmmu4KPrivileged, 1, 3}
    };
    ArmSmmu4KLiveRegion region{};
    std::unordered_map<uint64_t, uint64_t *> tables;
    uint64_t nextPhysical = 0x1000000, forcedPhysical = 0;
    unsigned allocateCount = 0, frees = 0, syncReads = 0, pageInvalidations = 0, lastAsid = 0;
    unsigned published = 0, resets = 0;
    bool leased = false, tlbBusy = false, drainBlocked = false, failPublish = false, busy = false;
    Mmio() {
        words[0x20 / 4] = (1u << 30) | (1u << 27) | (4u << 9) | 8;
        words[0x24 / 4] = 0x40000010;
        words[0x28 / 4] = 0x1535;
        words[0] = 0x436;
        for (unsigned i = 0; i < 8; ++i) words[(0xc00 + 4 * i) / 4] = 0x20000;
        words[0x804 / 4] = 0x80000005;
        words[0xc04 / 4] = 2; // GMU route owned by the platform.
        provider = {this, [](void *, uint64_t *, volatile uint64_t **) { return 1; },
            [](void *cookie, uint64_t pa) -> volatile uint64_t * {
                auto &m = *static_cast<Mmio *>(cookie);
                if (pa < UpperPhys || (pa - UpperPhys) / PageBytes >= m.state.tables.table_pages) return nullptr;
                return m.upperPages + (pa - UpperPhys) / 8;
            },
            [](void *cookie, uint64_t pa, uint64_t size) {
                auto &m = *static_cast<Mmio *>(cookie);
                return int(pa < UpperPhys + m.state.tables.table_pages * PageBytes &&
                           (pa >= UpperPhys || size > UpperPhys - pa));
            }};
        upper = {{48, 40, UpperPhys, 2}, Upper, 2 * PageBytes, 1, &provider, nullptr, 0};
        CHECK(ArmSmmu4KBuildUpper(&upper.config, kernel, 2, upperPages, 4, &state.tables) == ArmSmmu4KSuccess);
        state.prepared = 1;
        region = {&upper, &state, kernel, 2};
    }
    uint64_t read64(size_t at) const {
        uint64_t data;
        std::memcpy(&data, words + at / 4, 8);
        return data;
    }
    uint64_t physical(uint64_t va) const {
        uint64_t table = read64(Cb + 0x20) & UINT64_C(0xfffffffff000);
        for (unsigned level = 0; level < 4; ++level) {
            const auto next = tables.find(table);
            CHECK(next != tables.end());
            const uint64_t entry = next->second[(va >> (39 - 9 * level)) & 511];
            if (!(entry & 1)) return 0;
            table = entry & UINT64_C(0xfffffffff000);
        }
        return table;
    }
    SmmuOps ops(bool withUpper = true) {
        const ArmSmmu4KIo io{this, Bytes,
            [](void *p, size_t at, uint32_t *value) {
                auto &m = *static_cast<Mmio *>(p);
                CHECK(at % 4 == 0 && at < Bytes);
                if (at == Cb + 0x7f4) { ++m.syncReads; *value = m.tlbBusy ? 1 : 0; }
                else *value = m.words[at / 4];
                return 0;
            },
            [](void *p, size_t at, uint64_t *value) {
                CHECK(at % 8 == 0 && at < Bytes);
                *value = static_cast<Mmio *>(p)->read64(at);
                return 0;
            },
            [](void *p, size_t at, uint32_t value) {
                auto &m = *static_cast<Mmio *>(p);
                CHECK(at % 4 == 0 && at < Bytes && m.leased);
                if (at == Cb + 0x58) m.words[at / 4] &= ~value;
                else m.words[at / 4] = value;
                if (at == Cb + 0x610) m.lastAsid = value;
                return 0;
            },
            [](void *p, size_t at, uint64_t value) {
                auto &m = *static_cast<Mmio *>(p);
                CHECK(at % 8 == 0 && at < Bytes && m.leased);
                std::memcpy(m.words + at / 4, &value, 8);
                if (at == Cb + 0x620) ++m.pageInvalidations;
                return 0;
            },
            [](void *) { return 0; }};
        return {this, io,
            [](void *p, unsigned first, unsigned count) {
                auto &m = *static_cast<Mmio *>(p);
                CHECK(!m.leased && first == 11 && count == 17);
                m.leased = true;
                return Result::Ok;
            },
            [](void *p) { static_cast<Mmio *>(p)->leased = false; },
            [](void *p) { return static_cast<Mmio *>(p)->busy ? Result::Busy : Result::Ok; },
            [](void *p) {
                auto &m = *static_cast<Mmio *>(p);
                ++m.resets;
                if (m.drainBlocked) return Result::Timeout;
                m.words[Cb / 4] = 0;
                m.words[0xc00 / 4] = m.words[0xc0c / 4] = 0x20000;
                return Result::Ok;
            },
            [](void *p, uint64_t *physical, volatile uint64_t **mapping) {
                auto &m = *static_cast<Mmio *>(p);
                auto *page = static_cast<uint64_t *>(std::aligned_alloc(PageBytes, PageBytes));
                CHECK(page);
                std::memset(page, 0xa5, PageBytes);
                *physical = m.forcedPhysical ? m.forcedPhysical : m.nextPhysical;
                m.forcedPhysical = 0;
                m.nextPhysical += PageBytes;
                CHECK(m.tables.emplace(*physical, page).second);
                ++m.allocateCount;
                *mapping = page;
                return 0;
            },
            [](void *p, uint64_t physical, volatile uint64_t *mapping) {
                auto &m = *static_cast<Mmio *>(p);
                CHECK(m.tables.at(physical) == mapping);
                std::free(m.tables.at(physical));
                m.tables.erase(physical);
                ++m.frees;
            },
            [](void *p, volatile uint64_t *, size_t bytes) {
                auto &m = *static_cast<Mmio *>(p);
                CHECK(bytes == PageBytes);
                ++m.published;
                return m.failPublish ? 1 : 0;
            }, withUpper ? &region : nullptr, 11, 40, true};
    }
    void checkClean() const {
        CHECK(tables.empty() && allocateCount == frees && !leased && !(words[Cb / 4] & 1));
        CHECK(words[0xc04 / 4] == 2);
    }
};

struct Lease {
    unsigned &released;
    ArmSmmu4KRange ranges[2]{};
    Backing backing(uint64_t surface = 0) {
        return {this, [](void *p) {
            auto *l = static_cast<Lease *>(p);
            ++l->released;
            delete l;
        }, surface};
    }
};

ArmSmmu4KRange range(uint64_t va, uint64_t pa, unsigned pages = 1, unsigned permissions = RW)
{
    return {va, pa, PageBytes * pages, permissions, 1, 3};
}

void ttbrIsolation()
{
    auto mmio = std::make_unique<Mmio>();
    auto smmu = std::make_unique<DodgeA830Smmu27>();
    auto a = std::make_unique<DodgeA830Smmu27::Space>(), b = std::make_unique<DodgeA830Smmu27::Space>();
    CHECK(smmu->start(mmio->ops()) == Result::Ok);
    CHECK(mmio->words[(Mmio::Cb + 4) / 4] == 0x32b && mmio->tables.size() == 1);
    CHECK(smmu->create(*a, TaskA) == Result::Ok && smmu->create(*b, TaskB) == Result::Ok);
    CHECK(mmio->tables.size() == 3);
    const auto r1 = range(ClientVaStart, 0x5000000);
    const auto r2 = range(ClientVaStart, 0x6000000);
    unsigned released = 0;
    bool transferred = true;
    auto *lease = new Lease{released};
    CHECK(smmu->map(*a, TaskB, 1, &r1, 1, lease->backing(), &transferred) == Result::Denied);
    CHECK(!transferred && smmu->map(*a, TaskA, 1, &r1, 1, lease->backing(), &transferred) == Result::Ok);
    CHECK(transferred && mmio->tables.size() == 6);
    CHECK(smmu->map(*b, TaskB, 1, &r2, 1, (new Lease{released})->backing(), &transferred) == Result::Ok);
    CHECK(smmu->activate(*a, TaskA) == Result::Ok && mmio->physical(ClientVaStart) == r1.physical);
    const auto ttbr = mmio->read64(Mmio::Cb + 0x20);
    CHECK((ttbr >> 48) == 12 && smmu->activate(*b, TaskA) == Result::Denied);
    CHECK(smmu->activate(*b, TaskB) == Result::Ok && mmio->physical(ClientVaStart) == r2.physical);
    CHECK((mmio->read64(Mmio::Cb + 0x20) >> 48) == 13);
    CHECK(smmu->unmap(*a, TaskA, 1) == Result::Ok && released == 1 && mmio->pageInvalidations == 1);
    CHECK(smmu->activate(*a, TaskA) == Result::Ok && !mmio->physical(ClientVaStart));
    CHECK(smmu->destroy(*a, TaskA) == Result::Ok && mmio->lastAsid == 12);
    CHECK(smmu->create(*a, TaskA) == Result::Ok && smmu->activate(*a, TaskA) == Result::Ok);
    CHECK((mmio->read64(Mmio::Cb + 0x20) >> 48) == 12 && !mmio->physical(ClientVaStart));
    CHECK(smmu->shutdown() == Result::Ok && released == 2);
    mmio->checkClean();
}

void smmuAlias()
{
    auto mmio = std::make_unique<Mmio>();
    auto smmu = std::make_unique<DodgeA830Smmu27>();
    auto a = std::make_unique<DodgeA830Smmu27::Space>(), b = std::make_unique<DodgeA830Smmu27::Space>();
    CHECK(smmu->start(mmio->ops()) == Result::Ok);
    CHECK(smmu->create(*a, TaskA) == Result::Ok && smmu->create(*b, TaskB) == Result::Ok);
    unsigned released = 0;
    bool transferred = false;
    const auto original = range(ClientVaStart, 0x5000000, 2);
    const auto first = (new Lease{released})->backing(SurfaceA);
    CHECK(smmu->map(*a, TaskA, 1, &original, 1, first, &transferred) == Result::Ok && transferred);
    const auto candidate = (new Lease{released})->backing(SurfaceA);
    ArmSmmu4KRange views[]{range(ClientVaStart, 0x5000000), range(ClientVaStart + PageBytes, 0x5001000)};
    CHECK(smmu->map(*b, TaskB, 1, views + 1, 1, candidate, &transferred) == Result::Alias && !transferred);
    CHECK(smmu->map(*b, TaskB, 1, views, 2, {candidate.lease, candidate.release, 0}, &transferred) == Result::Alias);
    views[1].writeback = 0;
    CHECK(smmu->map(*b, TaskB, 1, views, 2, candidate, &transferred) == Result::Alias);
    views[1].writeback = 1;
    CHECK(smmu->map(*b, TaskB, 1, views, 2, candidate, &transferred) == Result::Ok && transferred);
    auto third = (new Lease{released})->backing();
    const auto tableAlias = range(ClientVaStart + 3 * PageBytes, 0x1000000);
    CHECK(smmu->map(*b, TaskB, 2, &tableAlias, 1, third, &transferred) == Result::Alias && !transferred);
    const auto kernelAlias = range(ClientVaStart + 3 * PageBytes, 0x4000000);
    CHECK(smmu->map(*b, TaskB, 2, &kernelAlias, 1, third, &transferred) == Result::Alias && !transferred);
    const auto collide = range(ClientVaStart + 0x200000, mmio->nextPhysical);
    mmio->forcedPhysical = collide.physical;
    CHECK(smmu->map(*b, TaskB, 2, &collide, 1, third, &transferred) == Result::Capacity && !transferred);
    CHECK(smmu->map(*b, TaskB, 2, &collide, 1, third, &transferred) == Result::Ok && transferred);
    CHECK(smmu->shutdown() == Result::Ok && released == 3);
    mmio->checkClean();
}

void smmuTimeout()
{
    auto mmio = std::make_unique<Mmio>();
    auto smmu = std::make_unique<DodgeA830Smmu27>();
    auto a = std::make_unique<DodgeA830Smmu27::Space>();
    unsigned released = 0;
    bool transferred = false;
    CHECK(smmu->start(mmio->ops(false)) == Result::Ok && smmu->create(*a, TaskA) == Result::Ok);
    const auto r = range(ClientVaStart, 0x5000000);
    CHECK(smmu->map(*a, TaskA, 1, &r, 1, (new Lease{released})->backing(), &transferred) == Result::Ok);
    const unsigned before = mmio->syncReads;
    mmio->tlbBusy = true;
    CHECK(smmu->unmap(*a, TaskA, 1) == Result::Timeout && smmu->poisoned());
    CHECK(mmio->syncReads - before == MaxPolls && !released);
    mmio->drainBlocked = true;
    CHECK(smmu->shutdown() == Result::Timeout && !released && mmio->frees == 0);
    mmio->drainBlocked = false;
    CHECK(smmu->shutdown() == Result::Ok && released == 1 && mmio->resets == 2);
    mmio->checkClean();
    CHECK(smmu->start(mmio->ops(false)) == Result::Timeout);
    mmio->tlbBusy = false;
    CHECK(smmu->start(mmio->ops(false)) == Result::Ok && smmu->create(*a, TaskA) == Result::Ok);
    mmio->failPublish = true;
    CHECK(smmu->map(*a, TaskA, 1, &r, 1, (new Lease{released})->backing(), &transferred) == Result::Fault);
    CHECK(transferred && released == 1);
    CHECK(smmu->shutdown() == Result::Ok && released == 2);
    mmio->checkClean();
}

struct GpuPeer {
    alignas(PageBytes) struct { NativeAdrenoSharedStatus line; uint8_t padding[4032]; } status;
    uint32_t memory[2][2048]{}, read[2]{}, timestamp[2]{}, write[2]{};
    uint64_t time = 100, cpuTag = 0, seq = 0;
    unsigned releases = 0, importCalls = 0, lastRing = 0, restarts = 0, stops = 0, acquired = 0, kicks = 0;
    unsigned accesses = 0;
    bool complete = false, preempt = false, drain = true, restartedDual = false;
    bool exact = true, failKick = false, failRestart = false, denyCommands = false;
    uint64_t verifiedHandle = 0;
    SubmitOps ops() {
        SubmitOps result{};
        result.cookie = this;
        result.importSurface = [](void *p, Task task, uint32_t id, uint64_t va, unsigned permissions, SurfaceImport *out) {
            auto &g = *static_cast<GpuPeer *>(p);
            ++g.importCalls;
            if ((task == TaskB && id != 1) || (task != TaskA && task != TaskB) || id > 3) return Result::Denied;
            auto *lease = new Lease{g.releases};
            const auto pa = id == 1 ? 0x5000000 : id == 2 ? 0x6000000 : 0x5001000;
            lease->ranges[0] = range(va, pa, id == 1 ? 2 : 1, permissions);
            *out = {lease->backing(id == 1 ? SurfaceA : id == 2 ? SurfaceB : 3300), lease->ranges, 1};
            return Result::Ok;
        };
        result.queueRing = [](void *, Task, const DodgeA830Smmu27::Space &, uint64_t queue, unsigned *ring) {
            if (queue > 1) return false;
            *ring = static_cast<unsigned>(queue);
            return true;
        };
        result.seal = [](void *p, const SubmitView &view, SealedSubmit *sealed) {
            auto &g = *static_cast<GpuPeer *>(p);
            CHECK(view.task && view.space && view.bufferCount);
            g.cpuTag = view.accessCount ? view.accesses[view.accessCount - 1].cpu_tag : 0;
            g.accesses = view.accessCount; g.complete = view.complete; g.seq = view.sequence;
            sealed->commands = (new Lease{g.releases})->backing();
            sealed->ibs[0] = {g.denyCommands ? ClientVaStart : Upper + PageBytes, 4};
            sealed->ibCount = 1;
            sealed->allWritesKnown = g.exact;
            if (g.verifiedHandle) {
                sealed->writtenHandles[0] = g.verifiedHandle;
                sealed->writeCount = 1;
            }
            return Result::Ok;
        };
        result.acquire = [](void *p, const DodgeA830Smmu27::Space &, void *lease) {
            CHECK(lease);
            ++static_cast<GpuPeer *>(p)->acquired;
            return Result::Ok;
        };
        result.readRing = [](void *p, unsigned ring, uint32_t *read, uint32_t *timestamp) {
            auto &g = *static_cast<GpuPeer *>(p);
            *read = g.read[ring]; *timestamp = g.timestamp[ring];
            return Result::Ok;
        };
        result.kick = [](void *p, unsigned ring, uint32_t start, uint32_t end) {
            auto &g = *static_cast<GpuPeer *>(p);
            CHECK(g.write[ring] == start && end < 2048 && start != end);
            g.write[ring] = end; g.lastRing = ring;
            ++g.kicks;
            return g.failKick ? Result::Fault : Result::Ok;
        };
        result.nowUs = [](void *p) { return static_cast<GpuPeer *>(p)->time; };
        result.preemptPending = [](void *p) { return static_cast<GpuPeer *>(p)->preempt; };
        result.stopAndDrain = [](void *p) {
            auto &g = *static_cast<GpuPeer *>(p);
            ++g.stops;
            return g.drain ? Result::Ok : Result::Timeout;
        };
        result.restart = [](void *p, bool dual) {
            auto &g = *static_cast<GpuPeer *>(p);
            if (g.failRestart) return Result::Timeout;
            g.restartedDual = dual;
            ++g.restarts;
            for (unsigned i = 0; i < 2; ++i) g.read[i] = g.timestamp[i] = g.write[i] = 0;
            return Result::Ok;
        };
        result.retainStatusDescriptor = [](void *p) -> void * { return &static_cast<GpuPeer *>(p)->status; };
        result.rings[0] = {memory[0], 2048, Upper};
        result.rings[1] = {memory[1], 2048, Upper + 16};
        result.kernelStatusPage = &status.line;
        result.hangUs = 10000;
        result.preemptUs = 1000;
        result.dualRing = result.irqRetire = true;
        return result;
    }
    void retire(unsigned ring, uint64_t fence) {
        read[ring] = write[ring];
        timestamp[ring] = static_cast<uint32_t>(fence);
    }
};

struct Fixture {
    BoardPeer boardPeer;
    DodgeA830Board27 board;
    Mmio mmio;
    DodgeA830Smmu27 smmu;
    GpuPeer gpu;
    DodgeA830Submit27 submit;
    DodgeA830Submit27::Client client, second;
    uint64_t bo = 0, a = 0, b = 0;
    NativeAdrenoAbiSubmitManifest request{};
    Fixture() {
        CHECK(board.start(boardPeer.ops(), firmware) == Result::Ok);
        CHECK(smmu.start(mmio.ops()) == Result::Ok);
        CHECK(submit.start(board, smmu, gpu.ops()) == Result::Ok);
        CHECK(submit.open(client, TaskA) == Result::Ok);
        const auto r = range(ClientVaStart, 0x7000000, 1, ArmSmmu4KRead);
        CHECK(submit.mapBuffer(client, TaskA, &r, 1, (new Lease{gpu.releases})->backing(), &bo) == Result::Ok);
        CHECK(submit.importSurface(client, TaskA, 1, ClientVaStart + 0x10000, RW, &a) == Result::Ok);
        CHECK(submit.importSurface(client, TaskA, 2, ClientVaStart + 0x20000, RW, &b) == Result::Ok);
        request.base.buffer_count = 1;
        request.base.buffers[0] = {bo, ClientVaStart, 16};
        request.manifest_flags = NativeAdrenoManifestFlagHasManifest | NativeAdrenoManifestFlagComplete;
    }
    void close() {
        CHECK(submit.close(client, TaskA) == Result::Ok && submit.stop() == Result::Ok);
        CHECK(smmu.shutdown() == Result::Ok);
        mmio.checkClean();
        board.stop();
    }
    Result send(uint64_t *fence) {
        NativeAdrenoAbiSubmitReply reply{};
        auto status = submit.dispatch(client, TaskA, NativeAdrenoMethodSubmitManifest, &request,
                                      sizeof request, &reply, sizeof reply);
        *fence = reply.fence;
        return status;
    }
    uint64_t send() {
        uint64_t fence = 0;
        CHECK(send(&fence) == Result::Ok && fence);
        return fence;
    }
    uint64_t gen(uint64_t handle) {
        const NativeAdrenoAbiSurfaceGenQuery query{handle};
        NativeAdrenoAbiSurfaceGenReply reply{};
        CHECK(submit.dispatch(client, TaskA, NativeAdrenoMethodGetSurfaceGen, &query,
                              sizeof query, &reply, sizeof reply) == Result::Ok);
        return reply.gen;
    }
    Result wait(uint64_t fence, uint64_t timeout = 0) {
        const NativeAdrenoAbiWaitFence query{fence, timeout};
        return submit.dispatch(client, TaskA, NativeAdrenoMethodWaitFence, &query, sizeof query, nullptr, 0);
    }
    void complete(unsigned ring, uint64_t fence) {
        gpu.retire(ring, fence);
        CHECK(submit.poll() == Result::Ok);
    }
};

void manifest()
{
    auto f = std::make_unique<Fixture>();
    const auto initialA = f->gen(f->a), initialB = f->gen(f->b);
    CHECK(initialA != 0 && initialB == initialA && !f->gen(f->bo) && !f->gen(999999));
    CHECK(f->submit.open(f->second, TaskB) == Result::Ok);
    uint64_t handle = 0;
    CHECK(f->submit.importSurface(f->client, TaskB, 1, ClientVaStart, RW, &handle) == Result::Denied);
    CHECK(f->gpu.importCalls == 2 && !handle);
    CHECK(f->submit.importSurface(f->second, TaskB, 2, ClientVaStart, RW, &handle) == Result::Denied);
    CHECK(f->submit.importSurface(f->second, TaskB, 1, ClientVaStart, RW, &handle) == Result::Ok);
    const NativeAdrenoAbiSurfaceGenQuery other{handle};
    NativeAdrenoAbiSurfaceGenReply shared{};
    CHECK(f->submit.dispatch(f->second, TaskB, 20, &other, 8, &shared, 8) == Result::Ok);
    CHECK(shared.gen == initialA);
    CHECK(f->submit.close(f->second, TaskB) == Result::Ok);

    f->request.access_count = 60;
    auto *raw = reinterpret_cast<uint8_t *>(f->request.accesses);
    const NativeAdrenoAbiSubmitAccessLegacy legacy{f->a, 1, 1 | NativeAdrenoAccessFlagWrite};
    for (unsigned i = 0; i < 60; ++i) std::memcpy(raw + i * sizeof legacy, &legacy, sizeof legacy);
    f->request.manifest_seq = 75;
    f->gpu.verifiedHandle = f->a;
    const auto legacyFence = f->send();
    CHECK(f->gpu.accesses == 60 && !f->gpu.cpuTag && f->gpu.complete && f->gpu.seq == 75);
    CHECK(f->gen(f->a) == initialA + 1 && f->gen(f->b) == initialB);
    f->complete(0, legacyFence);

    f->request.manifest_flags |= NativeAdrenoManifestFlagHasCpuTags;
    f->request.access_count = 40;
    constexpr uint64_t tag = UINT64_C(0x8000000180000042);
    for (auto &entry : f->request.accesses) entry = {f->b, 0, 1 | NativeAdrenoAccessFlagWrite, tag};
    f->gpu.verifiedHandle = f->b;
    const auto taggedFence = f->send();
    CHECK(f->gpu.accesses == 40 && f->gpu.cpuTag == tag && f->gpu.complete && f->gen(f->b) == initialB + 1);
    f->complete(0, taggedFence);
    const auto previous = f->gen(f->a);
    CHECK(f->submit.importSurface(f->client, TaskA, 3, ClientVaStart + 0x30000, RW, &handle) == Result::Alias && !handle);
    CHECK((f->gen(f->a) >> 32) != (previous >> 32));

    uint64_t fence = 77;
    f->request.access_count = 41;
    CHECK(f->send(&fence) == Result::Invalid && !fence);
    f->request.access_count = 1;
    f->request.manifest_flags |= 1u << 31;
    CHECK(f->send(&fence) == Result::Invalid && !fence);
    f->request.manifest_flags &= ~(1u << 31);
    f->request.accesses[0].offset_pages = UINT32_MAX;
    const auto downgraded = f->send();
    CHECK(!f->gpu.complete && !f->gpu.accesses);
    f->complete(0, downgraded);
    NativeAdrenoAbiSubmitReply reply{};
    CHECK(f->submit.dispatch(f->client, TaskA, 19, &f->request, 4079, &reply, 8) == Result::Invalid);
    f->close();
}

void fifo()
{
    auto f = std::make_unique<Fixture>();
    f->gpu.denyCommands = true;
    uint64_t fence = 0;
    CHECK(f->send(&fence) == Result::Denied && !fence && !f->gpu.kicks);
    f->gpu.denyCommands = false;
    const auto first = f->send();
    uint32_t ibHeader = 0;
    CHECK(AdrenoPM4Type7(0x3f, 3, &ibHeader) == AdrenoPM4Success);
    const auto ibAt = DodgeA830Ring27::PrologueWords + DodgeA830Ring27::ContextWords;
    CHECK(f->gpu.memory[0][ibAt] == ibHeader);
    CHECK(f->gpu.memory[0][ibAt + 1] == uint32_t(Upper + PageBytes));
    CHECK(f->gpu.memory[0][ibAt + 2] == uint32_t((Upper + PageBytes) >> 32));
    CHECK(f->gpu.memory[0][ibAt + 3] == 4 && f->gpu.write[0] == ibAt + 4 + DodgeA830Ring27::FenceWords);
    CHECK(f->wait(first) == Result::Busy && f->wait(first, 1000) == Result::Timeout);
    CHECK(f->submit.unmap(f->client, TaskA, f->a) == Result::Busy);
    CHECK(f->submit.open(f->second, TaskB) == Result::Ok);
    const NativeAdrenoAbiWaitFence foreign{first, 0};
    CHECK(f->submit.dispatch(f->second, TaskB, 6, &foreign, sizeof foreign, nullptr, 0) == Result::Denied);
    f->request.base.wait_fence = first;
    CHECK(f->send(&fence) == Result::Busy && !fence);
    f->request.base.wait_fence = 0;
    for (unsigned i = 1; i < 16; ++i) fence = f->send();
    uint64_t last = fence;
    CHECK(f->send(&fence) == Result::Busy && !fence);
    f->complete(0, last);
    CHECK(f->gpu.acquired == 16 && f->wait(first) == Result::Ok);
    CHECK(f->submit.close(f->second, TaskB) == Result::Ok);
    for (unsigned i = 0; i < 50; ++i) {
        last = f->send();
        f->complete(0, last);
    }
    CHECK(f->gpu.write[0] < 2048 && f->gpu.status.line.global_retired == last);
    f->close();
}

void fallback()
{
    auto f = std::make_unique<Fixture>();
    StatusMapping mapping{};
    CHECK(f->submit.mapStatus(f->client, TaskB, NativeAdrenoStatusPageType, &mapping) == Result::Denied);
    CHECK(f->submit.mapStatus(f->client, TaskA, NativeAdrenoStatusPageType, &mapping) == Result::Ok);
    CHECK(mapping.options == 0x1001 && mapping.bytes == PageBytes);
    const auto *page = static_cast<const NativeAdrenoSharedStatus *>(mapping.descriptor);
    CHECK(page->magic == NativeAdrenoStatusPageMagic && page->version == NativeAdrenoStatusPageVer && !(page->seq & 1));
    CHECK(page->flags == (NativeAdrenoStatusIrqRetire | NativeAdrenoStatusPreemption));
    f->request.base.queue = 0;
    const auto front = f->send();
    f->request.base.queue = 1;
    const auto later = f->send();
    f->complete(1, later);
    CHECK(page->global_retired == 0 && page->ring_retired[1] == later && f->wait(later) == Result::Ok);
    f->gpu.preempt = true;
    CHECK(f->submit.poll() == Result::Ok);
    f->gpu.time += 1000;
    CHECK(f->submit.poll() == Result::Timeout && !f->gpu.restartedDual && f->gpu.restarts == 1);
    CHECK(f->wait(front) == Result::Fault);
    CHECK(page->flags == NativeAdrenoStatusIrqRetire && page->fault_epoch == 1 && page->recovery_epoch == 1);
    CHECK(page->global_retired == later && page->suspends == 1);
    StatusMapping again{};
    CHECK(f->submit.mapStatus(f->client, TaskA, NativeAdrenoStatusPageType, &again) == Result::Ok &&
          again.descriptor == mapping.descriptor && again.options == mapping.options);
    const auto next = f->send();
    CHECK(f->gpu.lastRing == 0 && page->submitted == next);
    f->complete(0, next);
    CHECK(page->global_retired == next && page->ring_retired[0] == next && !(page->seq & 1));
    for (auto byte : f->gpu.status.padding) CHECK(!byte);
    f->close();
}

void displayWatch()
{
    DodgeA830RecoveryFence27 watch;
    std::atomic<unsigned> wakes{0};
    CHECK(watch.registerWake([](void *p) { ++*static_cast<std::atomic<unsigned> *>(p); }, &wakes));
    watch.arm(3, 5, 0, true);
    watch.publish({{3, 4}, 0}, false);
    CHECK(wakes == 0);
    watch.publish({{3, 5}, 0}, false);
    watch.publish({{4, 7}, 3}, false);
    CHECK(wakes == 1);
    watch.arm(0, 0, 3, false);
    CHECK(wakes == 2);
    watch.arm(0, 0, 20, false);
    watch.disarm();
    watch.publish({{4, 7}, 20}, false);
    CHECK(wakes == 2);
    watch.arm(99, 99, 99, true);
    watch.publish({{4, 7}, 20}, true);
    CHECK(wakes == 3);
    for (unsigned i = 21; i < 221; ++i) {
        std::thread irq([&] { watch.publish({{i, i}, i}, false); });
        watch.arm(i, i, i, true);
        irq.join();
        CHECK(wakes == i - 17);
    }
    CHECK(watch.unregisterWake());

    struct BlockingWake { std::atomic<bool> entered{false}, leave{false}; } blocked;
    CHECK(watch.registerWake([](void *p) {
        auto &b = *static_cast<BlockingWake *>(p);
        b.entered = true;
        while (!b.leave) std::this_thread::yield();
    }, &blocked));
    watch.arm(0, 0, 250, false);
    std::thread irq([&] { watch.publish({{250, 250}, 250}, false); });
    while (!blocked.entered) std::this_thread::yield();
    CHECK(!watch.unregisterWake());
    blocked.leave = true;
    irq.join();
    CHECK(watch.unregisterWake());
}

void faultRecovery()
{
    auto f = std::make_unique<Fixture>();
    f->gpu.verifiedHandle = f->a;
    const auto lost = f->send();
    SurfaceFence a{}, b{};
    CHECK(f->submit.producer(SurfaceA, a) && a.producer[0] == lost && !a.quarantined);
    CHECK(f->submit.producer(SurfaceB, b) && !b.producer[0] && !b.quarantined);
    const auto released = f->gpu.releases;
    f->gpu.drain = false;
    CHECK(f->submit.fault(false) == Result::Timeout && f->gpu.releases == released);
    CHECK(f->submit.producer(SurfaceA, a) && a.quarantined);
    CHECK(f->submit.producer(SurfaceB, b) && !b.quarantined);
    CHECK(f->gpu.status.line.flags & NativeAdrenoStatusPoisoned);
    CHECK(f->submit.close(f->client, TaskA) == Result::Busy);
    f->gpu.drain = true; f->gpu.failRestart = true;
    CHECK(f->submit.poll() == Result::Timeout && f->gpu.releases == released + 1);
    f->gpu.failRestart = false;
    CHECK(f->submit.poll() == Result::Ok && f->gpu.restartedDual && f->gpu.restarts == 1);
    CHECK(f->wait(lost) == Result::Fault);

    f->gpu.verifiedHandle = f->b;
    f->request.base.queue = 1;
    const auto other = f->send();
    f->complete(1, other);
    CHECK(f->submit.producer(SurfaceA, a) && a.quarantined);

    // An incomplete manifest cannot falsely clear quarantine.
    f->gpu.verifiedHandle = 0;
    f->gpu.exact = false;
    const auto unknown = f->send();
    f->complete(1, unknown);
    CHECK(f->submit.producer(SurfaceA, a) && a.quarantined);
    CHECK(f->submit.unmap(f->client, TaskA, f->a) == Result::Ok);
    CHECK(f->submit.importSurface(f->client, TaskA, 1, ClientVaStart + 0x10000, RW, &f->a) == Result::Ok);
    CHECK(f->submit.producer(SurfaceA, a) && a.quarantined);
    f->gpu.verifiedHandle = f->a;
    f->gpu.exact = true;
    const auto writer = f->send();
    CHECK(f->submit.producer(SurfaceA, a) && a.quarantined && a.producer[1] == writer);
    f->complete(1, writer);
    CHECK(f->submit.producer(SurfaceA, a) && !a.quarantined && !a.producer[1]);

    const auto hung = f->send();
    f->gpu.time += 10000;
    CHECK(f->submit.poll() == Result::Timeout && f->wait(hung) == Result::Fault);
    CHECK(f->submit.producer(SurfaceA, a) && a.quarantined);
    CHECK(f->submit.producer(SurfaceB, b) && !b.quarantined);

    f->gpu.failKick = true;
    uint64_t lostReply = 0;
    CHECK(f->send(&lostReply) == Result::Fault && !lostReply);
    CHECK(f->gpu.status.line.fault_epoch == 3 && f->gpu.restarts == 3);
    f->close();
}

void terminalDrain()
{
    auto f = std::make_unique<Fixture>();
    const auto inFlight = f->send();
    f->gpu.drain = false;
    CHECK(f->submit.shutdown() == Result::Timeout && f->gpu.releases == 0);
    CHECK(f->submit.poll() == Result::NotReady && f->wait(inFlight) == Result::NotReady);
    CHECK(!f->gpu.restarts);
    f->gpu.drain = true;
    CHECK(f->submit.shutdown() == Result::Ok && f->gpu.releases == 4);
    f->mmio.checkClean();
    f->board.stop();

    f = std::make_unique<Fixture>();
    f->mmio.tlbBusy = true;
    CHECK(f->submit.unmap(f->client, TaskA, f->a) == Result::Timeout && f->smmu.poisoned());
    CHECK(f->gpu.status.line.flags & NativeAdrenoStatusPoisoned);
    f->mmio.drainBlocked = true;
    CHECK(f->submit.shutdown() == Result::Timeout && f->gpu.releases == 0);
    f->mmio.drainBlocked = false;
    CHECK(f->submit.shutdown() == Result::Ok && f->gpu.releases == 3 && !f->gpu.restarts);
    f->mmio.checkClean();
    f->board.stop();
}

void noHardware()
{
    BoardPeer peer;
    peer.detected = Result::NoHardware;
    DodgeA830Board27 board;
    auto smmu = std::make_unique<DodgeA830Smmu27>();
    auto submit = std::make_unique<DodgeA830Submit27>();
    auto client = std::make_unique<DodgeA830Submit27::Client>();
    CHECK(board.start(peer.ops(), nullptr) == Result::NoHardware && !board.ready());
    CHECK(!peer.starts && !peer.votes && !peer.ids);
    CHECK(submit->start(board, *smmu, {}) == Result::NoHardware);
    CHECK(submit->open(*client, TaskA) == Result::NotReady && !smmu->ready());
    CHECK(submit->stop() == Result::Ok && smmu->shutdown() == Result::Ok);
}
} // namespace

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    for (unsigned i = 0; i < FirmwareCount; ++i) {
        std::ifstream file(std::filesystem::path(argv[1]) / firmwarePins()[i].name, std::ios::binary);
        CHECK(file);
        images[i] = std::vector<uint8_t>(std::istreambuf_iterator<char>(file), {});
        CHECK(images[i].size() == firmwarePins()[i].length);
        firmware[i] = {images[i].data(), images[i].size()};
    }
    struct Test { const char *name; void (*run)(); };
    for (const auto &test : {
        Test{"board_firmware", boardFirmware}, Test{"board_dcvs", boardDcvs},
        Test{"smmu_ttbr0_isolation", ttbrIsolation}, Test{"smmu_alias_teardown", smmuAlias},
        Test{"smmu_timeout_retention", smmuTimeout}, Test{"manifest_and_surface_generation", manifest},
        Test{"ring_fifo_and_validation", fifo}, Test{"status_preemption_fallback", fallback},
        Test{"display_watch", displayWatch}, Test{"surface_fault_recovery", faultRecovery},
        Test{"terminal_dma_drain", terminalDrain},
        Test{"qemu_no_hardware_model", noHardware}
    }) {
        test.run();
        std::printf("PASS %s\n", test.name);
        std::fflush(stdout);
    }
}
