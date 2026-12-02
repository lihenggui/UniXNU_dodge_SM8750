// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeLegacyDisplay27.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

using namespace dodge_display27;
using Panel = DodgeAa569Panel;
using Dpu = DodgeDpuScanout;
using Pipeline = DodgeDisplayFencePll;
using Legacy = DodgeLegacyDisplay27;
using Timer = Pipeline::Timer;
using Result = Pipeline::Result;
using Submit = Pipeline::Submit;
using FenceState = Pipeline::FenceState;

namespace {

constexpr uint64_t kBank = Dpu::kAppsSmmuBase + 0x82000;
constexpr uint64_t kCtl = Dpu::kMdpBase + 0x15000;
constexpr uint64_t kVig0 = Dpu::kMdpBase + 0x4000, kVig1 = Dpu::kMdpBase + 0x6000;
constexpr uint64_t kPeriod = DodgeLatchPll::kPeriodNs;
constexpr uint64_t kClockOffset = 2500000000;
constexpr uint32_t kHighIova = 0x88000000;

struct PanelEvent {
    enum Type { Rail, Enable, Reset, Prepare, Finish, Dcs, Delay } type;
    uint32_t key, value, third = 0;
};

struct TableMemory {
    alignas(Dpu::kPageBytes) uint64_t data[Dpu::kTableBytes / sizeof(uint64_t)] = {};
};

Dpu::Surface surface(uint64_t allocation, Dpu::Layout layout = Dpu::Layout::LinearBgra8888)
{
    constexpr uint32_t pitch = Panel::kWidth * 4;
    constexpr uint64_t bytes = pitch * uint64_t{Panel::kHeight};
    return {allocation, Panel::kWidth, Panel::kHeight, pitch, bytes, bytes, layout};
}

struct Producer {
    FenceState state = FenceState::Ready;
    Pipeline::Fence fence = {1, 10};
    Pipeline::Fence watched = {};
    unsigned captures = 0, queries = 0, watches = 0, unwatches = 0, references = 0;
};

class ObservedMutex {
public:
    static void lock(void *context)
    {
        auto &self = *static_cast<ObservedMutex *>(context);
        {
            std::lock_guard guard(self.observation);
            ++self.attempts;
            self.changed.notify_all();
        }
        self.mutex.lock();
    }

    static void unlock(void *context)
    {
        static_cast<ObservedMutex *>(context)->mutex.unlock();
    }

    void waitForAttempt(unsigned target)
    {
        std::unique_lock guard(observation);
        changed.wait(guard, [&] { return attempts >= target; });
    }

private:
    std::mutex mutex, observation;
    std::condition_variable changed;
    unsigned attempts = 0;
};

struct Rig {
    std::unique_ptr<TableMemory> tables = std::make_unique<TableMemory>();
    std::map<uint64_t, uint32_t> registers;
    std::map<uint64_t, Producer> producers;
    std::vector<PanelEvent> panelEvents;
    std::vector<Pipeline::Completion> completions;
    std::vector<uint64_t> returned, vsyncs;
    std::vector<std::pair<uint64_t, uint32_t>> writes;
    std::array<uint64_t, 3> deadlines = {};
    Dpu::Edges edges = {};
    ObservedMutex gate, snapshotLock;
    uint64_t now = 100000000, invalidPage = UINT64_MAX;
    uint32_t failDcs = UINT32_MAX;
    bool claim = true, tlbBusy = false, allowDrain = true, allowFetch = true, failVci = false;
    bool acquired = false, fetching = false, canWatch = true, failVciOff = false;
    unsigned cleanCount = 0, barrierCount = 0, fetchCount = 0;

    Rig()
    {
        registers[Dpu::kAppsSmmuBase + 0x20] = 8; // Eight SMR groups.
        registers[Dpu::kAppsSmmuBase + 0x24] = (6u << 28) | 8; // 128 global pages, eight context banks.
        registers[Dpu::kAppsSmmuBase + 0x808] = (1u << 31) | (Dpu::kMdssStreamMask << 16) | Dpu::kMdssStream;
        registers[Dpu::kAppsSmmuBase + 0xc08] = 2;
        registers[Dpu::kAppsSmmuBase + 0x1008] = 1u << 16;
        registers[Dpu::kAppsSmmuBase + 0x1808] = 1;
        registers[kBank] = 0x20;
        registers[kBank + 0x10] = 0x123;
    }

    static Rig &get(void *context) { return *static_cast<Rig *>(context); }

    Panel::Io panelIo()
    {
        return {
            this,
            [](void *c, Panel::Rail rail, bool enabled, uint32_t uv, uint32_t load) {
                auto &r = get(c);
                assert((rail == Panel::Rail::Vddio && uv == 1800000) ||
                       (rail == Panel::Rail::Vci && uv == 3000000));
                r.panelEvents.push_back({PanelEvent::Rail, static_cast<uint32_t>(rail), enabled, load});
                return rail != Panel::Rail::Vci || (enabled ? !r.failVci : !r.failVciOff);
            },
            [](void *c, uint32_t pin, bool high) {
                assert(pin == Panel::kEnablePmicGpio);
                get(c).panelEvents.push_back({PanelEvent::Enable, pin, high});
                return true;
            },
            [](void *c, uint32_t pin, bool high) {
                assert(pin == Panel::kResetGpio);
                get(c).panelEvents.push_back({PanelEvent::Reset, pin, high});
                return true;
            },
            [](void *c, const Panel::Mode &mode) {
                assert(mode.refreshHz == 120 && mode.dsiClockHz == 1363200000);
                get(c).panelEvents.push_back({PanelEvent::Prepare, mode.sliceWidth, mode.sliceHeight});
                return true;
            },
            [](void *c, const Panel::Mode &) {
                get(c).panelEvents.push_back({PanelEvent::Finish, 0, 0});
                return true;
            },
            [](void *c, Panel::Transfer transfer, uint8_t cmd, const uint8_t *bytes, size_t n) {
                assert(cmd == 0x51 ? transfer == Panel::Transfer::HighSpeed && n == 2 :
                                     transfer == Panel::Transfer::LowPower);
                auto &r = get(c);
                const unsigned value = n ? bytes[0] | (n == 2 ? bytes[1] << 8 : 0) : 0;
                r.panelEvents.push_back({PanelEvent::Dcs, cmd, value, static_cast<uint32_t>(n)});
                return r.failDcs != cmd;
            },
            [](void *c, uint32_t ms) { get(c).panelEvents.push_back({PanelEvent::Delay, ms, 0}); },
        };
    }

    Dpu::Route route(bool tiled = true)
    {
        return {0x15000, {0x4000, 0x6000}, 720, 0x82000, kHighIova, tiled};
    }

    Dpu::Tables pageTables() { return {tables->data, 0x174000000, sizeof(tables->data)}; }

    Dpu::Io dpuIo()
    {
        return {
            this,
            [](void *c, const Dpu::Route &) {
                auto &r = get(c);
                assert(!r.acquired);
                r.acquired = r.claim;
                return r.acquired;
            },
            [](void *c) {
                auto &r = get(c);
                assert(r.acquired && !r.fetching);
                r.acquired = false;
            },
            [](void *c, bool on) {
                auto &r = get(c);
                assert(r.acquired);
                if ((!on && !r.allowDrain) || (on && !r.allowFetch))
                    return false;
                r.fetching = on;
                if (on)
                    ++r.fetchCount;
                else
                    r.registers[kCtl + 0x18] = r.registers[kCtl + 0x1c] = 0;
                return true;
            },
            [](void *c, uint64_t where) {
                auto &r = get(c);
                if (where == kBank + 0x7f4)
                    return r.tlbBusy ? 1u : 0u;
                return r.registers[where];
            },
            [](void *c, uint64_t where, uint32_t value) {
                auto &r = get(c);
                assert(r.acquired);
                r.writes.emplace_back(where, value);
                if (where == kBank + 0x58)
                    r.registers[where] &= ~value;
                else
                    r.registers[where] = value;
            },
            [](void *c) { ++get(c).barrierCount; },
            [](void *c, const void *where, size_t len) {
                auto &r = get(c);
                const auto address = reinterpret_cast<uintptr_t>(where);
                const auto base = reinterpret_cast<uintptr_t>(r.tables->data);
                assert(address >= base && address + len <= base + Dpu::kTableBytes);
                ++r.cleanCount;
            },
            [](void *c, uint64_t backing, uint32_t page, uint64_t &physical) {
                if (page == get(c).invalidPage)
                    return false;
                physical = 0x900000000ull + backing * Dpu::kSlotBytes + page * uint64_t{Dpu::kPageBytes};
                return true;
            },
            [](void *c) { return get(c).edges; },
        };
    }

    Pipeline::Hooks hooks()
    {
        return {
            this,
            {&gate, ObservedMutex::lock, ObservedMutex::unlock},
            {&snapshotLock, ObservedMutex::lock, ObservedMutex::unlock},
            [](void *c) { const auto t = get(c).now; return Pipeline::Clock{t, t + kClockOffset}; },
            [](void *c, uint64_t key) { ++get(c).producers[key].references; return true; },
            [](void *c, uint64_t key) {
                auto &p = get(c).producers[key];
                assert(p.references);
                --p.references;
            },
            [](void *c, uint64_t key, Pipeline::Fence &fence) {
                auto &p = get(c).producers[key];
                ++p.captures;
                fence = p.fence;
                return p.state;
            },
            [](void *c, uint64_t key, const Pipeline::Fence &fence) {
                auto &p = get(c).producers[key];
                ++p.queries;
                if (p.watched.sequence) {
                    assert(fence.sequence == p.watched.sequence);
                    assert(fence.generation == p.watched.generation);
                }
                return p.state;
            },
            [](void *c, uint64_t key, const Pipeline::Fence &fence) {
                auto &r = get(c);
                auto &p = r.producers[key];
                ++p.watches;
                if (r.canWatch)
                    p.watched = fence;
                return r.canWatch;
            },
            [](void *c, uint64_t key, const Pipeline::Fence &fence) {
                auto &p = get(c).producers[key];
                assert(p.watched.sequence == fence.sequence);
                p.watched = {};
                ++p.unwatches;
            },
            [](void *c, Timer timer, uint64_t deadline) { get(c).deadlines[static_cast<unsigned>(timer)] = deadline; },
            [](void *c, const Pipeline::Completion &event) { get(c).completions.push_back(event); },
            [](void *c, uint64_t key) { get(c).returned.push_back(key); },
            [](void *c, uint64_t te) { get(c).vsyncs.push_back(te); },
        };
    }

    Legacy::Family family()
    {
        return {
            this,
            [](void *, uintptr_t handle, Legacy::SurfaceInfo &info) {
                if (handle == 0xabc)
                    info = {surface(4), Legacy::kBgra, 0};
                else if (handle == 0xdef)
                    info = {surface(5, Dpu::Layout::TiledBgra8888), Legacy::kOnePlaneBgra, 1};
                else
                    return false;
                return true;
            },
        };
    }

    uint64_t interrupt(uint64_t te, bool done)
    {
        edges.teNs = te;
        if (done) {
            edges.doneTeNs = te;
            edges.doneNs = te + 50000;
            registers[kCtl + 0x18] = registers[kCtl + 0x1c] = 0;
        }
        now = te + 50000;
        return te;
    }

    uint64_t frame(Pipeline &pipeline)
    {
        const auto edge = interrupt(now + kPeriod, true);
        pipeline.service();
        return edge;
    }

    void fire(Pipeline &pipeline, Timer timer, uint64_t at)
    {
        now = at;
        deadlines[static_cast<unsigned>(timer)] = 0;
        pipeline.expired(timer);
    }

    unsigned numCommands(uint32_t command) const
    {
        return static_cast<unsigned>(std::count_if(panelEvents.begin(), panelEvents.end(), [&](const auto &e) {
            return e.type == PanelEvent::Dcs && e.key == command;
        }));
    }
};

void panelPowerAndBrightness()
{
    Rig r;
    Panel panel(r.panelIo());
    auto wrong = Panel::Mode{};
    wrong.height++;
    assert(!panel.powerOn(wrong) && r.panelEvents.empty());
    assert(!panel.unblank(true) && !panel.advanceBrightness());
    assert(panel.setBrightness(UINT32_MAX, Panel::BrightnessBits::Bits12));
    assert(panel.powerOn({}) && panel.state() == Panel::State::Idle);
    assert(!panel.unblank(false));
    std::vector<uint32_t> transitions, delays, commands;
    for (const auto &e : r.panelEvents) {
        if (e.type == PanelEvent::Rail)
            transitions.push_back(e.key + 10);
        if (e.type == PanelEvent::Enable || e.type == PanelEvent::Reset)
            transitions.push_back(e.key + e.value);
        if (e.type == PanelEvent::Delay)
            delays.push_back(e.key);
        if (e.type == PanelEvent::Dcs)
            commands.push_back(e.key);
    }
    assert((transitions == std::vector<uint32_t>{10, 8, 11, 99, 98, 99}));
    assert((delays == std::vector<uint32_t>{1, 5, 4, 25, 10, 5, 30, 120}));
    assert((commands == std::vector<uint32_t>{0x11, 0x51, 0x35, 0x29}));
    assert(panel.unblank(true));
    assert(r.panelEvents.back().value == 512);
    for (unsigned i = 0; i < 7; ++i)
        assert(panel.advanceBrightness());
    assert(r.panelEvents.back().key == 0x51 && r.panelEvents.back().value == 4094);
    assert(Panel::clampBrightness(4095, Panel::BrightnessBits::Bits12) == 4094);
    assert(Panel::clampBrightness(UINT32_MAX, Panel::BrightnessBits::Bits16) == 4094);
    assert(Panel::clampBrightness(32768, Panel::BrightnessBits::Bits16) == 2047);
    assert(Panel::clampBrightness(1, Panel::BrightnessBits::Bits16) == 1);
    assert(panel.blank(true) && panel.state() == Panel::State::Sleep);
    assert(!panel.unblank(true) && r.numCommands(0x28) == 1 && r.numCommands(0x10) == 1);
    assert(panel.powerOn({}) && panel.state() == Panel::State::Idle && r.numCommands(0x11) == 2);
    assert(panel.powerOff() && panel.state() == Panel::State::Off);
    std::vector<uint32_t> off;
    for (const auto &e : r.panelEvents) {
        if (e.type == PanelEvent::Rail && !e.value)
            off.push_back(e.key == 1 ? e.third : e.third + 1);
        if (e.type == PanelEvent::Enable && !e.value)
            off.push_back(e.key);
    }
    assert((off == std::vector<uint32_t>{300, 7, 8001}));
    assert(panel.powerOff());

    r.failVci = true;
    assert(!panel.powerOn({}) && panel.state() == Panel::State::Off);
    r.failVci = false;
    r.failDcs = 0x11;
    assert(!panel.powerOn({}) && panel.state() == Panel::State::Off);
    r.failDcs = UINT32_MAX;
    assert(panel.powerOn({}));
    r.failVciOff = true;
    assert(!panel.powerOff() && panel.state() == Panel::State::Fault);
    assert(r.panelEvents.back().type == PanelEvent::Rail && r.panelEvents.back().key == 1);
    assert(!panel.powerOn({}) && !panel.unblank(true));
    r.failVciOff = false;
    assert(panel.powerOff() && panel.state() == Panel::State::Off);
}

void scanoutGeometryAndIova()
{
    Rig r;
    Dpu dpu(r.dpuIo(), r.route(), r.pageTables());
    const auto linear = surface(1), tiled = surface(2, Dpu::Layout::TiledBgra8888);
    auto bad = tiled;
    uint64_t bytes;
    assert(Dpu::surfaceBytes(linear, bytes) && bytes == linear.bytes);
    assert(dpu.supports(tiled));
    auto noTile = r.route(false);
    Dpu linearOnly(r.dpuIo(), noTile, r.pageTables());
    assert(!linearOnly.supports(tiled));
    Dpu::Route invalid = r.route();
    invalid.iovaBase = 0xfa000000;
    Dpu invalidDpu(r.dpuIo(), invalid, r.pageTables());
    assert(!invalidDpu.start() && r.writes.empty());
    bad.stride = 5759;
    assert(!dpu.supports(bad));
    bad.stride = 5764;
    assert(!dpu.supports(bad));
    bad = tiled;
    bad.height++;
    assert(!dpu.supports(bad));
    bad = linear;
    bad.descriptorBytes--;
    assert(!dpu.supports(bad));
    bad = linear;
    bad.stride = UINT64_MAX;
    assert(!dpu.supports(bad));

    r.registers[Dpu::kAppsSmmuBase + 0x808] |= 1u << 16; // Route also includes a foreign SID.
    assert(!dpu.start() && !r.acquired && r.writes.empty());
    r.registers[Dpu::kAppsSmmuBase + 0x808] &= ~(1u << 16);
    r.tlbBusy = true;
    assert(!dpu.start() && r.registers[kBank + 0x10] == 0x123 && r.registers[kBank] == 0x20 && !r.acquired);
    r.tlbBusy = false;
    assert(dpu.start());
    assert(r.registers[kBank + 0x10] == ((7u << 15) | 5u) && r.registers[kBank] == 0x61);
    assert(r.registers[kBank + 0x24] == 1);
    assert(r.tables->data[2] == (r.pageTables().physical | 3));
    const auto rootEntry = (kHighIova >> 21) & 511;
    assert(r.tables->data[rootEntry] == ((r.pageTables().physical + Dpu::kPageBytes) | 3));
    r.invalidPage = 5;
    assert(dpu.stage(linear) == Dpu::kNoSlot && !r.tables->data[512]);
    r.invalidPage = UINT64_MAX;
    const int a = dpu.stage(linear), b = dpu.stage(tiled);
    assert(a == 0 && b == 1 && (r.tables->data[512] & 0x0000fffffffff000ULL) == 0x902000000ull);
    assert(dpu.commit(a, r.now));
    assert(!dpu.commit(b, r.now));
    assert(r.registers[kCtl + 0x18] == 3 && r.registers[kCtl + 0x1c] == 1);
    assert(r.registers[kVig0 + 0x14] == kHighIova && r.registers[kVig1 + 0x14] == kHighIova);
    assert(r.registers[kVig1 + 0x08] == 720 && r.registers[kVig1 + 0x24] == 5760);
    assert(r.registers[kVig0 + 0x34] == 0x03020001 && r.cleanCount >= 4 && r.barrierCount);
    Dpu::Latch completion;
    r.interrupt(r.now + kPeriod, false);
    assert(!dpu.complete(r.edges, r.now, completion));
    r.interrupt(r.edges.teNs, true);
    r.registers[kCtl + 0x18] = 3;
    assert(!dpu.complete(r.edges, r.now, completion));
    r.registers[kCtl + 0x18] = 0;
    const uint64_t te = r.edges.teNs;
    r.interrupt(r.now + kPeriod, false); // Late reader keeps the completed frame's TE.
    assert(dpu.complete(r.edges, r.now, completion) && completion.shown == a &&
           completion.previous == Dpu::kNoSlot && completion.teNs == te);
    assert(dpu.commit(b, r.now));
    assert(r.registers[kVig0 + 0x14] == kHighIova + Dpu::kSlotBytes &&
           (r.registers[kVig0 + 0x30] & (1u << 30)));
    r.allowDrain = false;
    assert(!dpu.stop() && r.acquired && r.registers[kBank] == 0x61);
    r.allowDrain = true;
    assert(dpu.stop() && !r.acquired && r.registers[kBank] == 0x20 && !r.tables->data[512]);
}

void pllDriftAndTimerHealing()
{
    DodgeLatchPll pll;
    uint64_t edge = 100000000;
    auto plan = pll.arm(edge, true);
    assert(!plan.coarse && plan.deadline == edge + 150000);
    pll.confirmed(edge, false);
    plan = pll.arm(edge + 50000, true);
    assert(plan.coarse && plan.deadline == edge + kPeriod - 300000);
    assert(!pll.arm(plan.deadline, false).coarse);
    assert(!pll.arm(edge + 17 * kPeriod, true).coarse);
    for (unsigned i = 0; i < 32; ++i) {
        edge += kPeriod + 80000;
        pll.confirmed(edge, false);
    }
    assert(pll.anchor() == edge && pll.period() > kPeriod + 70000 && pll.period() < kPeriod + 80001);
    pll.confirmed(edge + kPeriod, true);
    assert(!pll.anchor() && pll.period() == kPeriod && !pll.arm(edge + kPeriod + 50000, true).coarse);
    pll.confirmed(edge + 2 * kPeriod, false);
    assert(pll.arm(edge + 2 * kPeriod + 50000, true).coarse);
    assert(pll.arm(UINT64_MAX - 1, false).deadline == UINT64_MAX);

    Rig r;
    Panel panel(r.panelIo());
    Dpu dpu(r.dpuIo(), r.route(), r.pageTables());
    Pipeline pipeline(panel, dpu, r.hooks());
    assert(pipeline.start({}, 2));
    assert(pipeline.submit({1, surface(1), 0, 0}) == Submit::Accepted);
    uint64_t stamped = r.frame(pipeline);
    assert(pipeline.submit({2, surface(2), 0, 0}) == Submit::Accepted);
    const unsigned latch = static_cast<unsigned>(Timer::Latch);
    assert(r.deadlines[latch] == stamped + kPeriod - 300000);
    stamped = r.interrupt(stamped + kPeriod - 20000, true);
    r.fire(pipeline, Timer::Latch, r.now);
    assert(r.completions.size() == 2 && r.completions.back().absoluteNs == stamped);
    assert(pipeline.submit({3, surface(3), 0, 0}) == Submit::Accepted);
    assert(r.deadlines[latch] == r.now + 150000);
    stamped = r.frame(pipeline);
    assert(pipeline.submit({4, surface(4), 0, 0}) == Submit::Accepted);
    assert(r.deadlines[latch] == stamped + kPeriod - 300000);
    assert(pipeline.stop());
}

void producerFencesAndRestart()
{
    Rig r;
    Panel panel(r.panelIo());
    Dpu dpu(r.dpuIo(), r.route(), r.pageTables());
    Pipeline pipeline(panel, dpu, r.hooks());
    assert(pipeline.start({}, 3));
    r.producers[1].state = FenceState::Pending;
    assert(pipeline.submit({11, surface(1), 0, 0}) == Submit::Accepted);
    assert(!r.fetching && r.producers[1].watches == 1);
    const unsigned fence = static_cast<unsigned>(Timer::Fence);
    assert(r.deadlines[fence] == r.now + 2000000);
    r.producers[1].fence.sequence = 20; // The captured target is immutable.
    r.fire(pipeline, Timer::Fence, r.deadlines[fence]);
    assert(r.producers[1].queries == 1 && r.producers[1].captures == 1);
    r.producers[1].state = FenceState::Ready;
    pipeline.service(); // GPU IRQ work-loop wake.
    assert(r.fetching && r.producers[1].unwatches == 1 && !r.deadlines[fence]);
    assert(pipeline.submit({12, surface(2), 0, 0}) == Submit::Accepted);
    assert(pipeline.submit({13, surface(3), 0, 0}) == Submit::Busy);
    assert(pipeline.submit({14, surface(1), 0, 0}) == Submit::Busy);

    const uint64_t te = r.frame(pipeline);
    assert(r.completions.size() == 1 && r.completions[0].cookie == 11 && r.completions[0].absoluteNs == te);
    assert(r.registers[kCtl + 0x18] == 3 && r.completions[0].returnedAllocation == 0);
    // Fault the front while a different surface is armed. Draining hands back
    // the front and the unaffected request is rearmed without losing its fence.
    assert(pipeline.gpuFault(1, 1));
    assert((r.returned == std::vector<uint64_t>{1}) && !r.producers[1].references);
    assert(r.registers[kCtl + 0x18] == 3 && r.producers[2].captures == 1);
    assert(pipeline.submit({15, surface(1), 0, 0}) == Submit::Quarantined);

    r.canWatch = false;
    r.producers[3].state = FenceState::Pending;
    assert(pipeline.submit({13, surface(3), 0, 0}) == Submit::Accepted);
    assert(r.deadlines[fence] == r.now + 200000);
    assert(pipeline.gpuFault(3, 1));
    assert(r.completions.size() == 1);
    r.frame(pipeline);
    assert(r.completions.size() == 3 && r.completions[1].cookie == 12 &&
           r.completions[1].result == Result::Presented &&
           r.completions[2].cookie == 13 && r.completions[2].result == Result::ProducerFault);
    pipeline.gpuRestarted(2);
    assert(!pipeline.recoverSurface(1, 1) && !pipeline.recoverSurface(1, 2));
    r.producers[1].fence = {2, 30};
    assert(pipeline.recoverSurface(1, 2));
    assert(pipeline.submit({16, surface(3), 0, 0}) == Submit::Quarantined);
    assert(pipeline.submit({17, surface(1), 0, 0}) == Submit::Accepted);
    assert(!pipeline.gpuFault(1, 1));
    r.frame(pipeline);
    assert(r.completions.back().cookie == 17 && r.completions.back().returnedAllocation == 2 &&
           !r.producers[2].references);

    // A fault in the armed request leaves it pinned until DMA drains.
    assert(pipeline.submit({18, surface(6), 0, 0}) == Submit::Accepted);
    r.allowDrain = false;
    assert(pipeline.gpuFault(6, 2) && r.producers[6].references == 1);
    r.frame(pipeline);
    assert(r.completions.back().cookie == 17 && r.producers[6].references == 1);
    r.allowDrain = true;
    pipeline.service();
    assert(r.completions.back().cookie == 18 && r.completions.back().result == Result::ProducerFault);
    assert(!r.producers[6].references && pipeline.stop());
}

void scanoutFaultAndTimeout()
{
    Rig r;
    Panel panel(r.panelIo());
    Dpu dpu(r.dpuIo(), r.route(), r.pageTables());
    Pipeline pipeline(panel, dpu, r.hooks());
    assert(pipeline.start({}, 2));
    assert(pipeline.submit({1, surface(1), 0, 0}) == Submit::Accepted);
    r.registers[kBank + 0x58] = (1u << 30) | 2;
    r.frame(pipeline);
    assert(r.completions.back().result == Result::ScanoutFailure && !r.producers[1].references);
    assert(r.registers[kBank + 0x58] == 0 && r.registers[kBank + 0x8] == 1);
    assert(pipeline.submit({2, surface(2), 0, 0}) == Submit::Accepted);
    r.allowDrain = false;
    r.fire(pipeline, Timer::Latch, r.now + 100000000);
    assert(r.completions.size() == 1 && r.producers[2].references);
    assert(!pipeline.stop() && r.producers[2].references);
    r.allowDrain = true;
    assert(pipeline.stop() && !r.producers[2].references && r.completions.back().result == Result::Cancelled);

    assert(pipeline.start({}, 2));
    assert(pipeline.submit({3, surface(3), 0, 0}) == Submit::Accepted);
    r.fire(pipeline, Timer::Latch, r.now + 100000000);
    assert(r.completions.back().result == Result::TimedOut);
    r.producers[4].state = FenceState::Unknown;
    assert(pipeline.submit({4, surface(4), 0, 0}) == Submit::Accepted);
    r.fire(pipeline, Timer::Fence, r.now + 5000000000);
    assert(r.completions.back().cookie == 4 && r.completions.back().result == Result::TimedOut);
    assert(pipeline.stop());
}

struct Snapshot {
    std::mutex mutex;
    std::condition_variable condition;
    bool entered = false;
    bool finish = false;
    uint64_t allocation = 0;

    static bool copy(void *context, const Dpu::Surface &buffer)
    {
        auto &self = *static_cast<Snapshot *>(context);
        std::unique_lock guard(self.mutex);
        self.allocation = buffer.allocation;
        self.entered = true;
        self.condition.notify_all();
        self.condition.wait(guard, [&] { return self.finish; });
        return true;
    }
    void waitForCopy()
    {
        std::unique_lock guard(mutex);
        condition.wait(guard, [&] { return entered; });
    }
    void releaseCopy()
    {
        std::lock_guard guard(mutex);
        finish = true;
        condition.notify_all();
    }
};

void snapshotTeardownAndScanReturn()
{
    Rig r;
    Panel panel(r.panelIo());
    Dpu dpu(r.dpuIo(), r.route(), r.pageTables());
    Pipeline pipeline(panel, dpu, r.hooks());
    assert(pipeline.start({}, 3));
    assert(pipeline.submit({1, surface(1), 0, 0}) == Submit::Accepted);
    r.frame(pipeline);
    Snapshot snapshot;
    std::thread reader([&] { assert(pipeline.snapshot(Snapshot::copy, &snapshot)); });
    snapshot.waitForCopy();
    assert(snapshot.allocation == 1);
    assert(pipeline.submit({2, surface(2), 0, 0}) == Submit::Accepted);
    assert(pipeline.submit({3, surface(3), 0, 0}) == Submit::Accepted);
    const auto latched = r.frame(pipeline);
    assert(r.completions.size() == 1 && r.producers[1].references == 1);
    assert(r.registers[kCtl + 0x18] == 0 && r.tables->data[512]); // Old backing is pinned.
    assert(pipeline.submit({4, surface(1), 0, 0}) == Submit::Busy);

    std::thread teardown([&] { assert(pipeline.stop()); });
    r.snapshotLock.waitForAttempt(3); // start, snapshot, then the blocked teardown.
    assert(r.acquired && r.producers[1].references == 1 && r.completions.size() == 1);
    snapshot.releaseCopy();
    reader.join();
    teardown.join();
    assert(r.completions.size() == 3 && r.completions[1].cookie == 2 &&
           r.completions[1].returnedAllocation == 1 && r.completions[1].absoluteNs == latched &&
           r.completions[2].cookie == 3 && r.completions[2].result == Result::Cancelled);
    assert((r.returned == std::vector<uint64_t>{2}) && !r.acquired &&
           !r.producers[1].references && !r.producers[2].references && !r.producers[3].references);
    assert(!pipeline.snapshot(Snapshot::copy, &snapshot));
    assert(pipeline.start({}, 3));

    // Rotate three producer allocations without ever handing back the displayed backing.
    for (uintptr_t i = 0; i < 100; ++i) {
        const uint64_t allocation = i % 3 + 1;
        assert(pipeline.submit({100 + i, surface(allocation), 0, 0}) == Submit::Accepted);
        r.frame(pipeline);
        assert(r.producers[allocation].references == 1);
        if (i) {
            const uint64_t previous = (i - 1) % 3 + 1;
            assert(r.completions.back().returnedAllocation == previous && !r.producers[previous].references);
        }
    }
    assert(pipeline.stop());
}

template <typename T>
T readWire(const void *record, size_t offset)
{
    T value;
    std::memcpy(&value, static_cast<const uint8_t *>(record) + offset, sizeof(value));
    return value;
}

template <typename T>
void writeWire(void *record, size_t offset, T value)
{
    std::memcpy(static_cast<uint8_t *>(record) + offset, &value, sizeof(value));
}

using Abi = Legacy::Layout24A446;
using Swap = std::array<uint8_t, Abi::requestBytes>;

void setupSwap(Swap &swap, uintptr_t handle)
{
    for (const size_t rect : {Abi::rect0, Abi::rect1}) {
        writeWire(swap.data(), rect + 8, Panel::kWidth);
        writeWire(swap.data(), rect + 12, Panel::kHeight);
    }
    writeWire(swap.data(), Abi::masks, 0x80000001u);
    writeWire(swap.data(), Abi::masks + 4, handle ? 0x80000000u : 0x80000001u);
    writeWire(swap.data(), Abi::masks + 8, 0xff000000u);
    writeWire(swap.data(), Abi::dimensions, Panel::kWidth);
    writeWire(swap.data(), Abi::dimensions + 4, Panel::kHeight);
    writeWire(swap.data(), Abi::surfaces, handle);
}

void legacy24A446AndTimedPresent()
{
    Rig r;
    Legacy display(r.panelIo(), r.dpuIo(), r.route(), r.pageTables(), r.hooks(), r.family());
    assert(display.start());
    Swap a = {}, b = {}, blank = {};
    setupSwap(a, 0xabc);
    setupSwap(b, 0xdef);
    setupSwap(blank, 0);
    Pipeline::Request decoded = {};
    assert(display.validateSwap(a.data(), a.size(), {}, decoded) && decoded.surface.allocation == 4);
    assert(display.validateSwap(b.data(), b.size(), {}, decoded) &&
           decoded.surface.layout == Dpu::Layout::TiledBgra8888);
    assert(!display.validateSwap(a.data(), a.size() - 1, {}, decoded));
    writeWire(a.data(), Abi::rect0, 1u);
    assert(!display.validateSwap(a.data(), a.size(), {}, decoded));
    writeWire(a.data(), Abi::rect0, 0u);
    writeWire(a.data(), Abi::options + 8, 1u);
    assert(!display.validateSwap(a.data(), a.size(), {}, decoded));
    writeWire(a.data(), Abi::options + 8, 0u);
    writeWire(a.data(), Abi::surfaces + 8, uintptr_t{0xdef});
    assert(!display.validateSwap(a.data(), a.size(), {}, decoded));
    writeWire(a.data(), Abi::surfaces + 8, uintptr_t{0});
    writeWire(blank.data(), Abi::masks + 8, 0xff000001u);
    assert(!display.validateSwap(blank.data(), blank.size(), {}, decoded));
    writeWire(blank.data(), Abi::masks + 8, 0xff000000u);

    std::array<uint8_t, Abi::instanceBytes> family = {};
    Legacy::Bytes inst = {family.data(), family.size()}, first = {a.data(), a.size()}, next = {b.data(), b.size()};
    const auto base = reinterpret_cast<uintptr_t>(inst.data);
    const auto firstAddress = reinterpret_cast<uintptr_t>(first.data);
    const auto secondAddress = reinterpret_cast<uintptr_t>(next.data);
    assert(Legacy::installDimensions(inst));
    assert(readWire<uint32_t>(inst.data, Abi::width) == 1440 && readWire<uint32_t>(inst.data, Abi::height) == 3168);
    writeWire(inst.data, Abi::head, firstAddress);
    writeWire(inst.data, Abi::tail, secondAddress + Abi::next);
    writeWire(first.data, Abi::previous, base + Abi::head);
    writeWire(first.data, Abi::next, secondAddress);
    assert(!Legacy::activatePendingSwap(inst, first, next)); // Wrong prev-link.
    writeWire(next.data, Abi::previous, firstAddress + Abi::next);
    assert(Legacy::activatePendingSwap(inst, first, next));
    assert(readWire<uintptr_t>(inst.data, Abi::current) == firstAddress &&
           readWire<uintptr_t>(inst.data, Abi::head) == secondAddress &&
           readWire<uintptr_t>(next.data, Abi::previous) == base + Abi::head);
    assert(!Legacy::activatePendingSwap(inst, next, {})); // Active current swap.
    writeWire(inst.data, Abi::current, uintptr_t{});
    assert(Legacy::activatePendingSwap(inst, next, {}));
    assert(!readWire<uintptr_t>(inst.data, Abi::head) &&
           readWire<uintptr_t>(inst.data, Abi::tail) == base + Abi::head);

    assert(display.setBrightness(4095, Panel::BrightnessBits::Bits12));
    auto refresh = Legacy::refresh([](uint64_t ns) { return ns * 3; });
    assert(refresh.minimumFixed32 == (1ull << 32) / 120 && refresh.minimumAbsolute == kPeriod * 3 &&
           refresh.minimumFixed32 == refresh.maximumFixed32 && refresh.minimumAbsolute == refresh.maximumAbsolute);
    std::array<char, 64> key;
    key.fill('x');
    uint32_t count = 7, mask = 9;
    assert(Legacy::supportedFrameInfo(0, &count, key.data(), &mask) == Legacy::kUnsupported &&
           !count && !mask && std::all_of(key.begin(), key.end(), [](char c) { return c == 0; }));
    assert(Legacy::supportedFrameInfo(0, nullptr, key.data(), &mask) == Legacy::kBadArgument);
    count = 5;
    assert(Legacy::collectCompletionReports(0, nullptr, &count, 0) == Legacy::kUnsupported && !count);
    assert(Legacy::collectCompletionReports(0, nullptr, nullptr, 0) == Legacy::kUnsupported);

    assert(display.submitSwap(a.data(), a.size(), {}) == Submit::Accepted);
    const auto initial = r.frame(display.events());
    const auto target = initial + 3 * kPeriod + kClockOffset;
    assert(display.submitSwap(b.data(), b.size(), {target, 0x1234}) == Submit::Accepted);
    assert(!r.registers[kCtl + 0x18] && r.deadlines[static_cast<unsigned>(Timer::Present)]);
    r.interrupt(initial + kPeriod, false);
    display.events().service();
    assert(!r.registers[kCtl + 0x18]);
    r.interrupt(initial + 2 * kPeriod, false);
    display.events().service();
    assert(r.registers[kCtl + 0x18] == 3);
    const uint64_t confirmed = r.interrupt(initial + 3 * kPeriod, true);
    display.events().service();
    Legacy::SwapInfo info = {};
    assert(Legacy::makeSwapInfo(54, r.completions.back(), info));
    assert(info.swapId == 54 && !info.reserved && info.words[0] == confirmed + kClockOffset &&
           !info.words[1] && info.words[2] == target && info.words[3] == 0x1234 && !info.words[4]);
    assert(r.completions.back().returnedAllocation == 4);
    assert(display.submitSwap(blank.data(), blank.size(), {}) == Submit::Accepted);
    assert(r.completions.back().result == Result::Blanked && r.completions.back().returnedAllocation == 5 &&
           !r.fetching && r.panelEvents.back().value == 0);
    assert(display.stop(true) && r.numCommands(0x10) == 1);
    assert(display.start() && r.numCommands(0x11) == 2 && display.stop());
}

} // namespace

int main()
{
    const struct { const char *name; void (*run)(); } tests[] = {
        {"aa569_power_dcs_backlight", panelPowerAndBrightness},
        {"dpu_geometry_iova_te_commit", scanoutGeometryAndIova},
        {"pll_120hz_drift_self_healing", pllDriftAndTimerHealing},
        {"producer_fence_irq_and_gpu_recovery", producerFencesAndRestart},
        {"scanout_fault_timeout_and_drain", scanoutFaultAndTimeout},
        {"snapshot_teardown_and_scan_return", snapshotTeardownAndScanReturn},
        {"legacy_24A446_frame_swap_info_and_timed_present", legacy24A446AndTimedPresent},
    };
    for (const auto &test : tests) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
