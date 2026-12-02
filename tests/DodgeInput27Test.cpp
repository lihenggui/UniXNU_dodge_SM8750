// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeHidLifecycle27.h"
#include "DodgeS3910Touch27.h"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <sanitizer/lsan_interface.h>

using namespace dodge::input27;

namespace {

Gate mutexGate(std::mutex &mutex) {
    return {&mutex, [](void *p) { static_cast<std::mutex *>(p)->lock(); },
                    [](void *p) { static_cast<std::mutex *>(p)->unlock(); }};
}

struct GeniModel {
    unsigned failAt = 0, step = 0;
    bool claimed = false, serial = false, avdd = false, pins = false, reset = false, mapped = false;
    bool wrapper = false, vdd = false, foreign = false, hardResetFails = false, failDetach = false;
    bool dmaFault = false, shortDma = false, noResetAck = false, attn = true;
    unsigned resets = 0, hardResets = 0, wrapperOns = 0, wrapperOffs = 0, txCount = 0;
    std::mutex busGate, sharedGate;
    uint32_t regs[0x1000 / 4]{};
    std::unique_ptr<uint8_t[]> arena;
    std::deque<std::vector<uint8_t>> wire;
    std::vector<unsigned> waits;
    GeniModel() {
        reg(GENI_FW_REVISION_RO) = 0xb0102;
        reg(GENI_IF_DISABLE_RO) = 1;
        reg(SE_HW_PARAM_0) = 32u << 24 | 16u << 16;
    }
    uint32_t &reg(unsigned offset) { assert(offset % 4 == 0 && offset < sizeof(regs)); return regs[offset / 4]; }
    bool fail() { return ++step == failAt; }
    bool clean() const { return !claimed && !serial && !avdd && !pins && !mapped && !wrapper && !vdd && !arena; }

    static uint32_t read(void *p, uint32_t reg) { return static_cast<GeniModel *>(p)->reg(reg); }
    static void write(void *p, uint32_t reg, uint32_t value) {
        static_cast<GeniModel *>(p)->write(reg, value);
    }
    void write(uint32_t offset, uint32_t value) {
        reg(offset) = value;
        switch (offset) {
        case SE_GENI_M_CMD0:
            assert(mapped && avdd && !reset && pins && serial);
            reg(SE_GENI_STATUS) |= 1;
            break;
        case SE_GENI_M_CMD_CTRL_REG:
            reg(SE_GENI_STATUS) &= ~1u;
            reg(SE_GENI_M_IRQ_STATUS) = GENI_M_CMD_CANCEL_DONE;
            break;
        case SE_GENI_M_IRQ_CLEAR: reg(SE_GENI_M_IRQ_STATUS) &= ~value; break;
        case SE_DMA_TX_IRQ_CLR: reg(SE_DMA_TX_IRQ_STAT) &= ~value; break;
        case SE_DMA_RX_IRQ_CLR: reg(SE_DMA_RX_IRQ_STAT) &= ~value; break;
        case SE_DMA_TX_FSM_RST:
            ++resets;
            if (!noResetAck) reg(SE_DMA_TX_IRQ_STAT) = GENI_DMA_RESET_DONE;
            break;
        case SE_DMA_RX_FSM_RST:
            ++resets;
            if (!noResetAck) reg(SE_DMA_RX_IRQ_STAT) = GENI_DMA_RESET_DONE;
            break;
        case SE_DMA_RX_LEN:
            if (!dmaFault) {
                assert(value <= 4096);
                reg(SE_DMA_RX_LEN_IN) = value;
                if (wire.empty()) std::fill_n(arena.get() + 4096, value, 0x33);
                else {
                    assert(wire.front().size() == value);
                    std::copy(wire.front().begin(), wire.front().end(), arena.get() + 4096);
                    wire.pop_front();
                }
                reg(SE_DMA_RX_IRQ_STAT) = GENI_DMA_DONE;
            }
            break;
        case SE_DMA_TX_LEN:
            ++txCount;
            if (dmaFault) reg(SE_DMA_TX_IRQ_STAT) = GENI_DMA_AHB_ERR;
            else {
                reg(SE_DMA_TX_LEN_IN) = shortDma ? value - 1 : value;
                reg(SE_DMA_TX_IRQ_STAT) = GENI_DMA_DONE;
                reg(SE_GENI_M_IRQ_STATUS) = GENI_M_CMD_DONE;
                reg(SE_GENI_STATUS) &= ~1u;
            }
            break;
        default: break;
        }
    }

    SharedOps shared() {
        return {mutexGate(sharedGate), this,
            [](void *p, uintptr_t base, bool on) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(base == S3910Board::wrapper && on != m.wrapper);
                if (on && m.fail()) return -5;
                m.wrapper = on;
                if (on) ++m.wrapperOns; else ++m.wrapperOffs;
                return 0;
            },
            [](void *p, const char *rail, unsigned uv, bool on) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(std::string(rail) == "pm_humu_l4" && uv == 1800000 && on != m.vdd);
                if (on && m.fail()) return -5;
                m.vdd = on;
                return 0;
            }};
    }

    S3910GeniOps operations() {
        return {mutexGate(busGate), this,
            [](void *p, uintptr_t se, uintptr_t wrapper, geni_io *a, geni_io *b) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(se == 0xa90000 && wrapper == 0xac0000 && m.wrapper && !m.claimed);
                if (m.fail()) return -5;
                m.claimed = true;
                if (m.foreign) m.reg(SE_GSI_EVENT_EN) = 1;
                *a = {p, read, write, [](void *, unsigned us) { assert(us == 1); }};
                *b = {p, [](void *, uint32_t offset) { assert(offset == 4); return 0x40000000u; }, nullptr, nullptr};
                return 0;
            },
            [](void *p) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(m.claimed && !m.serial && !m.mapped);
                m.claimed = false;
                return 0;
            },
            [](void *p, bool on, unsigned *rate, unsigned *select) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(m.claimed && on != m.serial);
                if (on && m.fail()) return -5;
                m.serial = on;
                if (on) { *rate = 19200000; *select = 0; }
                return 0;
            },
            [](void *p, unsigned sid, unsigned pin, bool on) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(m.vdd && sid == 9 && pin == 3 && on != m.avdd);
                if (on && m.fail()) return -5;
                m.avdd = on;
                return 0;
            },
            [](void *p, unsigned reset, unsigned attention, bool on) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(reset == 161 && attention == 162 && on != m.pins);
                if (on && m.fail()) return -5;
                m.pins = on;
                return 0;
            },
            [](void *p, unsigned pin, bool on) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(m.pins && pin == 161);
                m.reset = on;
                return 0;
            },
            [](void *p, unsigned pin, bool *asserted) {
                assert(pin == 162);
                *asserted = static_cast<GeniModel *>(p)->attn;
                return 0;
            },
            [](void *p, unsigned ms) { static_cast<GeniModel *>(p)->waits.push_back(ms); },
            [](void *p, geni_spi *) { return static_cast<GeniModel *>(p)->fail() ? -5 : 0; },
            [](void *p, uintptr_t smmu, unsigned sid, size_t size, geni_spi::geni_dma *dma) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(!m.mapped && smmu == 0x15000000 && sid == 0xa3 && size == 519);
                if (m.fail()) return -5;
                m.arena = std::make_unique<uint8_t[]>(8192);
                m.mapped = true;
                auto maintain = +[](void *, void *, size_t n) { assert(n && n <= 519); };
                *dma = {p, maintain, maintain, maintain, m.arena.get(), m.arena.get() + 4096, 0x1000, 0x2000, 4096};
                return 0;
            },
            [](void *p, uintptr_t smmu, unsigned sid) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(m.mapped && smmu == 0x15000000 && sid == 0xa3);
                assert(!m.reg(SE_GENI_STATUS) && !m.reg(SE_GENI_DMA_MODE_EN));
                assert(!m.reg(SE_DMA_TX_PTR_L) && !m.reg(SE_DMA_RX_PTR_L));
                if (m.failDetach) return -5;
                m.arena.reset();
                m.mapped = false;
                return 0;
            },
            [](void *p, uintptr_t se) {
                auto &m = *static_cast<GeniModel *>(p);
                assert(se == 0xa90000 && m.claimed);
                ++m.hardResets;
                if (m.hardResetFails) return -110;
                m.reg(SE_GENI_STATUS) = 0;
                m.noResetAck = false;
                return 0;
            }};
    }

    void response(uint8_t code, const std::vector<uint8_t> &data = {}) {
        wire.push_back({0xa5, code, uint8_t(data.size()), 0});
        if (!data.empty()) {
            std::vector<uint8_t> body{0xa5, 3};
            body.insert(body.end(), data.begin(), data.end());
            body.resize(data.size() + 7, 0x5a);
            wire.push_back(std::move(body));
        }
    }

    void negotiate() {
        std::vector<uint8_t> id(24), app(38);
        id[1] = 1;
        app[12] = 16;
        app[33] = TouchTracker::rawWidth >> 8;
        app[35] = TouchTracker::rawHeight >> 8;
        app[36] = 10;
        response(0x10, id);
        response(1);
        response(1, app);
        response(1);
        response(1);
        response(1, {2, 0});
        response(1);
        response(1, {0x18,8,1,6,8,7,8,8,16,9,16,3,0});
        response(1);
    }
};

void sharedTeardown() {
    GeniModel m;
    SharedQup1 shared(m.shared());
    using R = SharedQup1::Resource;
    assert(shared.acquire(R::Wrapper) == 0);
    assert(shared.acquire(R::TouchVdd) == 0);
    S3910Geni bus(shared, m.operations());
    assert(bus.start() == 0 && bus.start() == 0);
    assert(m.wrapperOns == 1 && m.wrapperOffs == 0 && m.reg(0x278) == (50u << 10));
    assert((m.waits == std::vector<unsigned>{200, 10, 80}));
    assert(bus.stop() == 0 && bus.stop() == 0);
    assert(m.wrapper && m.vdd && !m.avdd && !m.mapped && !m.claimed);
    assert(shared.release(R::TouchVdd) == 0 && shared.release(R::Wrapper) == 0);
    assert(m.clean() && m.wrapperOffs == 1);
    assert(shared.release(R::Wrapper) == -22);
    assert(bus.start() == 0 && bus.stop() == 0 && m.clean());
}

void startRollback() {
    for (unsigned stage = 1; stage <= 8; ++stage) {
        GeniModel m;
        SharedQup1 shared(m.shared());
        S3910Geni bus(shared, m.operations());
        m.failAt = stage;
        assert(bus.start() == -5 && m.clean());
        assert(bus.start() == 0 && bus.stop() == 0 && m.clean());
    }
    GeniModel m;
    m.foreign = true;
    SharedQup1 shared(m.shared());
    S3910Geni bus(shared, m.operations());
    assert(bus.start() == -16 && m.clean() && m.reg(SE_GSI_EVENT_EN) == 1);
}

void dmaRecovery() {
    GeniModel m;
    SharedQup1 shared(m.shared());
    S3910Geni bus(shared, m.operations());
    assert(bus.start() == 0);
    uint8_t rx[4]{1,2,3,4};
    unsigned initial = m.txCount;
    m.dmaFault = true;
    assert(bus.transfer(nullptr, rx, sizeof(rx)) == -5);
    assert(m.txCount == initial + 1 && m.resets >= 2 && bus.generation() == 2 && m.mapped);
    assert(rx[0] == 1 && rx[3] == 4);
    m.dmaFault = false;
    m.shortDma = true;
    assert(bus.transfer(nullptr, rx, sizeof(rx)) == -5 && rx[3] == 4);
    m.shortDma = false;
    assert(bus.transfer(nullptr, rx, sizeof(rx)) == 0 && rx[0] == 0x33 && rx[3] == 0x33);
    m.noResetAck = true;
    m.hardResetFails = true;
    assert(bus.stop() == -110 && m.mapped && m.serial);
    assert(bus.transfer(nullptr, rx, sizeof(rx)) == -19);
    m.hardResetFails = false;
    m.failDetach = true;
    assert(bus.stop() == -5 && m.mapped && m.hardResets == 2);
    m.failDetach = false;
    assert(bus.stop() == 0 && m.clean());
}

std::vector<uint8_t> contacts(unsigned n) {
    std::vector<uint8_t> result(1 + n * 6);
    result[0] = uint8_t(n);
    return result;
}
void put(std::vector<uint8_t> &frame, unsigned index, unsigned id, unsigned x, unsigned y, uint8_t type = 1) {
    auto *p = frame.data() + 1 + 6 * index;
    p[0] = uint8_t(id);
    p[1] = type;
    p[2] = uint8_t(x);
    p[3] = uint8_t(x >> 8);
    p[4] = uint8_t(y);
    p[5] = uint8_t(y >> 8);
}

void wireNegotiation() {
    GeniModel model;
    SharedQup1 shared(model.shared());
    S3910Geni spi(shared, model.operations());
    S3910Touch touch(spi);
    model.negotiate();
    assert(touch.start() == 0 && model.wire.empty());
    TouchFrame frame;
    auto payload = contacts(1);
    put(payload, 0, 7, 1000, 2000);
    model.response(0x11, payload);
    model.attn = false;
    assert(touch.poll(1, frame) == 0 && !frame.count && !model.wire.empty());
    model.attn = true;
    assert(touch.poll(2, frame) == 1 && frame.count == 1 && frame.contacts[0].id == 7);
    model.response(0x10);
    assert(touch.poll(3, frame) == -104 && frame.count == 1 && frame.contacts[0].phase == ContactPhase::Up);
    model.negotiate();
    assert(touch.start() == 0 && model.wire.empty());
    assert(touch.stop(frame) == 0 && model.clean());
}

void tenContacts() {
    TouchTracker tracker;
    TouchFrame frame;
    auto p = contacts(10);
    for (unsigned i = 0; i < 10; ++i) put(p, i, 9 - i, 16 * (i + 200), 16 * (2 * i + 100), i % 2 + 1);
    assert(tracker.consume(0x11, p.data(), p.size(), 1, frame) == 1 && frame.count == 10);
    for (unsigned i = 0; i < 10; ++i) {
        assert(frame.contacts[i].id == i && frame.contacts[i].x == 209 - i);
        assert(frame.contacts[i].phase == ContactPhase::Down);
    }
    uint8_t hid[TouchTracker::hidReportBytes]{};
    TouchTracker::hidReport(frame, hid);
    assert(hid[0] == 3 && hid[1] == 3 && hid[61] == 10);
    assert(tracker.consume(0x11, p.data(), p.size(), 2, frame) == 1);
    assert(frame.contacts[9].phase == ContactPhase::Move);
    p[1] = 8; // Duplicate identifier.
    assert(tracker.consume(0x11, p.data(), p.size(), 3, frame) == -71);
    assert(tracker.consume(0x11, p.data(), p.size() - 1, 3, frame) == -71);
    assert(tracker.consume(0x23, p.data(), p.size(), 3, frame) == 0);
    auto palm = contacts(1);
    put(palm, 0, 0, 100, 100, 3);
    assert(tracker.consume(0x11, palm.data(), palm.size(), 4, frame) == 1 && frame.count == 10);
    TouchTracker::hidReport(frame, hid);
    assert(hid[1] == 2 && hid[55] == 2 && hid[61] == 10);
    tracker.cancel(frame);
    assert(frame.count == 0);
}

void orientationAndHome() {
    TouchTracker tracker;
    TouchFrame frame;
    auto p = contacts(1);
    const unsigned expected[][4] = {{200,700,1440,3168},{2467,200,3168,1440},
                                     {1239,2467,1440,3168},{700,1239,3168,1440}};
    for (unsigned i = 0; i < 4; ++i) {
        assert(tracker.orient(static_cast<Orientation>(i), frame));
        if (i) assert(frame.count == 1 && frame.contacts[0].phase == ContactPhase::Up);
        put(p, 0, 0, 3200, 11200);
        assert(tracker.consume(0x11, p.data(), p.size(), i, frame) == 1);
        assert(frame.contacts[0].x == expected[i][0] && frame.contacts[0].y == expected[i][1]);
        assert(frame.width == expected[i][2] && frame.height == expected[i][3]);
    }
    assert(tracker.orient(Orientation::Portrait, frame));
    put(p, 0, 3, 720 * 16, 3168 * 16);
    assert(tracker.consume(0x11, p.data(), p.size(), 100, frame) == 1);
    assert(frame.contacts[0].origin == Edge::Bottom && frame.contacts[0].y == 3167);
    put(p, 0, 3, 720 * 16, 2950 * 16);
    assert(tracker.consume(0x11, p.data(), p.size(), 220, frame) == 1 && frame.gesture == Gesture::Home);
    assert(tracker.consume(0x11, p.data(), p.size(), 230, frame) == 1 && frame.gesture == Gesture::None);
    tracker.cancel(frame);
    assert(tracker.orient(Orientation::Clockwise90, frame));
    put(p, 0, 2, 1439 * 16, 1500 * 16);
    assert(tracker.consume(0x11, p.data(), p.size(), 300, frame) == 1);
    put(p, 0, 2, 1200 * 16, 1500 * 16);
    assert(tracker.consume(0x11, p.data(), p.size(), 400, frame) == 1 && frame.gesture == Gesture::Home);

    tracker.cancel(frame);
    auto two = contacts(2);
    put(two, 0, 1, 1439 * 16, 1500 * 16);
    put(two, 1, 2, 900 * 16, 1400 * 16);
    assert(tracker.consume(0x11, two.data(), two.size(), 500, frame) == 1);
    put(p, 0, 1, 1200 * 16, 1500 * 16);
    assert(tracker.consume(0x11, p.data(), p.size(), 600, frame) == 1 && frame.gesture == Gesture::None);
}

struct RecursiveGate {
    std::recursive_mutex mutex;
    static thread_local unsigned depth;
    Gate bindings() {
        return {this,
            [](void *p) { static_cast<RecursiveGate *>(p)->mutex.lock(); ++depth; },
            [](void *p) { assert(depth); --depth; static_cast<RecursiveGate *>(p)->mutex.unlock(); },
            [](void *) { return depth != 0; }};
    }
};
thread_local unsigned RecursiveGate::depth = 0;

struct HidModel;
struct Peer {
    HidModel *model;
    unsigned id;
    std::atomic<int> refs{1};
    static std::atomic<int> live;
    Peer(HidModel *m, unsigned i) : model(m), id(i) { ++live; }
    ~Peer() { --live; }
    static void retain(void *p) { assert(++static_cast<Peer *>(p)->refs > 1); }
    static void release(void *p) {
        auto *peer = static_cast<Peer *>(p);
        int left = --peer->refs;
        assert(left >= 0);
        if (!left) delete peer;
    }
};
std::atomic<int> Peer::live{0};

struct HidModel {
    std::mutex gate, blocker;
    std::condition_variable changed;
    HidLifecycle *manager = nullptr;
    bool block = false, inside = false, proceed = false, reenter = false, parentDefers = false;
    bool failStart = false, terminateOnStop = false, synchronousComplete = false;
    unsigned opens = 0, closes = 0, reports = 0;
    std::vector<unsigned> started, stopped, terminated;
    Peer *loop = new Peer(this, 4), *device = new Peer(this, 0), *event = new Peer(this, 1);
    Peer *provider = new Peer(this, 5), *client = new Peer(this, 6), *other = new Peer(this, 7);

    void waitOpen() {
        std::unique_lock<std::mutex> lock(blocker);
        changed.wait(lock, [&] { return inside; });
    }
    void unblock() {
        std::lock_guard<std::mutex> lock(blocker);
        proceed = true;
        changed.notify_one();
    }
    void checkOutside() {
        assert(RecursiveGate::depth == 0);
        // A callback can reacquire and release the very same nonrecursive gate.
        std::lock_guard<std::mutex> lock(gate);
    }

    HidEndpoint endpoint(Peer *peer, Peer *parent) {
        return {peer, parent,
            [](void *p, void *provider) {
                auto &e = *static_cast<Peer *>(p);
                assert(static_cast<Peer *>(provider)->id == (e.id ? 0u : 5u));
                auto &m = *e.model;
                m.checkOutside();
                m.started.push_back(e.id);
                return !(e.id && m.failStart);
            },
            [](void *p, void *) {
                auto &e = *static_cast<Peer *>(p);
                auto &m = *e.model;
                m.checkOutside();
                m.stopped.push_back(e.id);
                if (e.id && m.terminateOnStop) {
                    bool defer = false;
                    assert(m.manager->didTerminate(74, defer) && defer);
                }
            },
            [](void *p, void *, uint32_t options, bool *defer) {
                auto &e = *static_cast<Peer *>(p);
                auto &m = *e.model;
                m.checkOutside();
                assert(!*defer && (options == 73 || options == 74));
                m.terminated.push_back(e.id);
                if (e.id && m.parentDefers) {
                    if (m.synchronousComplete) m.manager->completeTermination(HidParent::EventDriver);
                    *defer = true;
                }
                return true;
            }};
    }

    HidBindings bindings() {
        return {mutexGate(gate), {Peer::retain, Peer::release}, loop, endpoint(device, provider), endpoint(event, device),
            [](void *p, void *, uint32_t) {
                auto &m = *static_cast<Peer *>(p)->model;
                m.checkOutside();
                ++m.opens;
                if (m.block) {
                    std::unique_lock<std::mutex> lock(m.blocker);
                    m.inside = true;
                    m.changed.notify_one();
                    m.changed.wait(lock, [&] { return m.proceed; });
                }
                return true;
            },
            [](void *p, void *, uint32_t) {
                auto &m = *static_cast<Peer *>(p)->model;
                m.checkOutside();
                ++m.closes;
            },
            [](void *p, void *event, const void *report, size_t bytes) {
                auto &m = *static_cast<Peer *>(p)->model;
                assert(event == m.event && report && bytes == 1);
                m.checkOutside();
                ++m.reports;
                if (m.reenter) {
                    assert(m.manager->dispatch(report, bytes) == int(HidResult::Busy));
                    bool defer = false;
                    assert(m.manager->didTerminate(73, defer) && defer);
                }
                return 0;
            }};
    }

    ~HidModel() {
        for (auto *peer : {loop, device, event, provider, client, other}) if (peer) Peer::release(peer);
        assert(Peer::live == 0);
    }
};

void reentrantLifecycle() {
    HidModel m;
    {
        HidLifecycle life(m.bindings());
        m.manager = &life;
        assert(life.start() == HidResult::Ok && life.start() == HidResult::Ok);
        assert((m.started == std::vector<unsigned>{0, 1}));
        assert(life.open(m.client) == HidResult::Ok);
        m.reenter = true;
        uint8_t byte = 0;
        assert(life.dispatch(&byte, 1) == 0);
        assert(m.reports == 1 && m.closes == 1);
        assert((m.terminated == std::vector<unsigned>{1, 0}));
        assert((m.stopped == std::vector<unsigned>{1, 0}));
        assert(life.dispatch(&byte, 1) == int(HidResult::Inactive));
        bool defer = true;
        assert(life.didTerminate(73, defer) && !defer);
        assert(life.start() == HidResult::Inactive && life.stop() == HidResult::Ok);
    }
    assert(m.loop->refs == 1 && m.device->refs == 1 && m.event->refs == 1 &&
           m.provider->refs == 1 && m.client->refs == 1);
}

void recursiveGateRestoration() {
    RecursiveGate gate;
    HidModel m;
    HidBindings bindings = m.bindings();
    bindings.gate = gate.bindings();
    HidLifecycle life(bindings);
    m.manager = &life;
    bindings.gate.enter(&gate);
    bindings.gate.enter(&gate);
    assert(life.start() == HidResult::Ok && RecursiveGate::depth == 2);
    assert(life.open(m.client) == HidResult::Ok && RecursiveGate::depth == 2);
    life.willTerminate();
    uint8_t report = 0;
    assert(life.dispatch(&report, 1) == int(HidResult::Inactive) && m.stopped.empty());
    assert(life.start() == HidResult::Inactive && RecursiveGate::depth == 2);
    bool defer = true;
    assert(life.didTerminate(73, defer) && !defer);
    assert(RecursiveGate::depth == 2 && (m.stopped == std::vector<unsigned>{1, 0}));
    bindings.gate.leave(&gate);
    bindings.gate.leave(&gate);
}

void concurrentOpenTerminate() {
    HidModel m;
    HidLifecycle life(m.bindings());
    m.manager = &life;
    m.block = m.parentDefers = true;
    assert(life.start() == HidResult::Ok);
    HidResult opened = HidResult::Failed;
    std::thread worker([&] { opened = life.open(m.client, 3); });
    m.waitOpen();
    assert(life.open(m.other) == HidResult::Busy);
    assert(life.close(m.other) == HidResult::Busy);
    bool defer = false;
    assert(life.didTerminate(73, defer) && defer);
    assert(m.stopped.empty() && m.terminated.empty());
    m.unblock();
    worker.join();
    assert(opened == HidResult::Inactive && m.opens == 1 && m.closes == 1);
    assert(m.stopped.empty() && (m.terminated == std::vector<unsigned>{1, 0}));
    assert(life.stop() == HidResult::Busy);
    life.completeTermination(HidParent::EventDriver);
    assert((m.stopped == std::vector<unsigned>{1, 0}));
    assert(life.didTerminate(73, defer) && !defer && m.client->refs == 1 && m.other->refs == 1);
}

void terminateDuringStop() {
    HidModel m;
    HidLifecycle life(m.bindings());
    m.manager = &life;
    m.terminateOnStop = true;
    assert(life.start() == HidResult::Ok && life.stop() == HidResult::Ok);
    assert((m.terminated == std::vector<unsigned>{0}));
    assert((m.stopped == std::vector<unsigned>{1, 0}));
    bool defer = true;
    assert(life.didTerminate(74, defer) && !defer);
}

void partialParentAllocation() {
    enum Path : uint8_t { Service, EventService, Full };
    static_assert(HidAbi24A446::eventDriverInstanceBytes > HidAbi24A446::deviceInstanceBytes);
    for (HidParent parent : {HidParent::Device, HidParent::EventDriver}) {
        unsigned layers = parent == HidParent::Device ? 1 : 2;
        for (unsigned allocated = 0; allocated <= layers; ++allocated) {
            auto *object = new uint8_t[HidAbi24A446::eventDriverInstanceBytes]{};
            auto set = [&](unsigned offset) {
                auto *expansion = new uint8_t[64];
                std::memcpy(object + offset, &expansion, sizeof(expansion));
            };
            object[0] = parent == HidParent::Device ? 0 : 1;
            if (parent == HidParent::Device) {
                if (allocated) set(HidAbi24A446::deviceExpansionOffset);
            } else {
                if (allocated) set(HidAbi24A446::eventServiceExpansionOffset);
                if (allocated == 2) set(HidAbi24A446::eventDriverExpansionOffset);
            }
            object[1] = allocated == layers ? Full : allocated ? EventService : Service;
            const HidParentFree finalize = {
                [](void *p) {
                    auto *bytes = static_cast<uint8_t *>(p);
                    assert(bytes[1] == Full);
                    uint8_t *allocation = nullptr;
                    auto offset = bytes[0] ? HidAbi24A446::eventDriverExpansionOffset : HidAbi24A446::deviceExpansionOffset;
                    std::memcpy(&allocation, bytes + offset, sizeof(allocation));
                    assert(allocation);
                    delete[] allocation;
                    if (bytes[0]) {
                        std::memcpy(&allocation, bytes + HidAbi24A446::eventServiceExpansionOffset, sizeof(allocation));
                        assert(allocation);
                        delete[] allocation;
                    }
                    delete[] bytes;
                },
                [](void *p) {
                    auto *bytes = static_cast<uint8_t *>(p);
                    assert(bytes[1] == EventService);
                    uint8_t *allocation = nullptr;
                    std::memcpy(&allocation, bytes + HidAbi24A446::eventServiceExpansionOffset, sizeof(allocation));
                    assert(allocation);
                    delete[] allocation;
                    delete[] bytes;
                },
                [](void *p) {
                    auto *bytes = static_cast<uint8_t *>(p);
                    assert(bytes[1] == Service);
                    delete[] bytes;
                }
            };
            freeHidParent24A446(parent, object, finalize);
        }
    }
    assert(__lsan_do_recoverable_leak_check() == 0);
}

void finalRelease() {
    for (unsigned i = 0; i < 20; ++i) {
        HidModel m;
        auto life = std::make_unique<HidLifecycle>(m.bindings());
        m.manager = life.get();
        m.failStart = true;
        assert(life->start() == HidResult::Failed);
        assert((m.stopped == std::vector<unsigned>{1, 0}));
        m.failStart = false;
        m.parentDefers = m.synchronousComplete = true;
        assert(life->start() == HidResult::Ok);
        assert(life->open(m.client) == HidResult::Ok);
        bool defer = true;
        assert(life->didTerminate(73, defer) && !defer);
        for (auto *peer : {m.loop, m.device, m.event, m.provider}) if (peer) Peer::release(peer);
        life.reset();
        assert(Peer::live == 2);
        // Keep only the other two external references for the fixture destructor.
        m.loop = m.device = m.event = m.provider = nullptr;
    }
    assert(Peer::live == 0 && __lsan_do_recoverable_leak_check() == 0);
}

} // namespace

int main() {
    const struct { const char *name; void (*run)(); } tests[] = {
        {"shared-clock-and-vdd-release", sharedTeardown},
        {"start-failure-rollback-and-foreign-owner", startRollback},
        {"dma-reset-hard-reset-fence-and-detach-retry", dmaRecovery},
        {"touchcomm-negotiation-attention-and-restart", wireNegotiation},
        {"ten-contacts-validation-and-hid-liftoff", tenContacts},
        {"four-orientations-and-home-gesture", orientationAndHome},
        {"hid-gate-reentry-and-local-terminate-defer", reentrantLifecycle},
        {"hid-recursive-gate-depth-and-will-terminate", recursiveGateRestoration},
        {"hid-concurrent-open-and-deferred-termination", concurrentOpenTerminate},
        {"hid-termination-reentered-from-stop", terminateDuringStop},
        {"hid-partial-parent-allocation-finalizers", partialParentAllocation},
        {"hid-final-release-with-leak-check", finalRelease},
    };
    for (auto test : tests) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
    size_t count = sizeof(tests) / sizeof(tests[0]);
    std::printf("RESULT %zu/%zu\n", count, count);
}
