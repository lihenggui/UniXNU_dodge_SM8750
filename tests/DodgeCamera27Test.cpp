// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeAvCaptureBridge27.h"
#include "DodgePm8550Flash27.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <utility>
#include <vector>

using namespace dodge::camera27;

namespace {

constexpr Slot Slots[] = {Slot::Wide, Slot::Ultrawide, Slot::Telephoto, Slot::Front};
constexpr SlotProfile Sensor{0x36, {0x0016, 2}, 0x1234, 0xffff, 800, 2000,
                             0x0c, {3, 1}, 20, 900, 25, 0x19, {0xf101, 2}, 0, 1};
constexpr SlotProfile Profiles[SlotCount] = {
    Sensor, Sensor, Sensor, {0, {0x0016, 2}, 0x1234, 0xffff, 800, 2000, 0, {}, 0, 0, 0, 0, {}, 0, 0}
};

struct CameraModel {
    enum Event { ResetOn = 100, ResetOff, MclkOn, MclkOff, RailOn = 200, RailOff = 300,
                 I2c = 400, PhyOn = 500, PhyOff = 510, SensorOn = 520, SensorOff };
    struct Message { Bus bus; uint8_t master, address; std::vector<uint8_t> tx; size_t rxSize; };
    std::vector<unsigned> events;
    std::vector<Message> messages;
    std::vector<Route> routes;
    std::array<bool, static_cast<size_t>(Rail::Count)> rail{};
    int fail = -1, persistent = -1;
    uint8_t idLo = 0x34;

    Result event(unsigned eventId) {
        events.push_back(eventId);
        if (static_cast<int>(eventId) == persistent) return Result::Io;
        if (static_cast<int>(eventId) == fail) {
            fail = -1;
            return Result::Io;
        }
        return Result::Ok;
    }

    Platform platform(bool present = true) {
        return {this, present,
                [](void *ctx, Rail rail, bool enable) {
                    auto &m = *static_cast<CameraModel *>(ctx);
                    const auto i = static_cast<unsigned>(rail);
                    m.rail[i] = enable; // Exercise rollback after an effect with an error return.
                    return m.event((enable ? RailOn : RailOff) + i);
                },
                [](void *ctx, Slot slot, const Wiring &port, bool assertReset) {
                    assert(wiring(slot) == &port);
                    return static_cast<CameraModel *>(ctx)->event(assertReset ? ResetOn : ResetOff);
                },
                [](void *ctx, Slot slot, const Wiring &port, uint32_t hz) {
                    assert(wiring(slot) == &port && (hz == MclkHz || !hz));
                    return static_cast<CameraModel *>(ctx)->event(hz ? MclkOn : MclkOff);
                },
                [](void *ctx, uint32_t us) { static_cast<CameraModel *>(ctx)->events.push_back(us); },
                [](void *ctx, Bus bus, uint8_t master, uint8_t address, const uint8_t *tx, size_t txSize,
                   uint8_t *rx, size_t rxSize) {
                    auto &m = *static_cast<CameraModel *>(ctx);
                    m.messages.push_back({bus, master, address, {tx, tx + txSize}, rxSize});
                    for (size_t i = 0; i < rxSize; ++i) rx[i] = i == 0 ? 0x12 : m.idLo;
                    return m.event(I2c);
                },
                [](void *ctx, Slot slot, const Route &route, Block block, bool enable) {
                    assert(route.phy == wiring(slot)->phy && route.phyBase == wiring(slot)->phyBase);
                    auto &m = *static_cast<CameraModel *>(ctx);
                    m.routes.push_back(route);
                    return m.event((enable ? PhyOn : PhyOff) + static_cast<unsigned>(block));
                },
                [](void *ctx, Slot, bool enable) {
                    return static_cast<CameraModel *>(ctx)->event(enable ? SensorOn : SensorOff);
                }};
    }
};

void powerAndI2c() {
    using M = CameraModel;
    M model;
    Camss camera(model.platform(), Profiles, false);
    const uint8_t expectedPhy[] = {5, 1, 3, 4};
    const uint8_t expectedMaster[] = {1, 0, 0, 0};
    const Bus expectedBus[] = {Bus::Cci0, Bus::Cci0, Bus::Cci1, Bus::Geni};
    const uint8_t resetSid[] = {8, 0xff, 6, 0xff};
    for (unsigned i = 0; i < SlotCount; ++i) {
        const auto slot = Slots[i];
        const auto &port = *wiring(slot);
        assert(port.phy == expectedPhy[i] && port.resetSpmiSid == resetSid[i]);
        model.events.clear();
        assert(camera.powerOn(slot) == Result::Ok);
        assert(camera.powerOn(Slots[(i + 1) % SlotCount]) == Result::Busy);
        std::vector<unsigned> expected{M::ResetOn};
        for (size_t j = 0; j < port.railCount; ++j)
            expected.push_back(M::RailOn + static_cast<unsigned>(port.rails[j]));
        expected.insert(expected.end(), {800, M::MclkOn, M::ResetOff, 2000, M::I2c});
        assert(model.events == expected);
        const auto &id = model.messages.back();
        assert(id.bus == expectedBus[i] && id.master == expectedMaster[i]);
        assert(id.address == (slot == Slot::Front ? 0x20 : 0x36));
        assert(id.tx == (std::vector<uint8_t>{0, 0x16}) && id.rxSize == 2);
        uint8_t value = 0;
        assert(camera.readSensor(slot, {0x12, 1}, &value, 1) == Result::Ok && value == 0x12);
        assert(camera.readSensor(slot, {0x112, 1}, &value, 1) == Result::Invalid);
        assert(camera.writeSensor(slot, {0x0100, 2}, &value, 1) == Result::Ok);
        assert(model.messages.back().tx == (std::vector<uint8_t>{1, 0, 0x12}));
        model.events.clear();
        assert(camera.powerOff(slot) == Result::Ok);
        expected = {M::ResetOn, M::MclkOff};
        for (size_t j = port.railCount; j > 0; --j)
            expected.push_back(M::RailOff + static_cast<unsigned>(port.rails[j - 1]));
        assert(model.events == expected);
        assert(camera.readSensor(slot, {0, 1}, &value, 1) == Result::Unavailable);
    }
    assert(camera.powerOn(static_cast<Slot>(255)) == Result::Invalid);
    SlotProfile unknown[SlotCount]{};
    Camss unbound(model.platform(), unknown, false);
    assert(unbound.powerOn(Slot::Wide) == Result::Unsupported);
}

void powerRollback() {
    using M = CameraModel;
    M model;
    Camss camera(model.platform(), Profiles, true);
    model.fail = M::MclkOn;
    assert(camera.powerOn(Slot::Wide) == Result::Io);
    assert(model.events.back() == M::RailOff);
    for (auto value : model.rail) assert(!value);
    model.idLo = 0xff;
    assert(camera.powerOn(Slot::Wide) == Result::Unavailable);
    for (auto value : model.rail) assert(!value);
    model.idLo = 0x34;
    model.fail = M::ResetOff;
    model.persistent = M::MclkOff;
    assert(camera.powerOn(Slot::Wide) == Result::Fault);
    assert(camera.powerOn(Slot::Front) == Result::Busy);
    model.persistent = -1;
    assert(camera.powerOff(Slot::Wide) == Result::Ok);
    for (auto value : model.rail) assert(!value);
}

void dualRoutesAndLenses() {
    using M = CameraModel;
    M model;
    Camss camera(model.platform(), Profiles, true);
    assert(camera.powerOn(Slot::Wide) == Result::Ok);
    assert(camera.powerOn(Slot::Telephoto) == Result::Ok);
    assert(camera.powerOn(Slot::Front) == Result::Busy);
    assert(camera.startStream(Slot::Wide) == Result::Ok);
    model.fail = M::PhyOn + 2;
    assert(camera.startStream(Slot::Telephoto) == Result::Io);
    assert(!camera.streaming(Slot::Telephoto) && camera.streaming(Slot::Wide));
    assert(camera.startStream(Slot::Telephoto) == Result::Ok);
    assert(model.routes.front().csidBase == 0x0ad27000 && model.routes.front().ife == 0);
    const auto &r = model.routes.back();
    assert(r.ife == 1 && r.csidBase == 0x0ad2a000 && r.ifeBase == 0x0ac96000);
    assert(camera.focus(Slot::Wide, 19) == Result::Invalid);
    assert(camera.focus(Slot::Wide, 901) == Result::Invalid);
    assert(camera.focus(Slot::Wide, 700) == Result::Ok);
    assert(model.messages.back().tx == (std::vector<uint8_t>{3, 2, 188}));
    assert(camera.stabilize(Slot::Wide, true) == Result::Ok);
    assert(model.messages.back().tx == (std::vector<uint8_t>{0xf1, 1, 1}));
    assert(camera.stabilize(Slot::Ultrawide, true) == Result::Unsupported);
    assert(camera.focus(Slot::Front, 50) == Result::Unsupported);

    model.persistent = M::PhyOff + 2;
    assert(camera.powerOff(Slot::Wide) == Result::Io);
    assert(!camera.streaming(Slot::Wide) && camera.streaming(Slot::Telephoto));
    assert(camera.powerOn(Slot::Front) == Result::Busy);
    model.persistent = -1;
    const auto messages = model.messages.size();
    assert(camera.powerOff(Slot::Wide) == Result::Ok);
    assert(model.messages.size() == messages + 2);
    assert(model.messages[messages].tx == (std::vector<uint8_t>{0xf1, 1, 0}));
    assert(model.messages.back().tx == (std::vector<uint8_t>{3, 0, 25}));
    assert(model.rail[static_cast<size_t>(Rail::Pm8010L5)]);
    assert(camera.powerOff(Slot::Telephoto) == Result::Ok);
    for (auto value : model.rail) assert(!value);
}

struct CciModel {
    std::vector<std::pair<uint16_t, uint32_t>> writes;
    std::vector<uint32_t> queue;
    std::vector<uint32_t> fifo{0x3322116d, 0x77665544};
    unsigned fifoIndex{}, ticks{};
    uint32_t irq{}, level{2}, version{0x12340000};
    bool nack{}, timeout{}, noAck{};

    CciMmio io() {
        return {this,
                [](void *ctx, uint16_t offset) -> uint32_t {
                    auto &m = *static_cast<CciModel *>(ctx);
                    if (offset == 0) return m.version;
                    if (offset == 0xc0c) return m.irq;
                    if (offset == 0x11c || offset == 0x21c) return m.level;
                    if (offset == 0x118 || offset == 0x218) return m.fifo.at(m.fifoIndex++);
                    return 0;
                },
                [](void *ctx, uint16_t offset, uint32_t value) {
                    auto &m = *static_cast<CciModel *>(ctx);
                    m.writes.emplace_back(offset, value);
                    if (offset == 0xc08) m.irq &= ~value;
                    if (offset == 0x034) m.irq |= (value == 1 ? 1u << 25 : 1u << 26);
                    if (offset == 0x004 && !m.noAck) m.irq |= 1u << 24;
                    if (offset == 0x410 || offset == 0x610) m.queue.push_back(value);
                    if (offset != 0x008) return;
                    m.fifoIndex = 0;
                    const unsigned master = value == 2 ? 0 : 1;
                    if (!m.timeout) m.irq |= (m.nack ? (1u << (28 + master * 2)) :
                        ((m.queue.back() & 0xf) == 10 ? 1u : 0x100u) << (master * 12));
                },
                [](void *ctx, uint32_t us) { static_cast<CciModel *>(ctx)->ticks += us; }};
    }
};

void cciTransactions() {
    CciModel model;
    CciMaster cci(model.io());
    const uint8_t reg[] = {0x12, 0x34};
    uint8_t rx[7]{};
    assert(cci.transfer(0, 0x36, reg, 2, rx, 5) == Result::Unavailable);
    assert(cci.initialize() == Result::Ok);
    assert(cci.transfer(1, 0x36, reg, 2, rx, 7) == Result::Ok);
    assert(model.queue == (std::vector<uint32_t>{0x361, 0x34122b, 0x7a}));
    for (size_t i = 0; i < sizeof(rx); ++i) assert(rx[i] == 0x11 * (i + 1));
    const uint8_t tx[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    model.queue.clear();
    assert(cci.transfer(0, 0x0c, tx, sizeof(tx), nullptr, 0) == Result::Ok);
    assert(model.queue == (std::vector<uint32_t>{0xc1, 0x030201a9, 0x07060504, 0x000a0908, 0x108}));
    assert(cci.transfer(2, 0x36, reg, 2, rx, 5) == Result::Invalid);
    assert(cci.transfer(0, 0x78, reg, 2, rx, 5) == Result::Invalid);
    assert(cci.transfer(0, 0x36, reg, 2, rx, 13) == Result::Invalid);
    model.nack = true;
    assert(cci.transfer(1, 0x36, reg, 2, rx, 5) == Result::Io);
    model.nack = false;
    model.level = 1;
    assert(cci.transfer(1, 0x36, reg, 2, rx, 5) == Result::Io);
    model.level = 2;
    assert(cci.transfer(1, 0x36, reg, 2, rx, 5) == Result::Ok);
    model.timeout = model.noAck = true;
    assert(cci.transfer(0, 0x36, reg, 2, rx, 5) == Result::Timeout);
    assert(model.ticks == 40000);
    assert(cci.transfer(0, 0x36, reg, 2, rx, 5) == Result::Unavailable);
    model.timeout = false;
    assert(cci.transfer(1, 0x36, reg, 2, rx, 5) == Result::Ok);
}

struct FlashModel {
    uint8_t registers[256]{};
    std::vector<std::pair<unsigned, unsigned>> writes;
    Thermal temp{Thermal::Normal};
    uint64_t clock{300};
    int dropOffset{-1};
    bool monitorFails{};

    FlashModel() {
        registers[4] = 0x18;
        registers[5] = 7;
    }

    Spmi io(bool present = true) {
        return {this, present,
                [](void *ctx, uint8_t sid, uint16_t reg, uint8_t &out) {
                    assert(sid == 1 && reg >= 0xee00 && reg < 0xef00);
                    out = static_cast<FlashModel *>(ctx)->registers[reg - 0xee00];
                    return Result::Ok;
                },
                [](void *ctx, uint8_t sid, uint16_t reg, uint8_t data) {
                    assert(sid == 1 && reg >= 0xee00 && reg < 0xef00);
                    auto &m = *static_cast<FlashModel *>(ctx);
                    const auto offset = reg - 0xee00;
                    m.writes.emplace_back(offset, data);
                    if (offset != m.dropOffset) m.registers[offset] = data;
                    return Result::Ok;
                },
                [](void *ctx, Thermal &out) {
                    const auto &m = *static_cast<FlashModel *>(ctx);
                    out = m.temp;
                    return m.monitorFails ? Result::Io : Result::Ok;
                },
                [](void *ctx) { return static_cast<FlashModel *>(ctx)->clock; }};
    }
};

void torchDerating() {
    FlashModel model;
    Pm8550Flash flash(model.io(), {400000, 1700000, 1280, 1});
    assert(flash.initialize() == Result::Ok);
    assert(flash.torch(UINT32_MAX, 750) == Result::Ok);
    auto out = flash.output();
    assert(out.mode == FlashMode::Torch && out.warmUa == 300000 && out.coolUa == 100000);
    assert(model.registers[0x42] == 19 && model.registers[0x43] == 59);
    assert(model.registers[0x3e] == 0 && model.registers[0x3f] == 0);
    model.registers[7] = 0x10;
    assert(flash.service() == Result::Ok);
    out = flash.output();
    assert(out.warmUa == 150000 && out.coolUa == 50000);
    model.registers[7] = 0x40;
    assert(flash.service() == Result::Fault);
    assert(flash.output().mode == FlashMode::Off && model.registers[0x4e] == 0);
    model.registers[7] = 0;
    assert(flash.torch(200000, 500) == Result::Fault);
    assert(flash.rearm() == Result::Ok);
    assert(flash.torch(200000, 500) == Result::Ok);
    model.monitorFails = true;
    assert(flash.service() == Result::Io && flash.output().mode == FlashMode::Off);
}

void flashTimersAndFaults() {
    FlashModel model;
    Pm8550Flash flash(model.io(), {500000, 3000000, 1280, 0});
    assert(flash.initialize() == Result::Ok);
    assert(flash.strobe(1000000, 500, 9) == Result::Invalid);
    assert(flash.strobe(1000000, 1001, 20) == Result::Invalid);
    assert(flash.strobe(UINT32_MAX, 1000, UINT16_MAX) == Result::Ok);
    assert(flash.output().warmUa == 1500000 && flash.output().coolUa == 0);
    assert(flash.output().timeoutMs == 1270 && model.registers[0x3e] == 0xff);
    assert(model.registers[0x42] == 119 && model.registers[0x4e] == 1);
    assert(flash.torch(100000, 500) == Result::Busy);
    model.clock += 1269;
    assert(flash.service() == Result::Ok && flash.output().mode == FlashMode::Strobe);
    ++model.clock;
    assert(flash.service() == Result::Ok && flash.output().mode == FlashMode::Off);
    assert(flash.strobe(2000000, 500, 119) == Result::Ok);
    assert(flash.output().timeoutMs == 110 && model.registers[0x3f] == 0x8b);
    model.temp = Thermal::Warm;
    assert(flash.service() == Result::Ok && flash.output().mode == FlashMode::Off);

    model.dropOffset = 0x3f;
    model.writes.clear();
    assert(flash.strobe(1000000, 500, 70) == Result::Io);
    for (auto [offset, value] : model.writes)
        if (offset == 0x4e) assert((value & 3) == 0); // Refuse to arm either channel.
    model.dropOffset = -1;
    model.temp = Thermal::Normal;
    assert(flash.rearm() == Result::Ok);
    assert(flash.torch(100000, 500) == Result::Ok);
    assert(flash.emergencyOff() == Result::Ok);
    assert(flash.output().mode == FlashMode::Off);
}

constexpr Format Nv12{PixelFormat::Nv12, 640, 480};
constexpr Surface Surfaces[] = {{1, 460800, 307200, 640, 640}, {2, 460800, 307200, 640, 640}};

void frameRing() {
    FrameRing ring;
    Surface surface{};
    Lease a{}, b{}, c{}, d{};
    Frame frame{};
    assert(ring.reserve(a, surface) == Result::Unavailable);
    Surface overlapping[] = {Surfaces[0], Surfaces[1]};
    overlapping[1].uvOffset = 1;
    assert(ring.configure(Nv12, overlapping, 2) == Result::Invalid);
    overlapping[1] = Surfaces[0];
    assert(ring.configure(Nv12, overlapping, 2) == Result::Invalid);
    assert(ring.configure(Nv12, Surfaces, 2) == Result::Ok);
    assert(ring.reserve(a, surface) == Result::Ok && surface.ioSurfaceId == 1);
    assert(ring.reserve(b, surface) == Result::Ok && surface.ioSurfaceId == 2);
    assert(ring.reserve(c, surface) == Result::Busy);
    assert(ring.complete(a, Slot::Wide, 10) == Result::Ok);
    assert(ring.complete(b, Slot::Wide, 20) == Result::Ok);
    assert(ring.reserve(c, surface) == Result::Ok && c.index == a.index && c.token != a.token);
    assert(ring.complete(a, Slot::Wide, 11) == Result::Invalid);
    assert(ring.dropped() == 1);
    assert(ring.acquire(frame) == Result::Ok && frame.timestampNs == 20 && frame.sequence == 2);
    assert(ring.reserve(d, surface) == Result::Busy);
    assert(ring.cancel(c) == Result::Ok && ring.dropped() == 2);
    assert(ring.reserve(d, surface) == Result::Ok && d.index == c.index);
    ring.flush();
    assert(ring.complete(d, Slot::Front, 30) == Result::Invalid);
    assert(ring.configure(Nv12, Surfaces, 2) == Result::Busy);
    assert(ring.release(frame.lease) == Result::Ok);
    assert(ring.release(frame.lease) == Result::Invalid);
    constexpr Surface Raw[] = {{3, 384000, 0, 800, 0}, {4, 384000, 0, 800, 0}};
    assert(ring.configure({PixelFormat::Raw10, 638, 480}, Raw, 2) == Result::Invalid);
    assert(ring.configure({PixelFormat::Raw10, 640, 480}, Raw, 2) == Result::Ok);
    assert(ring.configure({PixelFormat::Raw16, 640, 480}, Raw, 2) == Result::Invalid);
}

struct MediaModel {
    unsigned publishes{}, controls{};
    Result publishResult{Result::Ok};
    std::vector<bool> availability;
    Frame last{};

    MediaEndpoint endpoint() {
        return {this,
                [](void *ctx, const Frame &frame) {
                    auto &m = *static_cast<MediaModel *>(ctx);
                    ++m.publishes;
                    m.last = frame;
                    return m.publishResult;
                },
                [](void *ctx, Slot slot, const Controls &control) {
                    assert(slot == Slot::Front && control.focus == FocusMode::Auto);
                    ++static_cast<MediaModel *>(ctx)->controls;
                    return Result::Ok;
                },
                [](void *ctx, Slot slot, bool present) {
                    assert(slot == Slot::Front);
                    static_cast<MediaModel *>(ctx)->availability.push_back(present);
                }};
    }
};

void avCapture() {
    CameraModel model;
    MediaModel media;
    Camss camera(model.platform(), Profiles, true);
    AvCaptureBridge bridge(camera, media.endpoint(), {50, 30000, 50, 1600});
    AvCaptureBridge other(camera, {}, {});
    assert(bridge.open(Slot::Front, Nv12, Surfaces, 2) == Result::Ok);
    assert(other.open(Slot::Front, Nv12, Surfaces, 2) == Result::Busy && camera.streaming(Slot::Front));
    assert(bridge.setControls({ExposureMode::Auto, 0, 0, FocusMode::Auto, 0}) == Result::Ok);
    assert(bridge.setControls({ExposureMode::Manual, 1000, 100, FocusMode::Auto, 0}) == Result::Ok);
    assert(bridge.setControls({ExposureMode::Manual, 1000, 1601, FocusMode::Manual, 0}) == Result::Invalid);
    assert(media.controls == 2 && bridge.publishNext() == Result::Empty);
    Lease lease{};
    Surface surface{};
    assert(bridge.queueIfe(lease, surface) == Result::Ok);
    assert(bridge.ifeCompleted(lease, 12345) == Result::Ok);
    media.publishResult = Result::Io;
    assert(bridge.publishNext() == Result::Io && media.publishes == 1);
    assert(media.last.timestampNs == 12345 && media.last.surface.ioSurfaceId == 1 && media.last.slot == Slot::Front);
    assert(bridge.queueIfe(lease, surface) == Result::Ok && surface.ioSurfaceId == 1);
    assert(bridge.ifeCompleted(lease, 12346) == Result::Ok);
    Frame asynchronous{};
    assert(bridge.acquire(asynchronous) == Result::Ok);
    assert(bridge.close() == Result::Ok && !camera.streaming(Slot::Front));
    assert(bridge.open(Slot::Front, Nv12, Surfaces, 2) == Result::Busy);
    assert(bridge.release(asynchronous.lease) == Result::Ok);
    assert(bridge.open(Slot::Front, Nv12, Surfaces, 2) == Result::Ok);
    assert(bridge.ifeCompleted(lease, 12347) == Result::Invalid);
    assert(bridge.close() == Result::Ok);
    assert(media.availability == (std::vector<bool>{true, false, true, false}));
}

void noHardware() {
    CameraModel model;
    MediaModel media;
    FlashModel pmic;
    Camss camera(model.platform(false), Profiles, true);
    AvCaptureBridge bridge(camera, media.endpoint(), {});
    Pm8550Flash flash(pmic.io(false), {400000, 1000000, 100, 0});
    CciMaster cci({});
    assert(cci.initialize() == Result::Unavailable);
    assert(bridge.open(Slot::Front, Nv12, Surfaces, 2) == Result::Unavailable);
    assert(bridge.publishNext() == Result::Unavailable && bridge.close() == Result::Ok);
    assert(flash.initialize() == Result::Unavailable && flash.strobe(1000, 500, 50) == Result::Unavailable);
    assert(media.availability == (std::vector<bool>{false}));
    assert(model.events.empty() && pmic.writes.empty());
}

} // namespace

int main() {
    const std::pair<const char *, void (*)()> cases[] = {
        {"four-slot camera power sequence and register I2C", powerAndI2c},
        {"power rollback, chip identification and teardown retry", powerRollback},
        {"dual CSIPHY/CSID/IFE routes and VCM/OIS teardown", dualRoutesAndLenses},
        {"CCI queue words, FIFO, NACK and timeout recovery", cciTransactions},
        {"continuous torch color balance and thermal derating", torchDerating},
        {"flash peak limits, hardware safety timer and emergency off", flashTimersAndFaults},
        {"NV12/RAW layout, IFE queue overflow and stale completions", frameRing},
        {"AVCapture controls, frame delivery and asynchronous leases", avCapture},
        {"QEMU without camera or flash hardware", noHardware},
    };
    for (const auto &[name, run] : cases) {
        run();
        std::printf("PASS %s\n", name);
    }
    std::printf("RESULT %zu/%zu\n", std::size(cases), std::size(cases));
}
