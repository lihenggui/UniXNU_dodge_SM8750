// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUsbPhy27.h"
#include "DodgeUsbDwc327.h"
#include "DodgeUsbLockdown27.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace dodge::usb27;

#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%d: %s\n", __LINE__, #x); std::exit(1); } } while (0)

namespace {
struct PhyModel {
    std::array<uint32_t, 0x3000 / 4> hs{}, ss{};
    unsigned resources{}, badReleases{}, writes{}, delay{};
    PhyResource failResource{PhyResource::PipeClock};
    bool failAcquire{}, pcsBusy{}, refuseStop{}, badReadback{}, displayError{};
    uint64_t command{}, token{};
    std::vector<Role> roles, repeaterRoles;
    std::vector<bool> speeds;
    std::vector<DpRoute> routes;

    PhyOps ops() {
        return {this,
            [](void *p, PhyResource r, bool on) {
                auto &m = *static_cast<PhyModel *>(p);
                const unsigned bit = 1u << unsigned(r);
                if (on && m.failAcquire && r == m.failResource) return false;
                if (!on && !(m.resources & bit)) ++m.badReleases;
                if (on) m.resources |= bit; else m.resources &= ~bit;
                return true;
            },
            [](void *p, PhyBlock b, bool) -> bool {
                const auto &m = *static_cast<PhyModel *>(p);
                return m.resources & (1u << unsigned(b == PhyBlock::Eusb2 ? PhyResource::Eusb2Clock : PhyResource::QmpClock));
            },
            [](void *p, PhyBlock b, uint16_t o, uint32_t &v) {
                auto &m = *static_cast<PhyModel *>(p);
                CHECK(o % 4 == 0 && o < (b == PhyBlock::Eusb2 ? 668 : 0x3000));
                v = (b == PhyBlock::Eusb2 ? m.hs : m.ss)[o / 4];
                if (b == PhyBlock::Qmp && o == 0x1e14 && m.pcsBusy) v = 0x40;
                if (b == PhyBlock::Eusb2 && o == 0x94 && m.badReadback) v = 0;
                return true;
            },
            [](void *p, PhyBlock b, uint16_t o, uint32_t v) {
                auto &m = *static_cast<PhyModel *>(p);
                CHECK(o % 4 == 0 && o < (b == PhyBlock::Eusb2 ? 668 : 0x3000));
                (b == PhyBlock::Eusb2 ? m.hs : m.ss)[o / 4] = v;
                ++m.writes;
                return true;
            },
            [](void *p, unsigned us) { static_cast<PhyModel *>(p)->delay += us; },
            [](void *p, Role r) { static_cast<PhyModel *>(p)->repeaterRoles.push_back(r); return true; },
            [](void *p, Role r, bool ss) {
                auto &m = *static_cast<PhyModel *>(p);
                if (r == Role::Drp && m.refuseStop) return false;
                m.roles.push_back(r);
                m.speeds.push_back(ss);
                return true;
            },
            [](void *p, const DpRoute &route) {
                auto &m = *static_cast<PhyModel *>(p);
                m.routes.push_back(route);
                return !m.displayError;
            },
            [](void *p, uint64_t command, uint64_t token) {
                auto &m = *static_cast<PhyModel *>(p);
                m.command = command;
                m.token = token;
                return true;
            }};
    }
};

constexpr uint32_t attached(unsigned partner) { return (1u << 19) | (1u << 21) | (partner << 29); }

void phyInit() {
    CHECK(kEusb2Base == 0x88e3000 && kQmpBase == 0x88e8000 && kRepeaterSid == 7 && kRepeaterBase == 0xfd00);
    Phy phy;
    PhyModel model{};
    auto ops = model.ops();
    CHECK(phy.start(nullptr) == Result::Unavailable && !phy.started());
    CHECK(phy.start(&ops) == Result::Ok && phy.role() == Role::Drp);
    CHECK(model.resources == 31 && model.delay == 5 && (model.hs[0x54 / 4] & 0x77) == 0x63);
    CHECK(!(model.hs[0x94 / 4] & 2) && model.hs[0x17c / 4] == 7);
    CHECK(phy.connectorStatus(attached(1), Orientation::Cc1) == Result::Ok);
    CHECK(model.resources == 63 && model.ss[0x1e44 / 4] == 3 && model.ss[0x10 / 4] == 2);
    CHECK(model.writes >= 180 && model.speeds.back());
    CHECK(phy.connectorStatus(attached(1), Orientation::Cc2) == Result::Ok);
    CHECK(model.ss[0x10 / 4] == 3 && phy.orientation() == Orientation::Cc2);
    CHECK(model.roles.size() == 3 && model.roles[1] == Role::Drp);
    CHECK(phy.stop() == Result::Ok && model.resources == 0 && !model.badReleases);
}

void phyFailure() {
    Phy phy;
    PhyModel model{};
    auto ops = model.ops();
    model.badReadback = true;
    CHECK(phy.start(&ops) == Result::Fault && !phy.started() && !model.resources);
    model.badReadback = false;
    CHECK(phy.start(&ops) == Result::Ok);
    model.pcsBusy = true;
    CHECK(phy.connectorStatus(attached(1), Orientation::Cc1) == Result::Fault);
    CHECK(model.delay >= 10010 && !phy.started() && !model.resources);
    model.pcsBusy = false;
    CHECK(phy.start(&ops) == Result::Ok);
    CHECK(phy.connectorStatus(attached(1), Orientation::Cc1) == Result::Ok);
    model.refuseStop = true;
    CHECK(phy.stop() == Result::Fault && model.resources == 63);
    CHECK(phy.start(&ops) == Result::Busy);
    model.refuseStop = false;
    CHECK(phy.stop() == Result::Ok && !model.resources);
}

void ucsiSwap() {
    Phy phy;
    PhyModel model{};
    auto ops = model.ops();
    auto role = Role::Device;
    uint64_t token{}, other{};
    CHECK(phy.start(&ops) == Result::Ok);
    CHECK(phy.connectorStatus(attached(1), Orientation::None) == Result::Invalid);
    CHECK(phy.connectorStatus(attached(1), Orientation::Cc1) == Result::Ok && phy.role() == role);
    CHECK(phy.requestRole(Role::Host, token) == Result::Ok && token == model.token);
    CHECK(model.command == (0x09u | (1u << 16) | (1u << 23) | (1u << 25)));
    CHECK(phy.requestRole(Role::Host, other) == Result::Busy && !other);
    CHECK(phy.roleCommandComplete(token + 1, true) == Result::Stale);
    CHECK(phy.roleCommandComplete(token, true) == Result::Ok && phy.rolePending() && phy.role() == role);
    CHECK(phy.connectorStatus(attached(2), Orientation::Cc1) == Result::Ok && phy.role() == Role::Host && !phy.rolePending());
    CHECK(phy.requestRole(Role::Device, token) == Result::Ok && (model.command & (1u << 24)));
    CHECK(phy.connectorStatus(attached(1), Orientation::Cc1) == Result::Ok && phy.role() == role && phy.rolePending());
    CHECK(phy.roleCommandComplete(token, true) == Result::Ok && !phy.rolePending());
    CHECK(phy.requestRole(Role::Host, token) == Result::Ok);
    CHECK(phy.roleCommandComplete(token, true) == Result::Ok && phy.rolePending());
    CHECK(phy.expireRole(token) == Result::Ok && !phy.rolePending());
    CHECK(phy.expireRole(token) == Result::Stale);
    CHECK(phy.requestRole(Role::Host, token) == Result::Ok);
    CHECK(phy.connectorStatus(0, Orientation::None) == Result::Ok && phy.role() == Role::Drp);
    CHECK(phy.roleCommandComplete(token, true) == Result::Stale);
}

void dpAltMode() {
    Phy phy;
    PhyModel model{};
    auto ops = model.ops();
    CHECK(phy.start(&ops) == Result::Ok);
    CHECK(phy.connectorStatus(attached(2), Orientation::Cc2) == Result::Ok);
    CHECK(phy.altMode(Orientation::Cc1, DpPin::D, true, false) == Result::Stale);
    CHECK(phy.altMode(Orientation::Cc2, DpPin::D, true, false) == Result::Ok);
    CHECK(model.ss[0] == 3 && model.speeds.back() && model.routes.back().lanes == 2);
    const unsigned before = model.writes;
    CHECK(phy.altMode(Orientation::Cc2, DpPin::D, true, true) == Result::Ok);
    CHECK(model.writes == before && model.routes.back().irq && !phy.route().irq);
    CHECK(phy.altMode(Orientation::Cc2, DpPin::C, false, true) == Result::Invalid);
    CHECK(phy.altMode(Orientation::Cc2, DpPin::C, true, false) == Result::Ok);
    CHECK(model.ss[0] == 2 && !model.speeds.back() && model.routes.back().lanes == 4 && model.resources == 31);
    CHECK(phy.altMode(Orientation::Cc2, DpPin::E, false, false) == Result::Ok);
    CHECK(!model.routes.back().hpd && model.routes.back().pin == DpPin::E);
    CHECK(phy.altMode(Orientation::Cc2, DpPin::None, false, false) == Result::Ok);
    CHECK(model.ss[0] == 1 && model.speeds.back() && !model.routes.back().lanes);
    uint8_t pan[32]{0x0c, 0x80, 0, 0, 2, 0, 0, 0, 0x16, 0, 1, 0xff, 0, 1, 3};
    pan[20] = 4 | 0x40;
    CHECK(phy.altModeNotification(pan, 31) == Result::Invalid);
    CHECK(phy.altModeNotification(pan, 32) == Result::Ok && phy.route().lanes == 2 && phy.route().hpd);
    pan[20] = 0;
    CHECK(phy.altModeNotification(pan, 32) == Result::Ok && phy.route().pin == DpPin::D && !phy.route().hpd);
    pan[14] = 0;
    CHECK(phy.altModeNotification(pan, 32) == Result::Ok && phy.role() == Role::Drp);
}

struct ControllerModel {
    uint32_t gctl{}, dcfg{}, dctl{}, hs{}, ss{}, id{0x5533270a};
    bool failStop{}, failCancel{}, failPublish{}, resetStuck{};
    uint8_t config{};
    uint8_t endpoint{};
    unsigned calls{};
    Trb trb{};
    Role role{Role::Drp};
    std::vector<Completion> finished;

    uint32_t &reg(uint32_t offset) {
        switch (offset) {
        case 0xc110: return gctl;
        case 0xc120: return id;
        case 0xc200: return hs;
        case 0xc2c0: return ss;
        case 0xc700: return dcfg;
        case 0xc704: return dctl;
        default: std::abort();
        }
    }
    Dwc3Ops ops() {
        return {this,
            [](void *p, uint32_t o, uint32_t &v) { v = static_cast<ControllerModel *>(p)->reg(o); return true; },
            [](void *p, uint32_t o, uint32_t v) {
                auto &m = *static_cast<ControllerModel *>(p);
                m.reg(o) = o == 0xc704 && !m.resetStuck ? v & ~(1u << 30) : v;
                ++m.calls;
                return true;
            },
            [](void *, unsigned) {},
            [](void *p, Role r, Speed) { static_cast<ControllerModel *>(p)->role = r; return true; },
            [](void *p, Role r) {
                auto &m = *static_cast<ControllerModel *>(p);
                CHECK(r == m.role);
                if (m.failStop) return false;
                m.role = Role::Drp;
                return true;
            },
            [](void *, Role, bool) { return true; },
            [](void *p, uint8_t) { return !static_cast<ControllerModel *>(p)->failCancel; },
            [](void *, bool) { return true; },
            [](void *p, uint8_t ep, const Trb &t, uint64_t) {
                auto &m = *static_cast<ControllerModel *>(p);
                m.endpoint = ep;
                m.trb = t;
                return !m.failPublish;
            },
            [](void *, const Transfer &t, bool) { return t.iova >= 0x1000 && t.iova + t.bytes <= 0x2000; },
            [](void *p, uint8_t v) { static_cast<ControllerModel *>(p)->config = v; return true; },
            [](void *p, uint8_t, const Completion &c) { static_cast<ControllerModel *>(p)->finished.push_back(c); }};
    }
};

void abiAndHost() {
    CHECK(kDwc3Base == 0xa600000 && kDwc3IrqSpi == 133);
    auto device = *expectedAbi(Role::Device);
    auto host = *expectedAbi(Role::Host);
    CHECK(device.instanceBytes == 0x2650 && device.slots == 280 && device.build == kBuild24A446);
    CHECK(host.instanceBytes == 0xf88 && host.slots == 323 && host.build == kBuild24A446);
    CHECK(!matchesAbi(Role::Host, device) && !matchesAbi(Role::Drp, host));
    Dwc3 controller;
    ControllerModel model;
    auto ops = model.ops();
    CHECK(controller.bind(nullptr, nullptr, nullptr) == Result::Unavailable);
    host.fixtureSha256[31] ^= 1;
    CHECK(controller.bind(&ops, &device, &host) == Result::Invalid && !model.calls);
    CHECK(controller.bind(&ops, &device, nullptr) == Result::Ok);
    CHECK(controller.setRole(Role::Host, true) == Result::Unavailable && !model.calls);
    CHECK(controller.bind(&ops, &device, expectedAbi(Role::Host)) == Result::Ok);
    CHECK(controller.setRole(Role::Host, false) == Result::Ok && ((model.gctl >> 12) & 3) == 1);
    CHECK(controller.suspend() == Result::Ok && controller.suspended());
    CHECK(controller.resume() == Result::Ok && !controller.suspended());
    CHECK(controller.setRole(Role::Device, true) == Result::Ok && ((model.gctl >> 12) & 3) == 2);
    CHECK((model.dcfg & 7) == 4 && controller.disconnect() == Result::Ok);
    model.id = 0xffffffff;
    CHECK(controller.setRole(Role::Device, false) == Result::Fault && controller.role() == Role::Drp);
    model.id = 0x5533270a;
    model.resetStuck = true;
    CHECK(controller.setRole(Role::Device, false) == Result::Fault);
    model.resetStuck = false;
    CHECK(controller.setRole(Role::Device, false) == Result::Ok);
}

void controlRequest(Dwc3 &controller, ControllerModel &model, uint8_t request, uint8_t value) {
    const uint8_t bytes[] = {0, request, value, 0, 0, 0, 0, 0};
    SetupPacket packet{};
    uint64_t token;
    CHECK(controller.setup(bytes, sizeof bytes, packet) == Result::Ok);
    CHECK(controller.ep0Stage() == Ep0Stage::Status);
    CHECK(controller.queueControl({}, token) == Result::Ok && model.endpoint == 1 && model.trb.control == 0x833);
    CHECK(controller.complete(1, {token, 0, true}) == Result::Ok);
    CHECK(controller.ep0Stage() == Ep0Stage::Setup);
}

void ep0() {
    Dwc3 controller;
    ControllerModel model;
    auto ops = model.ops();
    CHECK(controller.bind(&ops, expectedAbi(Role::Device), nullptr) == Result::Ok);
    CHECK(controller.setRole(Role::Device, false) == Result::Ok);
    uint8_t bytes[] = {0x80, 6, 0, 1, 0, 0, 18, 0};
    SetupPacket setup{};
    uint64_t data{}, status{};
    CHECK(controller.armSetup({0x1000, 7}, data) == Result::Invalid);
    CHECK(controller.armSetup({0x1000, 8}, data) == Result::Ok && model.endpoint == 0 && model.trb.control == 0x823);
    CHECK(controller.armSetup({0x1000, 8}, status) == Result::Busy);
    CHECK(controller.complete(0, {data, 8, true}) == Result::Ok && controller.ep0Stage() == Ep0Stage::Setup);
    CHECK(controller.setup(bytes, 7, setup) == Result::Invalid);
    CHECK(controller.setup(bytes, 8, setup) == Result::Ok && controller.ep0Stage() == Ep0Stage::Data);
    CHECK(controller.queueControl({0x1000, 19}, data) == Result::Invalid);
    CHECK(controller.queueControl({0x1000, 18}, data) == Result::Ok && model.endpoint == 1 && model.trb.control == 0x853);
    CHECK(controller.queueControl({}, status) == Result::Busy);
    CHECK(controller.complete(1, {data, 19, true}) == Result::Invalid);
    CHECK(controller.complete(1, {data, 18, true}) == Result::Ok && controller.ep0Stage() == Ep0Stage::Status);
    CHECK(controller.queueControl({}, status) == Result::Ok && model.endpoint == 0 && model.trb.control == 0x843);
    CHECK(controller.complete(0, {status, 0, true}) == Result::Ok);
    controlRequest(controller, model, 5, 60);
    CHECK(controller.address() == 60 && ((model.dcfg >> 3) & 127) == 60);
    controlRequest(controller, model, 9, 1);
    CHECK(model.config == 1 && controller.configuration() == 1);
    uint8_t invalidAddress[] = {0, 5, 128, 0, 0, 0, 0, 0};
    CHECK(controller.setup(invalidAddress, sizeof invalidAddress, setup) == Result::Invalid);
    CHECK(controller.ep0Stage() == Ep0Stage::Stalled);
    bytes[0] = 0x40;
    CHECK(controller.setup(bytes, 8, setup) == Result::Ok);
    CHECK(controller.queueControl({0x1000, 17}, data) == Result::Invalid);
    CHECK(controller.queueControl({0x1000, 18}, data) == Result::Ok && model.endpoint == 0);
    CHECK(controller.complete(0, {data, 0, false}) == Result::Ok && controller.ep0Stage() == Ep0Stage::Stalled);
}

void bulkRecovery() {
    Dwc3 controller;
    ControllerModel model;
    auto ops = model.ops();
    CHECK(controller.bind(&ops, expectedAbi(Role::Device), nullptr) == Result::Ok);
    CHECK(controller.setRole(Role::Device, false) == Result::Ok);
    controlRequest(controller, model, 5, 1);
    controlRequest(controller, model, 9, 1);
    uint64_t ids[17]{};
    CHECK(controller.queueBulk(0x82, {0x1000, 64}, ids[0]) == Result::Invalid);
    CHECK(controller.queueBulk(0x81, {UINT64_MAX, 2}, ids[0]) == Result::Invalid);
    model.failPublish = true;
    CHECK(controller.queueBulk(0x81, {0x1000, 64}, ids[0]) == Result::Fault && !ids[0]);
    model.failPublish = false;
    for (unsigned i = 0; i < 8; ++i)
        CHECK(controller.queueBulk(0x81, {0x1000 + i * 64, 64}, ids[i]) == Result::Ok);
    CHECK(controller.queueBulk(1, {0x1001, 8}, ids[8]) == Result::Busy);
    CHECK(model.endpoint == 3 && model.trb.size == 64 && model.trb.control == 0x813);
    CHECK(controller.queueBulk(0x81, {0x1400, 64}, ids[8]) == Result::Full);
    CHECK(controller.complete(3, {ids[1], 63, true}) == Result::Stale);
    for (unsigned i = 0; i < 8; ++i) {
        CHECK(controller.complete(3, {ids[i], 63, true}) == Result::Ok);
        CHECK(controller.queueBulk(0x81, {0x1500 + i * 64, 64}, ids[i + 8]) == Result::Ok);
    }
    CHECK(controller.queueBulk(1, {0x1800, 64}, ids[16]) == Result::Ok && model.endpoint == 2);
    CHECK(controller.suspend() == Result::Ok);
    uint64_t another;
    CHECK(controller.queueBulk(1, {0x1840, 64}, another) == Result::Unavailable);
    CHECK(controller.resume() == Result::Ok);
    const auto count = model.finished.size();
    model.failCancel = true;
    CHECK(controller.busReset() == Result::Fault && model.finished.size() == count);
    model.failCancel = false;
    CHECK(controller.busReset() == Result::Ok && !controller.address() && !controller.configuration());
    CHECK(model.finished.size() == count + 9 && !model.finished.back().success);
    CHECK(controller.complete(3, {ids[8], 0, true}) == Result::Stale);
    model.failStop = true;
    CHECK(controller.disconnect() == Result::Fault && controller.role() == Role::Device);
    model.failStop = false;
    CHECK(controller.disconnect() == Result::Ok && controller.role() == Role::Drp);
    CHECK(controller.setRole(Role::Device, true) == Result::Ok && controller.ep0Stage() == Ep0Stage::Setup);
}

void composite() {
    uint8_t bytes[128]{};
    size_t length{};
    const uint8_t other[] = {9, 4, 1, 0, 0, 0xff, 1, 1, 0};
    const CompositeIdentity id{"DODGE", 5, {other, sizeof other}};
    CHECK(compositeDescriptor({0x80, 6, 0x0100, 0, 64}, Speed::High, id, bytes, sizeof bytes, length) == Result::Ok);
    CHECK(length == 18 && bytes[7] == 64 && bytes[8] == 0xac && bytes[9] == 5);
    CHECK(compositeDescriptor({0x80, 6, 0x0200, 0, 64}, Speed::Super, id, bytes, sizeof bytes, length) == Result::Ok);
    CHECK(length == 53 && bytes[4] == 2 && bytes[20] == 1 && bytes[26] == 48 && bytes[33] == 0x81 && bytes[46] == 1);
    CHECK(compositeDescriptor({0x80, 6, 0x0200, 0, 4}, Speed::High, id, bytes, 4, length) == Result::Ok);
    CHECK(length == 4 && bytes[2] == 41);
    CHECK(compositeDescriptor({0x80, 6, 0x0303, 0x0409, 20}, Speed::High, id, bytes, sizeof bytes, length) == Result::Ok);
    CHECK(length == 12 && bytes[2] == 'D' && bytes[3] == 0);
    const CompositeIdentity invalid{"D", 1, {other, sizeof other - 1}};
    CHECK(compositeDescriptor({0x80, 6, 0x0200, 0, 64}, Speed::High, invalid, bytes, sizeof bytes, length) == Result::Invalid);
    CHECK(compositeDescriptor({0x80, 6, 0x0100, 0, 64}, Speed::High, id, bytes, 17, length) == Result::Full);
}

void mux() {
    MuxSession mux;
    uint8_t storage[128]{}, reply[128]{};
    size_t taken{}, written{};
    MuxFrame frame{};
    CHECK(mux.feed({}, taken, frame) == FrameResult::Offline);
    CHECK(mux.connect(storage, sizeof storage, false) == Result::Unavailable);
    CHECK(mux.connect(storage, sizeof storage, true) == Result::Ok);
    uint8_t version[20]{};
    version[7] = 20;
    version[11] = 2;
    CHECK(mux.feed({version, 5}, taken, frame) == FrameResult::NeedMore && taken == 5);
    CHECK(mux.feed({version + 5, 15}, taken, frame) == FrameResult::Frame && taken == 15);
    CHECK(mux.versionReply(reply, 19, written) == Result::Full && !written);
    CHECK(mux.versionReply(reply, sizeof reply, written) == Result::Ok && written == 20 && reply[11] == 2);
    uint8_t setup[] = {0,0,0,2, 0,0,0,17, 0xfe,0xed,0xfa,0xce, 0,0,0xff,0xff, 7};
    CHECK(mux.feed({setup, sizeof setup}, taken, frame) == FrameResult::Frame && mux.state() == MuxState::Ready);
    uint8_t tcp[20]{4, 0, uint8_t(kLockdownPort >> 8), uint8_t(kLockdownPort)};
    tcp[12] = 0x50;
    tcp[13] = 2;
    CHECK(mux.encode(MuxProtocol::Tcp, {tcp, 20}, reply, sizeof reply, written) == Result::Ok);
    CHECK(written == 36 && reply[12] == 0 && reply[13] == 0);
    CHECK(mux.feed({reply, 25}, taken, frame) == FrameResult::NeedMore && taken == 25);
    CHECK(mux.feed({reply + 25, 11}, taken, frame) == FrameResult::Frame && taken == 11 && frame.payload.size == 20);
    reply[8] ^= 1;
    CHECK(mux.feed({reply, 36}, taken, frame) == FrameResult::Invalid && mux.state() == MuxState::Fault);
    mux.disconnect();
    CHECK(mux.connect(storage, sizeof storage, true) == Result::Ok);
    version[11] = 1;
    CHECK(mux.feed({version, 20}, taken, frame) == FrameResult::Frame);
    CHECK(mux.versionReply(reply, sizeof reply, written) == Result::Ok && mux.state() == MuxState::Ready);
    CHECK(mux.encode(MuxProtocol::Tcp, {tcp, 20}, reply, sizeof reply, written) == Result::Ok && written == 28);
}

void lockdown() {
    uint8_t bytes[32] = {'p', 'l', 'i', 's', 't'};
    size_t count{};
    Bytes plist{};
    CHECK(encodeLockdown({bytes, 5}, bytes, sizeof bytes, count) == Result::Ok && count == 9);
    CHECK(decodeLockdown({bytes, 8}, plist, count) == FrameResult::NeedMore && !count);
    CHECK(decodeLockdown({bytes, sizeof bytes}, plist, count) == FrameResult::Frame && count == 9);
    CHECK(plist.size == 5 && std::memcmp(plist.data, "plist", 5) == 0);
    bytes[0] = 0x80;
    CHECK(decodeLockdown({bytes, 4}, plist, count) == FrameResult::Invalid && !count);
}
} // namespace

int main() {
    struct Case { const char *name; void (*run)(); };
    const Case cases[] = {
        {"SM8750 M31 eUSB2 and v8 QMP initialization", phyInit},
        {"PHY timeout, rollback and power ownership", phyFailure},
        {"UCSI DRP, device and host role transitions", ucsiSwap},
        {"DP pin C/D/E, two/four lanes and HPD", dpAltMode},
        {"24A446 xDCI/xHCI ABI and DWC3 host selection", abiAndHost},
        {"EP0 setup, data, status, address and configuration", ep0},
        {"Bulk TRB ring wrap, suspend and reset recovery", bulkRecovery},
        {"Apple USB composite descriptor and bounds", composite},
        {"usbmux v1/v2 negotiation and bulk framing", mux},
        {"Lockdown plist stream framing", lockdown},
    };
    for (const auto &test : cases) { test.run(); std::printf("PASS suite %s\n", test.name); }
    constexpr size_t count = sizeof cases / sizeof cases[0];
    std::printf("RESULT %zu/%zu\n", count, count);
}
