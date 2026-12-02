// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUsbPhy27.h"
#include "DodgeUsbQmp27.h"

namespace dodge::usb27 {
namespace {
constexpr auto hs = PhyBlock::Eusb2;
constexpr auto ss = PhyBlock::Qmp;
constexpr uint16_t kComReset = 0x04, kComPower = 0x08, kComOverride = 0x1c;
constexpr uint16_t kComTypeC = 0x10, kComMode = 0x00, kComSwi = 0x0c;
constexpr uint16_t kPcsReset = 0x1e00, kPcsStatus = 0x1e14;
constexpr uint16_t kPcsPower = 0x1e40, kPcsStart = 0x1e44;

bool validOrientation(Orientation value) {
    return value == Orientation::Cc1 || value == Orientation::Cc2;
}

bool usb3(const DpRoute &route) {
    return route.orientation != Orientation::None && route.lanes != 4;
}

uint32_t readLe32(const uint8_t *p) {
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) | (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}
} // namespace

bool Phy::acquire(PhyResource resource) {
    const unsigned bit = 1u << unsigned(resource);
    if (resources_ & bit) return true;
    if (!ops_.resource(ops_.context, resource, true)) return false;
    resources_ |= bit;
    return true;
}

bool Phy::release(PhyResource resource) {
    const unsigned bit = 1u << unsigned(resource);
    if (!(resources_ & bit)) return true;
    if (!ops_.resource(ops_.context, resource, false)) return false;
    resources_ &= ~bit;
    return true;
}

bool Phy::update(PhyBlock block, uint16_t offset, uint32_t mask, uint32_t value) {
    uint32_t old;
    return ops_.read(ops_.context, block, offset, old) &&
           ops_.write(ops_.context, block, offset, (old & ~mask) | value);
}

bool Phy::initEusb2() {
    // M31 UTMI overrides, 38.4 MHz FSEL, transmitter trim, and POR release.
    struct Field { uint16_t offset; uint32_t mask, value; };
    constexpr Field fields[] = {
        {0x94, 0x02, 0x02}, {0x50, 0x02, 0x02}, {0x54, 0x01, 0x01},
        {0x154, 0x01, 0}, {0xb8, 0x01, 0x01}, {0x54, 0x70, 0x60},
        {0x16c, 0x0c, 0}, {0x17c, 0x0f, 7}, {0x168, 7, 0}, {0x15c, 3, 0},
        {0x64, 0x0c, 0x0c}, {0x3c, 1, 1}, {0x54, 6, 2}, {0x50, 2, 0},
        {0x64, 8, 0}, {0x94, 2, 0},
    };
    for (const auto &field : fields) {
        uint32_t readback;
        if (!update(hs, field.offset, field.mask, field.value) ||
            !ops_.read(ops_.context, hs, field.offset, readback) ||
            (readback & field.mask) != field.value) return false;
    }
    return true;
}

bool Phy::setMux(const DpRoute &route) {
    const bool useUsb = usb3(route);
    const bool useDp = route.lanes != 0;
    if (!update(ss, kPcsReset, 1, 1) || !update(ss, kPcsStart, 3, 0) ||
        !update(ss, kPcsPower, 1, 0) || !release(PhyResource::PipeClock) ||
        !update(ss, kComOverride, 15, 15) ||
        !update(ss, kComPower, 1, (useUsb || useDp) ? 1 : 0) ||
        !update(ss, kComTypeC, 3, 2u | (route.orientation == Orientation::Cc2 ? 1u : 0u)) ||
        !update(ss, kComMode, 3, unsigned(useUsb) | (unsigned(useDp) << 1)) ||
        !update(ss, kComOverride, 15, (useUsb ? 0u : 12u) | (useDp ? 0u : 3u)) ||
        !update(ss, kComSwi, 3, 0) || !update(ss, kComReset, 1, 0)) return false;
    if (!useUsb) return true;

    const auto tune = [this](uint16_t base, const auto &table, unsigned lane = 3) {
        for (const auto &row : table)
            if ((row.laneMask & lane) && !ops_.write(ops_.context, ss, base + row.offset, row.value)) return false;
        return true;
    };
    if (!update(ss, kPcsPower, 1, 1) || !tune(0x1000, kSerdesTuning) ||
        !acquire(PhyResource::PipeClock) || !tune(0x1400, kTxTuning, 1) ||
        !tune(0x1800, kTxTuning, 2) || !tune(0x1600, kRxTuning, 1) ||
        !tune(0x1a00, kRxTuning, 2) || !tune(0x1e00, kPcsTuning) ||
        !tune(0x2100, kPcsUsbTuning) || !update(ss, kPcsReset, 1, 0) ||
        !update(ss, kPcsStart, 3, 3)) return false;
    for (unsigned attempt = 0; attempt <= 50; ++attempt) {
        uint32_t status;
        if (!ops_.read(ops_.context, ss, kPcsStatus, status)) return false;
        if (!(status & (1u << 6))) return true;
        if (attempt != 50) ops_.delayUs(ops_.context, 200);
    }
    return false;
}

Result Phy::start(const PhyOps *ops) {
    if (started_ || fault_) return Result::Busy;
    if (!ops) return Result::Unavailable;
    if (!ops->resource || !ops->reset || !ops->read || !ops->write || !ops->delayUs ||
        !ops->repeaterRole || !ops->controllerRole || !ops->display) return Result::Invalid;
    ops_ = *ops;
    if (acquire(PhyResource::Eusb2Supply) && acquire(PhyResource::Repeater) &&
        acquire(PhyResource::Eusb2Clock) && ops_.reset(ops_.context, hs, true)) {
        ops_.delayUs(ops_.context, 5);
        if (ops_.reset(ops_.context, hs, false) && initEusb2() &&
            acquire(PhyResource::QmpSupply) && acquire(PhyResource::QmpClock) &&
            ops_.reset(ops_.context, ss, true) && ops_.reset(ops_.context, ss, false) &&
            setMux({})) {
            started_ = true;
            return Result::Ok;
        }
    }
    fault_ = true;
    stop();
    return Result::Fault;
}

Result Phy::stop() {
    if (!started_ && !fault_) return Result::Ok;
    pending_ = 0;
    if (started_) {
        const bool controllerStopped = ops_.controllerRole(ops_.context, Role::Drp, false);
        const bool displayStopped = ops_.display(ops_.context, {});
        if (!controllerStopped || !displayStopped) {
            fault_ = true;
            return Result::Fault;
        }
        started_ = false;
    }
    bool ok = true;
    if (resources_ & (1u << unsigned(PhyResource::QmpClock)))
        ok = ops_.reset(ops_.context, ss, true) && ok;
    if (resources_ & (1u << unsigned(PhyResource::Eusb2Clock)))
        ok = ops_.reset(ops_.context, hs, true) && ok;
    // Keep parent resources owned if a reset or child release fails.
    for (unsigned i = unsigned(PhyResource::PipeClock) + 1; ok && i; --i)
        ok = release(PhyResource(i - 1));
    fault_ = !ok;
    if (!ok) return Result::Fault;
    role_ = Role::Drp;
    route_ = {};
    return Result::Ok;
}

Result Phy::apply(Role role, const DpRoute &route) {
    if (!started_) return Result::Unavailable;
    if (fault_) return Result::Fault;
    const bool muxChanged = route_.orientation != route.orientation || route_.pin != route.pin;
    const bool roleChanged = role_ != role;
    const bool displayChanged = muxChanged || route_.hpd != route.hpd || route.irq;
    if ((muxChanged || roleChanged) && role_ != Role::Drp &&
        !ops_.controllerRole(ops_.context, Role::Drp, false)) goto failed;
    if (muxChanged && route_.lanes && !ops_.display(ops_.context, {})) goto failed;
    if (muxChanged && !setMux(route)) goto failed;
    if (roleChanged && !ops_.repeaterRole(ops_.context, role)) goto failed;
    if ((muxChanged || roleChanged) && role != Role::Drp &&
        !ops_.controllerRole(ops_.context, role, usb3(route))) goto failed;
    if (displayChanged && route.lanes && !ops_.display(ops_.context, route)) goto failed;
    role_ = role;
    route_ = route;
    route_.irq = false;
    return Result::Ok;

failed:
    fault_ = true;
    stop();
    return Result::Fault;
}

Result Phy::connectorStatus(uint32_t status, Orientation orientation) {
    if (!(status & (1u << 19))) {
        pending_ = 0;
        return apply(Role::Drp, {});
    }
    if (!validOrientation(orientation)) return Result::Invalid;
    Role role = Role::Drp;
    if (status & (1u << 21)) {
        const unsigned partner = status >> 29;
        if (partner == 1) role = Role::Device;
        if (partner == 2 || partner == 4) role = Role::Host;
    }
    DpRoute next{orientation, DpPin::None, 0, false, false};
    if (orientation == route_.orientation) next = route_;
    const auto result = apply(role, next);
    if (result == Result::Ok && pending_ && commandAccepted_ && role == requested_) pending_ = 0;
    return result;
}

Result Phy::altMode(Orientation orientation, DpPin pin, bool hpd, bool irq) {
    if (!started_) return Result::Unavailable;
    if (!validOrientation(orientation) || (pin != DpPin::None && pin != DpPin::C &&
        pin != DpPin::D && pin != DpPin::E) || (pin == DpPin::None && hpd) || (irq && !hpd))
        return Result::Invalid;
    if (orientation != route_.orientation) return Result::Stale;
    const uint8_t lanes = pin == DpPin::D ? 2 : pin == DpPin::None ? 0 : 4;
    return apply(role_, {orientation, pin, lanes, hpd, irq});
}

Result Phy::altModeNotification(const uint8_t *bytes, size_t size) {
    if (!started_) return Result::Unavailable;
    if (!bytes || size != 32 || readLe32(bytes) != 32780 || readLe32(bytes + 4) != 2 ||
        (readLe32(bytes + 8) & 0xffff) != 0x16 || bytes[12] != 0) return Result::Invalid;
    const uint8_t mux = bytes[14];
    if (mux == 0) return connectorStatus(0, Orientation::None);
    if (bytes[13] > 1 || mux > 3) return Result::Invalid;
    const auto orientation = bytes[13] ? Orientation::Cc2 : Orientation::Cc1;
    if (mux == 1) return apply(role_, {orientation, DpPin::None, 0, false, false});

    const uint16_t headerSvid = uint16_t(readLe32(bytes + 8) >> 16);
    const uint16_t svid = headerSvid ? headerSvid : uint16_t(bytes[18] | uint16_t(bytes[19]) << 8);
    if (svid && svid != 0xff01) return Result::Invalid;
    const uint8_t status = bytes[20];
    const uint8_t lanes = mux == 2 ? 4 : 2;
    const bool hpd = status & 0x40, irq = status & 0x80;
    auto pin = DpPin(status & 0x3f);
    if (irq && !hpd) return Result::Invalid;
    if (pin == DpPin::None && !hpd && route_.orientation == orientation && route_.lanes == lanes)
        pin = route_.pin;
    if (lanes == 2 ? pin != DpPin::D : pin != DpPin::C && pin != DpPin::E) return Result::Invalid;
    return apply(role_, {orientation, pin, lanes, hpd, irq});
}

Result Phy::requestRole(Role role, uint64_t &token) {
    token = 0;
    if (!started_ || !ops_.ucsiCommand) return Result::Unavailable;
    if (fault_) return Result::Fault;
    if ((role != Role::Device && role != Role::Host) || role_ == Role::Drp || role_ == role)
        return Result::Invalid;
    if (pending_) return Result::Busy;
    if (serial_ == UINT64_MAX) return Result::Fault;
    const uint64_t id = ++serial_;
    // SET_UOR, connector 1, DFP/UFP, accept initiating a data-role swap.
    const uint64_t control = 0x09u | (1u << 16) | (1u << (role == Role::Host ? 23 : 24)) | (1u << 25);
    if (!ops_.ucsiCommand(ops_.context, control, id)) return Result::Fault;
    pending_ = token = id;
    requested_ = role;
    commandAccepted_ = false;
    return Result::Ok;
}

Result Phy::roleCommandComplete(uint64_t token, bool accepted) {
    if (!token || token != pending_ || commandAccepted_) return Result::Stale;
    if (!accepted || role_ == requested_) pending_ = 0;
    commandAccepted_ = accepted;
    return accepted ? Result::Ok : Result::Fault;
}

Result Phy::expireRole(uint64_t token) {
    if (!token || token != pending_) return Result::Stale;
    pending_ = 0;
    return Result::Ok;
}

} // namespace dodge::usb27
