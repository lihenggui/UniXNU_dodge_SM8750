// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBatteryCharger.h"

#if defined(DODGE_POWER_XNU)
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#endif

namespace dodge::power {
namespace {

constexpr uint32_t BatteryGet = 0x30, UsbGet = 0x32, WirelessGet = 0x34;
enum GaugeProperty : uint32_t {
    Status = 0, Present = 2, Soc = 4, Voltage = 7, Current = 9,
    Temperature = 12, Counter = 14, Cycles = 15, FullCapacity = 17
};

Result gaugeGet(const GaugeIO &io, uint32_t opcode, uint32_t property, uint32_t &value)
{
    constexpr uint32_t owner = 32778, requestResponse = 1;
    uint8_t tx[24]{}, rx[24]{};
    size_t size = sizeof(rx);
    putLE(tx, owner, 4);
    putLE(tx + 4, requestResponse, 4);
    putLE(tx + 8, opcode, 4);
    putLE(tx + 16, property, 4);
    auto result = io.transact(io.context, tx, sizeof(tx), rx, size);
    if (result != Result::Ok)
        return result;
    if (size != sizeof(rx) || getLE(rx, 4) != owner || getLE(rx + 4, 4) != requestResponse ||
        getLE(rx + 8, 4) != opcode || getLE(rx + 12, 4) != property)
        return Result::Unverified;
    if (getLE(rx + 20, 4))
        return Result::Io;
    value = getLE(rx + 16, 4);
    return Result::Ok;
}

bool acceptable(ChargeTemperatures t)
{
    return t.fresh && t.batteryMilliC >= 0 && t.batteryMilliC < 45000 &&
           t.connectorMilliC >= -30000 && t.connectorMilliC < 60000;
}

uint32_t deratedCurrent(ChargeTemperatures t, uint32_t max)
{
    if (t.batteryMilliC < 10000 || t.batteryMilliC >= 42000 || t.connectorMilliC >= 55000)
        return lowerOf(max, 500);
    if (t.batteryMilliC >= 38000 || t.connectorMilliC >= 48000)
        return lowerOf(max, 1500);
    return max;
}

bool envelope(const WiredSource &source, ChargeTarget &target, ChargeTemperatures temps)
{
    if (source.mode != target.mode || !target.mv || !target.ma || source.cableMa < 500)
        return false;
    uint32_t lower, upper, current, step;
    if (target.mode == WiredMode::SuperVooc) {
        if (!source.adapterAuthenticated || !source.cableAuthenticated ||
            source.minMv < 5000 || source.maxMv > 12000)
            return false;
        lower = source.minMv;
        upper = lowerOf(source.maxMv, 11000);
        current = lowerOf(source.maxMa, 5000);
        step = 50;
    } else {
        const unsigned index = source.rdo >> 28;
        if (index == 0 || index > source.count || source.count > 7)
            return false;
        const uint32_t pdo = source.pdo[index - 1];
        if (target.mode == WiredMode::UsbPd) {
            if (pdo >> 30)
                return false;
            lower = upper = ((pdo >> 10) & 0x3ff) * 50;
            const uint32_t operating = ((source.rdo >> 10) & 0x3ff) * 10;
            const uint32_t maximum = (source.rdo & 0x3ff) * 10;
            const uint32_t offered = (pdo & 0x3ff) * 10;
            if ((source.rdo & (1u << 27)) || !operating || maximum < operating || maximum > offered ||
                lower < 5000 || upper > 9000)
                return false;
            current = lowerOf(operating, 3000);
            step = 10;
        } else if (target.mode == WiredMode::Pps) {
            if (pdo >> 28 != 0xc || (source.rdo & ((1u << 27) | (3u << 21) | (3u << 7))))
                return false;
            lower = ((pdo >> 8) & 0xff) * 100;
            const uint32_t offeredMv = ((pdo >> 17) & 0xff) * 100;
            const uint32_t rdoMv = ((source.rdo >> 9) & 0xfff) * 20;
            const uint32_t rdoMa = (source.rdo & 0x7f) * 50;
            current = (pdo & 0x7f) * 50;
            if (lower < 3300 || offeredMv > 21000 || rdoMv < lower || rdoMv > offeredMv ||
                !rdoMa || rdoMa > current || current > 5000 || target.mv % 20)
                return false;
            upper = lowerOf(offeredMv, 11000);
            current = lowerOf(current, 3000);
            step = 50;
        } else {
            return false;
        }
    }
    if (target.mv < lower || target.mv > upper)
        return false;
    current = deratedCurrent(temps, lowerOf(current, source.cableMa));
    target.ma = lowerOf(target.ma, current) / step * step;
    return target.ma != 0;
}

bool sameTarget(ChargeTarget a, ChargeTarget b)
{
    return a.mode == b.mode && a.mv == b.mv && a.ma == b.ma;
}

bool withinTarget(const WiredStatus &status, uint64_t session, ChargeTarget target)
{
    const uint32_t tolerance = target.mv / 20; // 5% bus measurement/contract margin
    return !status.fault && status.session == session && sameTarget(status.target, target) &&
           status.busMv >= target.mv - tolerance && status.busMv <= target.mv + tolerance &&
           status.busMa <= target.ma;
}

// OnePlus SM8750 NU1669 mailbox and chip_info offsets.
constexpr uint16_t MailboxBusy = 0x212c, Sram = 0x2100;
constexpr uint8_t Command = 0x16, FwCheck = 0x17, Flags = 0x20, ClearFlags = 0x28;
constexpr uint32_t RxErrors = 0x7f | (1u << 14) | (1u << 15) | (7u << 16) |
                              (1u << 20) | (1u << 29);
constexpr uint32_t TxErrors = (1u << 1) | (0xffu << 24);
constexpr uint32_t LdoOn = 1u << 7, LdoOff = 1u << 8, TxTransfer = 1u << 21;
constexpr uint32_t TxPing = 1u << 22, TxReady = 1u << 23;
constexpr uint32_t WirelessMaxMv = 5500, WirelessMaxMa = 1000;

} // namespace

Result readPm8550Gauge(const GaugeIO &io, BatterySnapshot &out)
{
    if (!io.transact || !io.linkEpoch)
        return Result::Invalid;
    const uint32_t epoch = io.linkEpoch(io.context);
    if (!epoch)
        return Result::Unverified;
    constexpr uint32_t properties[] = {Present, Status, Soc, Voltage, Current, Temperature,
                                       Counter, Cycles, FullCapacity, Status, Present};
    uint32_t raw[sizeof(properties) / sizeof(*properties)]{};
    for (size_t i = 0; i < sizeof(raw) / sizeof(*raw); ++i) {
        auto result = gaugeGet(io, BatteryGet, properties[i], raw[i]);
        if (result != Result::Ok)
            return result;
    }
    uint32_t usb, wireless;
    auto result = gaugeGet(io, UsbGet, 0, usb);
    if (result == Result::Ok)
        result = gaugeGet(io, WirelessGet, 0, wireless);
    if (result != Result::Ok)
        return result;
    if (io.linkEpoch(io.context) != epoch || raw[0] != raw[10] || raw[0] > 1 ||
        usb > 1 || wireless > 1 || raw[1] != raw[9])
        return Result::Unverified;
    if (!raw[0]) {
        if (raw[1] == 1)
            return Result::Unverified;
        out = {};
        out.external = usb || wireless;
        return Result::Ok;
    }
    const int32_t ua = signedWord(raw[4]), temp = signedWord(raw[5]);
    if (raw[1] < 1 || raw[1] > 4 || raw[2] > 10000 ||
        raw[3] < 2000000 || raw[3] > 10000000 || ua < -20000000 || ua > 20000000 ||
        temp < -4000 || temp > 10000 || raw[8] < 100000 || raw[8] > 20000000 ||
        raw[6] > raw[8] || raw[7] > 100000 ||
        (raw[1] == 1 && !usb && !wireless))
        return Result::Unverified;
    out = {raw[3] / 1000, raw[2], raw[7], raw[6] / 1000, raw[8] / 1000,
           ua / 1000 * (io.dischargePositive ? -1 : 1), temp,
           true, usb != 0 || wireless != 0, raw[1] == 1, raw[1] == 4};
    return Result::Ok;
}

#if defined(DODGE_POWER_XNU)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc99-designator"
#pragma clang diagnostic ignored "-Wreorder-init-list"
#pragma clang diagnostic ignored "-Wmissing-designated-field-initializers"
OSDefineMetaClassAndStructors(DodgePowerSource, IOPMPowerSource)
#pragma clang diagnostic pop
Result DodgePowerSource::refresh(const GaugeIO &io)
{
    BatterySnapshot snapshot{};
    const auto result = readPm8550Gauge(io, snapshot);
    if (result != Result::Ok)
        return result;
    const auto *temperatureKey = OSSymbol::withCString("Temperature");
    const auto *socKey = OSSymbol::withCString("DodgeStateOfChargeCentiPercent");
    auto *temperature = OSNumber::withNumber(static_cast<uint32_t>(snapshot.temperatureCenti), 32);
    auto *soc = OSNumber::withNumber(snapshot.socCenti, 32);
    const bool allocated = temperatureKey && socKey && temperature && soc;
    if (allocated) {
        setPSProperty(temperatureKey, temperature);
        setPSProperty(socKey, soc);
    }
    OSSafeReleaseNULL(temperatureKey);
    OSSafeReleaseNULL(socKey);
    OSSafeReleaseNULL(temperature);
    OSSafeReleaseNULL(soc);
    if (!allocated)
        return Result::Io;
    setBatteryInstalled(snapshot.present);
    setExternalConnected(snapshot.external);
    setExternalChargeCapable(snapshot.external);
    setIsCharging(snapshot.charging);
    setAtWarnLevel(snapshot.present && snapshot.socCenti <= 1000);
    setAtCriticalLevel(snapshot.present && snapshot.socCenti <= 500);
    setCurrentCapacity(snapshot.remainingMah);
    setMaxCapacity(snapshot.fullMah);
    setAmperage(snapshot.currentMa);
    setVoltage(snapshot.voltageMv);
    setCycleCount(snapshot.cycles);
    updateStatus();
    return Result::Ok;
}
#endif

bool DodgeWiredCharger::setInhibit(bool inhibit)
{
    bool observed;
    return io_.inhibit && io_.inhibited && io_.inhibit(io_.context, inhibit) &&
           io_.inhibited(io_.context, observed) && observed == inhibit;
}

Result DodgeWiredCharger::cutoff(Result cause)
{
    cutoffUnverified_ = !setInhibit(true);
    active_ = {};
    if (cause == Result::Fault || cutoffUnverified_)
        faultSession_ = session_;
    return cutoffUnverified_ ? Result::RestoreFailed : cause;
}

Result DodgeWiredCharger::stop()
{
    return cutoff(Result::Ok);
}

Result DodgeWiredCharger::update(ChargeTarget target, ChargeTemperatures temps)
{
    if (target.mode == WiredMode::Off)
        return stop();
    if (!io_.source || !io_.program || !io_.status || !io_.wirelessOff)
        return cutoff(Result::Unsupported);
    if (cutoffUnverified_)
        return cutoff(Result::Fault);
    WiredSource source{};
    auto result = io_.source(io_.context, source);
    if (result != Result::Ok)
        return cutoff(result);
    if (!source.fresh)
        return cutoff(Result::Unverified);
    if (!source.attached) {
        faultSession_ = session_ = 0;
        return cutoff(Result::Ok);
    }
    if (!source.sink || !source.session)
        return cutoff(Result::Unverified);
    if (faultSession_ != 0)
        return cutoff(Result::Fault);
    bool wirelessOff;
    if (!acceptable(temps) || !envelope(source, target, temps) ||
        !io_.wirelessOff(io_.context, wirelessOff) || !wirelessOff)
        return cutoff(Result::Unsafe);
    WiredStatus status{};
    if (session_ == source.session && sameTarget(active_, target)) {
        result = io_.status(io_.context, status);
        if (result != Result::Ok)
            return cutoff(result);
        return withinTarget(status, session_, target) && status.enabled
            ? Result::Ok : cutoff(Result::Fault);
    }
    if (!setInhibit(true))
        return cutoff(Result::RestoreFailed);
    active_ = {};
    session_ = source.session;
    result = io_.program(io_.context, session_, target);
    if (result == Result::Ok)
        result = io_.status(io_.context, status);
    if (result != Result::Ok)
        return cutoff(result);
    if (status.enabled || !withinTarget(status, session_, target))
        return cutoff(Result::Fault);
    if (!setInhibit(false))
        return cutoff(Result::Io);
    result = io_.status(io_.context, status);
    if (result != Result::Ok)
        return cutoff(result);
    if (!status.enabled || !withinTarget(status, session_, target))
        return cutoff(Result::Fault);
    active_ = target;
    return Result::Ok;
}

bool DodgeNu1669::ready() const
{
    return io_.read && io_.write && io_.delayUs && io_.nowMs && io_.inputs &&
           io_.gate && io_.gateEnabled && io_.configureLimits;
}

bool DodgeNu1669::read(uint16_t reg, uint32_t &value, unsigned count) const
{
    uint8_t data[4]{};
    if (!io_.read(io_.context, Nu1669Address, reg, data, count))
        return false;
    value = getLE(data, count);
    return true;
}

bool DodgeNu1669::write(uint16_t reg, uint32_t value, unsigned count) const
{
    uint8_t data[4];
    putLE(data, value, count);
    return io_.write(io_.context, Nu1669Address, reg, data, count);
}

Result DodgeNu1669::waitMailbox() const
{
    for (unsigned attempt = 0; attempt < 30; ++attempt) {
        uint32_t busy;
        if (!read(MailboxBusy, busy, 1))
            return Result::Io;
        if (!busy)
            return Result::Ok;
        io_.delayUs(io_.context, 1000);
    }
    return Result::Timeout;
}

Result DodgeNu1669::mailbox(uint8_t offset, const uint8_t *data, uint8_t count) const
{
    const auto result = waitMailbox();
    if (result != Result::Ok)
        return result;
    if (!write(MailboxBusy, 1, 1) || !write(0x0000, count, 1) ||
        !io_.write(io_.context, Nu1669Address, 0x0001, data, count) || !write(0x0060, offset, 1))
        return Result::Io;
    return waitMailbox();
}

Result DodgeNu1669::configureRx() const
{
    const uint8_t length = fod_.length;
    auto result = mailbox(0xa1, &length, 1);
    for (unsigned i = 0; i < 4 && result == Result::Ok; ++i) {
        uint8_t block[10];
        for (unsigned j = 0; j < 10; ++j) {
            const unsigned index = i * 10 + j;
            block[j] = index < length ? fod_.bytes[index] : 0xff;
        }
        result = mailbox(static_cast<uint8_t>(0xa3 + i * 10), block, sizeof(block));
    }
    constexpr uint8_t bpp = 1, fiveVolts[] = {0x88, 0x13};
    if (result == Result::Ok)
        result = mailbox(0xa0, &bpp, 1);
    if (result == Result::Ok)
        result = mailbox(0x30, fiveVolts, sizeof(fiveVolts));
    uint32_t output;
    if (result == Result::Ok && (!read(Sram + 0x30, output, 2) || output != 5000))
        return Result::Unverified;
    return result;
}

bool DodgeNu1669::setGate(WirelessMode mode, bool enabled) const
{
    bool actual;
    return io_.gate(io_.context, mode, enabled) && io_.gateEnabled(io_.context, mode, actual) &&
           actual == enabled;
}

Result DodgeNu1669::checkInputs(WirelessMode mode) const
{
    WirelessInputs inputs{};
    const auto result = io_.inputs(io_.context, inputs);
    if (result != Result::Ok)
        return result;
    if (!inputs.fresh || !inputs.wiredOff || inputs.wiredAttached ||
        inputs.batteryMilliC < 0 || inputs.batteryMilliC >= 45000 ||
        inputs.coilMilliC < -30000 || inputs.coilMilliC >= 55000 ||
        inputs.socCenti > 10000)
        return Result::Unsafe;
    if (mode == WirelessMode::Tx)
        return !inputs.rxPresent && inputs.socCenti >= 3000 ? Result::Ok : Result::Unsafe;
    if (inputs.rxForeignObject)
        return Result::Fault;
    return inputs.rxPresent ? Result::Ok : Result::Unsafe;
}

Result DodgeNu1669::readStatus(WirelessMode mode, WirelessStatus &out) const
{
    uint32_t flags, output = 0;
    if (!read(Sram + Flags, flags, 4) || flags == UINT32_MAX)
        return Result::Io;
    if (flags & (mode == WirelessMode::Rx ? RxErrors : TxErrors | (1u << 13)))
        return Result::Fault;
    if (mode == WirelessMode::Rx && (!read(Sram + 0x34, output, 4) || output == UINT32_MAX))
        return Result::Io;
    const auto mv = static_cast<uint16_t>(output), ma = static_cast<uint16_t>(output >> 16);
    if (mode == WirelessMode::Rx) {
        uint32_t rxProtocol;
        if (!read(Sram + 0x11, rxProtocol, 1))
            return Result::Io;
        if ((rxProtocol != 0 && rxProtocol != 0x04) ||
            ((mv >= 4500 || (flags & LdoOn)) && rxProtocol != 0x04) ||
            mv > WirelessMaxMv || ma > WirelessMaxMa)
            return Result::Fault;
    }
    const bool online = mode == WirelessMode::Rx
        ? !(flags & LdoOff) && mv >= 4500 && ((flags & LdoOn) || online_)
        : (flags & TxTransfer) || (!(flags & (TxPing | TxReady)) && online_);
    out = {mode, online, flags, mv, ma};
    return Result::Ok;
}

Result DodgeNu1669::cutoff(Result cause)
{
    // On a fault cut power before any mailbox operation or I2C retry.
    const bool rxOff = setGate(WirelessMode::Rx, false);
    const bool txOff = setGate(WirelessMode::Tx, false);
    verifiedOff_ = rxOff && txOff;
    if (verifiedOff_)
        mode_ = WirelessMode::Off;
    online_ = false;
    txPinging_ = false;
    fault_ |= !verifiedOff_ || cause != Result::Ok;
    return verifiedOff_ ? cause : Result::RestoreFailed;
}

Result DodgeNu1669::stop()
{
    if (!io_.gate || !io_.gateEnabled)
        return Result::RestoreFailed;
    if (mode_ == WirelessMode::Tx) {
        if (!ready())
            return cutoff(Result::Unsupported);
        const uint8_t stop = 0;
        const auto result = mailbox(Command, &stop, 1);
        return cutoff(result);
    }
    return cutoff(Result::Ok);
}

Result DodgeNu1669::start(WirelessMode mode)
{
    if (!ready())
        return Result::Unsupported;
    if (mode != WirelessMode::Rx && mode != WirelessMode::Tx)
        return Result::Invalid;
    if (fault_)
        return Result::Fault;
    if (mode_ != WirelessMode::Off)
        return Result::Busy;
    if (cutoff(Result::Ok) != Result::Ok)
        return Result::RestoreFailed;
    if (mode == WirelessMode::Rx && (!fod_.bytes || !fod_.length || fod_.length > 40))
        return Result::Unverified;
    auto result = checkInputs(mode);
    if (result != Result::Ok)
        return result;
    if (!io_.configureLimits(io_.context, mode, WirelessMaxMv, WirelessMaxMa))
        return Result::Unverified;
    mode_ = mode;
    verifiedOff_ = false;
    if (!setGate(mode, true))
        return cutoff(Result::Io);
    uint32_t id, fw;
    if (mode == WirelessMode::Tx) {
        if (!write(0x0090, 0x80, 1))
            return cutoff(Result::Io);
        io_.delayUs(io_.context, 10000);
    }
    if (!read(Sram, id, 2) || id != 0x1669)
        return cutoff(Result::Unverified);
    const uint8_t check = 1;
    result = mailbox(FwCheck, &check, 1);
    if (result != Result::Ok)
        return cutoff(result);
    io_.delayUs(io_.context, 100000);
    if (!read(Sram + 4, fw, 1) || fw == 0 || fw == 0xff)
        return cutoff(Result::Unverified);
    WirelessStatus observed{};
    result = readStatus(mode, observed);
    if (result != Result::Ok)
        return cutoff(result);
    if (mode == WirelessMode::Rx) {
        result = configureRx();
    } else {
        const uint8_t enable = 1;
        txStartedMs_ = io_.nowMs(io_.context);
        result = mailbox(Command, &enable, 1);
    }
    if (result != Result::Ok)
        return cutoff(result);
    return poll(observed);
}

Result DodgeNu1669::poll(WirelessStatus &out)
{
    if (fault_)
        return Result::Fault;
    if (mode_ == WirelessMode::Off) {
        if (!verifiedOff_)
            return Result::Unverified;
        out = {};
        return Result::Ok;
    }
    auto result = checkInputs(mode_);
    bool enabled;
    if (result == Result::Ok && (!io_.gateEnabled(io_.context, mode_, enabled) || !enabled))
        result = Result::Unverified;
    WirelessStatus next{};
    if (result == Result::Ok)
        result = readStatus(mode_, next);
    if (result == Result::Ok && mode_ == WirelessMode::Tx && !next.online) {
        const uint64_t now = io_.nowMs(io_.context);
        if (online_) {
            txPinging_ = false;
            txStartedMs_ = now;
        }
        if (!txPinging_ && (next.flags & TxReady)) {
            const uint8_t ping = 3;
            result = mailbox(Command, &ping, 1);
            txPinging_ = result == Result::Ok;
            txStartedMs_ = now;
        } else if (now - txStartedMs_ >= (txPinging_ ? 20000u : 2000u)) {
            result = Result::Timeout;
        }
    }
    if (result == Result::Ok && next.flags) {
        uint8_t data[4];
        putLE(data, next.flags, sizeof(data));
        result = mailbox(ClearFlags, data, sizeof(data));
    }
    if (result != Result::Ok)
        return cutoff(result);
    online_ = next.online;
    out = next;
    return Result::Ok;
}

Result DodgeNu1669::clearFault()
{
    if (!ready())
        return Result::Unsupported;
    if (cutoff(Result::Ok) != Result::Ok)
        return Result::RestoreFailed;
    WirelessInputs inputs{};
    const auto result = io_.inputs(io_.context, inputs);
    if (result != Result::Ok)
        return result;
    if (!inputs.fresh || inputs.rxPresent || inputs.wiredAttached || inputs.rxForeignObject)
        return Result::Unsafe;
    fault_ = false;
    return Result::Ok;
}

} // namespace dodge::power
