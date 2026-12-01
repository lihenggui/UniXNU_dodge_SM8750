// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBatteryCharger.h"
#include "DodgePlatformSleep.h"
#include "DodgePmgrSecurity.h"
#include "DodgeThermalCpufreq.h"
#include "ArmCpuSleep.h"

#include <array>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

using namespace dodge::power;

namespace {

unsigned tests = 0, failures = 0, suites = 0;

#define CHECK(expression) do {                                               \
    ++tests;                                                                 \
    if (!(expression)) {                                                     \
        ++failures;                                                          \
        std::fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #expression); \
    }                                                                        \
} while (false)

void noDelay(void *, uint32_t) {}

struct PmgrModel {
    uint32_t state[3]{0x80, 0x80, 0x80};
    uint32_t authority = 2, latch = 8;
    bool badRead = false, stallSpmi = false, unstable = false;
    unsigned authorityReads = 0, delays = 0;
    std::vector<PowerBus> writes;

    static bool read(void *context, PowerRegister reg, uint32_t &out)
    {
        auto &m = *static_cast<PmgrModel *>(context);
        if (m.badRead || reg.address != 8)
            return false;
        out = m.state[static_cast<unsigned>(reg.bus)];
        return true;
    }
    static bool update(void *context, PowerRegister reg, uint32_t mask, uint32_t value)
    {
        auto &m = *static_cast<PmgrModel *>(context);
        m.writes.push_back(reg.bus);
        if (reg.address != 4 || mask != 3)
            return false;
        if (!m.stallSpmi || reg.bus != PowerBus::Spmi) {
            auto &state = m.state[static_cast<unsigned>(reg.bus)];
            state = (state & ~0x30u) | (value << 4);
        }
        return true;
    }
    static bool authorityRead(void *context, SecurityQuery, uint32_t &out)
    {
        auto &m = *static_cast<PmgrModel *>(context);
        out = m.authority + (m.unstable ? m.authorityReads++ : 0);
        return !m.badRead;
    }
    static bool latchRead(void *context, SecurityQuery, uint32_t &out)
    {
        auto &m = *static_cast<PmgrModel *>(context);
        out = m.latch;
        return !m.badRead;
    }
};

void pmgr()
{
    ++suites;
    PmgrModel model;
    const PowerStep steps[] = {
        {{PowerBus::Rpmh, 4}, {PowerBus::Rpmh, 8}, 3, 0x30, {0, 1, 2}, {0, 0x10, 0x20}},
        {{PowerBus::Spmi, 4}, {PowerBus::Spmi, 8}, 3, 0x30, {0, 1, 2}, {0, 0x10, 0x20}},
        {{PowerBus::Mmio, 4}, {PowerBus::Mmio, 8}, 3, 0x30, {0, 1, 2}, {0, 0x10, 0x20}},
    };
    const PmgrIO io{&model, PmgrModel::read, PmgrModel::update,
                    [](void *p, uint32_t) { ++static_cast<PmgrModel *>(p)->delays; }};
    const SecurityIO security{&model, PmgrModel::authorityRead, PmgrModel::latchRead,
                              {{3, 2, 1}, {3, 2, 1}}, {{12, 8, 4}, {12, 8, 4}}};
    DodgePmgrSecurity domain(io, steps, 3, true, security);
    DodgePmgrSecurity unverified(io, steps, 3, true, {});
    DodgePmgrSecurity protectedDomain(io, steps, 3, true, security, true);
    SecurityState state = SecurityState::Asserted;
    CHECK(unverified.query(SecurityQuery::SecureBoot, state) == Result::Unsupported && state == SecurityState::Unknown);
    CHECK(domain.query(SecurityQuery(255), state) == Result::Invalid && state == SecurityState::Unknown);
    CHECK(domain.query(SecurityQuery::SecureBoot, state) == Result::Ok && state == SecurityState::Asserted);
    model.latch = 4;
    CHECK(domain.query(SecurityQuery::SecureBoot, state) == Result::Unverified && state == SecurityState::Unknown);
    model.authority = 1;
    CHECK(domain.query(SecurityQuery::DebugLocked, state) == Result::Ok && state == SecurityState::Deasserted);
    model.unstable = true;
    CHECK(domain.query(SecurityQuery::SecureBoot, state) == Result::Unverified && state == SecurityState::Unknown);
    model.unstable = false;
    model.badRead = true;
    CHECK(domain.query(SecurityQuery::SecureBoot, state) == Result::Io && state == SecurityState::Unknown);
    model.badRead = false;
    model.authority = UINT32_MAX;
    CHECK(domain.query(SecurityQuery::DebugLocked, state) == Result::Unverified);
    uint32_t image = 0;
    CHECK(domain.readRegister(image) == Result::Ok && (image & 0xff) == 0);
    CHECK(domain.writeRegister(0x8000000f) == Result::Unsupported);
    CHECK(domain.writeRegister(2) == Result::Invalid);
    CHECK(protectedDomain.writeRegister(15) == Result::Unsupported && model.writes.empty());
    CHECK(domain.writeRegister(0x4f) == Result::Ok);
    CHECK((model.writes == std::vector<PowerBus>{PowerBus::Rpmh, PowerBus::Spmi, PowerBus::Mmio}));
    CHECK(domain.readRegister(image) == Result::Ok && (image & 0xff) == 0xff);
    CHECK(model.state[0] == 0xa0 && model.state[1] == 0xa0 && model.state[2] == 0xa0);
    model.writes.clear();
    CHECK(domain.writeRegister(4) == Result::Ok);
    CHECK((model.writes == std::vector<PowerBus>{PowerBus::Mmio, PowerBus::Spmi, PowerBus::Rpmh}));
    CHECK(domain.readRegister(image) == Result::Ok && (image & 0xff) == 0x44 && (image & PmgrWasClockGated));
    CHECK(domain.writeRegister(4 | PmgrWasClockGated) == Result::Ok);
    CHECK(domain.readRegister(image) == Result::Ok && !(image & PmgrWasClockGated));
    model.stallSpmi = true;
    model.writes.clear();
    CHECK(domain.writeRegister(15) == Result::Timeout && model.delays == 100);
    CHECK((model.writes == std::vector<PowerBus>{PowerBus::Rpmh, PowerBus::Spmi, PowerBus::Spmi, PowerBus::Rpmh}));
    CHECK(domain.readRegister(image) == Result::Ok && (image & 0xff) == 0x44);
    model.state[1] = 0x80;
    uint32_t previous = image;
    CHECK(domain.readRegister(image) == Result::Unverified && image == previous);
    CHECK(domain.writeRegister(15) == Result::Unverified);
}

struct GaugeModel {
    uint32_t epoch = 1, usb = 1, wireless = 0;
    uint32_t data[18]{1, 0, 1, 0, 6250, 0, 0, 3943000, 0, uint32_t(-902000), 0, 0,
                      2770, 0, 3750000, 121, 0, 6000000};
    unsigned requests = 0, badAt = 0;
    enum Failure { None, WrongSize, WrongOwner, WrongType, WrongOp, WrongProperty, Firmware, Timeout, LinkReset, StatusFlip };
    Failure failure = None;

    static uint32_t link(void *p) { return static_cast<GaugeModel *>(p)->epoch; }
    static Result transfer(void *p, const uint8_t *tx, size_t txLen, uint8_t *rx, size_t &rxLen)
    {
        auto &m = *static_cast<GaugeModel *>(p);
        if (txLen != 24 || rxLen != 24 || getLE(tx, 4) != 32778 || getLE(tx + 4, 4) != 1 ||
            getLE(tx + 12, 4) != 0 || getLE(tx + 20, 4) != 0)
            return Result::Invalid;
        const uint32_t op = getLE(tx + 8, 4), prop = getLE(tx + 16, 4);
        const auto failure = ++m.requests == m.badAt ? m.failure : None;
        uint32_t raw = 0;
        if (op == 0x30 && prop < 18)
            raw = m.data[prop];
        else if (op == 0x32 && prop == 0)
            raw = m.usb;
        else if (op == 0x34 && prop == 0)
            raw = m.wireless;
        else
            return Result::Invalid;
        if (failure == Timeout)
            return Result::Timeout;
        if (failure == LinkReset)
            ++m.epoch;
        putLE(rx, failure == WrongOwner ? 0x800b : 32778, 4);
        putLE(rx + 4, failure == WrongType ? 2 : 1, 4);
        putLE(rx + 8, failure == WrongOp ? op + 1 : op, 4);
        putLE(rx + 12, failure == WrongProperty ? prop + 1 : prop, 4);
        putLE(rx + 16, failure == StatusFlip ? 2 : raw, 4);
        putLE(rx + 20, failure == Firmware ? 1 : 0, 4);
        rxLen = failure == WrongSize ? 20 : 24;
        return Result::Ok;
    }
};

void battery()
{
    ++suites;
    GaugeModel model;
    const GaugeIO io{&model, GaugeModel::transfer, GaugeModel::link, true};
    BatterySnapshot snapshot{};
    CHECK(readPm8550Gauge(io, snapshot) == Result::Ok);
    CHECK(snapshot.voltageMv == 3943 && snapshot.currentMa == 902 && snapshot.temperatureCenti == 2770);
    CHECK(snapshot.socCenti == 6250 && snapshot.cycles == 121 && snapshot.remainingMah == 3750 && snapshot.fullMah == 6000);
    CHECK(snapshot.present && snapshot.external && snapshot.charging && !snapshot.full);
    CHECK(readPm8550Gauge({}, snapshot) == Result::Invalid);
    for (const auto problem : {GaugeModel::WrongSize, GaugeModel::WrongOwner, GaugeModel::WrongType,
                               GaugeModel::WrongOp, GaugeModel::WrongProperty, GaugeModel::Firmware,
                               GaugeModel::Timeout, GaugeModel::LinkReset, GaugeModel::StatusFlip}) {
        model.requests = 0;
        model.badAt = problem == GaugeModel::StatusFlip ? 10 : 8;
        model.failure = problem;
        CHECK(readPm8550Gauge(io, snapshot) != Result::Ok && snapshot.socCenti == 6250);
    }
    model.badAt = 0;
    model.data[4] = 10001;
    CHECK(readPm8550Gauge(io, snapshot) == Result::Unverified);
    model.data[4] = 10000;
    model.data[0] = 4;
    model.usb = 0;
    model.wireless = 1;
    CHECK(readPm8550Gauge(io, snapshot) == Result::Ok && snapshot.full && !snapshot.charging && snapshot.external);
    model.data[2] = 0;
    model.data[0] = 0;
    CHECK(readPm8550Gauge(io, snapshot) == Result::Ok && !snapshot.present && snapshot.external && !snapshot.charging);
}

struct WiredModel {
    WiredSource source{};
    WiredStatus status{};
    bool inhibited = false, wirelessOff = true, ignoreInhibit = false;
    unsigned programs = 0;
    static Result readSource(void *p, WiredSource &out) { out = static_cast<WiredModel *>(p)->source; return Result::Ok; }
    static Result program(void *p, uint64_t session, ChargeTarget target)
    {
        auto &m = *static_cast<WiredModel *>(p);
        if (!m.inhibited)
            return Result::Unsafe;
        ++m.programs;
        m.status = {session, target, target.mv, 0, false, false};
        return Result::Ok;
    }
    static Result readStatus(void *p, WiredStatus &out)
    {
        auto &m = *static_cast<WiredModel *>(p);
        out = m.status;
        out.enabled = !m.inhibited;
        return Result::Ok;
    }
    WiredIO io()
    {
        return {this, readSource, program, readStatus,
                [](void *p, bool off) {
                    auto &m = *static_cast<WiredModel *>(p);
                    if (!m.ignoreInhibit)
                        m.inhibited = off;
                    return true;
                },
                [](void *p, bool &off) { off = static_cast<WiredModel *>(p)->inhibited; return true; },
                [](void *p, bool &off) { off = static_cast<WiredModel *>(p)->wirelessOff; return true; }};
    }
};

void wired()
{
    ++suites;
    WiredModel model;
    DodgeWiredCharger charger(model.io());
    auto &source = model.source;
    source.session = 1;
    source.attached = source.sink = source.fresh = true;
    source.cableMa = 3000;
    source.mode = WiredMode::UsbPd;
    source.pdo[0] = (9000 / 50 << 10) | 300;
    source.count = 1;
    source.rdo = (1u << 28) | (300u << 10) | 300;
    const ChargeTemperatures normal{true, 26000, 31000};
    const ChargeTarget pd{WiredMode::UsbPd, 9000, 3500};
    CHECK(charger.update(pd, normal) == Result::Ok && charger.active().ma == 3000 && !model.inhibited);
    CHECK(charger.update(pd, normal) == Result::Ok && model.programs == 1);
    CHECK(charger.update(pd, {true, 39000, 45000}) == Result::Ok && charger.active().ma == 1500);
    CHECK(charger.update(pd, {true, 43000, 45000}) == Result::Ok && charger.active().ma == 500);
    CHECK(charger.update(pd, {true, 45000, 45000}) == Result::Unsafe && model.inhibited);
    CHECK(charger.update({WiredMode::UsbPd, 6000, 2000}, normal) == Result::Unsafe && model.inhibited);
    source.session = 2;
    source.mode = WiredMode::Pps;
    source.pdo[0] = (0xcu << 28) | (110u << 17) | (33u << 8) | 60u;
    source.rdo = (1u << 28) | (400u << 9) | 60u;
    const ChargeTarget pps{WiredMode::Pps, 10000, 2799};
    CHECK(charger.update(pps, normal) == Result::Ok && charger.active().ma == 2750);
    source.rdo |= 1u << 7;
    CHECK(charger.update(pps, normal) == Result::Unsafe && model.inhibited);
    source.rdo &= ~(1u << 7);
    CHECK(charger.update({WiredMode::Pps, 11020, 1000}, normal) == Result::Unsafe);
    model.wirelessOff = false;
    CHECK(charger.update(pps, normal) == Result::Unsafe);
    model.wirelessOff = true;
    source.session = 3;
    source.mode = WiredMode::SuperVooc;
    source.adapterAuthenticated = true;
    source.minMv = 5000;
    source.maxMv = 11000;
    source.maxMa = 9000;
    source.cableMa = 7000;
    const ChargeTarget vooc{WiredMode::SuperVooc, 10000, 8000};
    CHECK(charger.update(vooc, normal) == Result::Unsafe);
    source.cableAuthenticated = true;
    CHECK(charger.update(vooc, normal) == Result::Ok && charger.active().ma == 5000);
    CHECK(charger.update(vooc, {true, 26000, 48000}) == Result::Ok && charger.active().ma == 1500);
    model.status.busMa = 1501;
    CHECK(charger.update(vooc, {true, 26000, 48000}) == Result::Fault && model.inhibited);
    CHECK(charger.update(vooc, normal) == Result::Fault);
    source.attached = false;
    CHECK(charger.update(vooc, normal) == Result::Ok && charger.active().mode == WiredMode::Off);
    source.attached = true;
    source.session = 4;
    CHECK(charger.update(vooc, normal) == Result::Ok && !model.inhibited);
    model.ignoreInhibit = true;
    CHECK(charger.stop() == Result::RestoreFailed);
    model.ignoreInhibit = false;
    CHECK(charger.stop() == Result::Ok && model.inhibited);
}

struct WirelessModel {
    std::array<uint8_t, 0x2200> registers{};
    WirelessInputs inputs{true, false, true, true, false, 7000, 25000, 25000};
    bool rx = false, tx = false, failBus = false, keepBusy = false, blockOff = false;
    bool limitFailure = false;
    uint64_t now = 0;
    std::vector<uint32_t> mail;
    WirelessModel()
    {
        putLE(&registers[0x2100], 0x1669, 2);
        registers[0x2104] = 6;
        registers[0x2111] = 4;
    }
    void flags(uint32_t value) { putLE(&registers[0x2120], value, 4); }
    void output(uint16_t mv, uint16_t ma) { putLE(&registers[0x2134], mv | (uint32_t(ma) << 16), 4); }

    static bool read(void *p, uint8_t address, uint16_t reg, uint8_t *data, size_t count)
    {
        auto &m = *static_cast<WirelessModel *>(p);
        if (m.failBus || (!m.rx && !m.tx) || address != 0x36 || reg + count > m.registers.size())
            return false;
        std::memcpy(data, &m.registers[reg], count);
        return true;
    }
    static bool write(void *p, uint8_t address, uint16_t reg, const uint8_t *data, size_t count)
    {
        auto &m = *static_cast<WirelessModel *>(p);
        if (m.failBus || (!m.rx && !m.tx) || address != 0x36 || reg + count > m.registers.size())
            return false;
        if (reg == 0x60) {
            const unsigned dest = data[0], len = m.registers[0];
            if (count != 1 || !len || len > 15 || dest + len > 256 || m.registers[0x212c] != 1)
                return false;
            m.mail.push_back((dest << 8) | m.registers[1]);
            if (dest == 0x28)
                m.flags(getLE(&m.registers[0x2120], 4) & ~getLE(&m.registers[1], 4));
            else
                std::memcpy(&m.registers[0x2100 + dest], &m.registers[1], len);
            m.registers[0x212c] = m.keepBusy ? 1 : 0;
        }
        std::memcpy(&m.registers[reg], data, count);
        return true;
    }
    WirelessIO io()
    {
        return {this, read, write, noDelay, [](void *p) { return static_cast<WirelessModel *>(p)->now; },
            [](void *p, WirelessInputs &out) { out = static_cast<WirelessModel *>(p)->inputs; return Result::Ok; },
            [](void *p, WirelessMode mode, bool on) {
                auto &m = *static_cast<WirelessModel *>(p);
                if (!m.blockOff || on) {
                    bool &state = mode == WirelessMode::Rx ? m.rx : m.tx;
                    state = on;
                }
                return true;
            },
            [](void *p, WirelessMode mode, bool &on) {
                auto &m = *static_cast<WirelessModel *>(p);
                on = mode == WirelessMode::Rx ? m.rx : m.tx;
                return true;
            },
            [](void *p, WirelessMode, uint32_t mv, uint32_t ma) {
                auto &m = *static_cast<WirelessModel *>(p);
                return !m.rx && !m.tx && mv == 5500 && ma == 1000 && !m.limitFailure;
            }};
    }
};

void wireless()
{
    ++suites;
    constexpr uint8_t fod[] = {1, 2, 3, 4};
    WirelessModel model;
    DodgeNu1669 wireless(model.io(), {fod, sizeof(fod)});
    WirelessStatus status{};
    CHECK(wireless.poll(status) == Result::Unverified);
    CHECK(wireless.start(WirelessMode::Off) == Result::Invalid);
    model.limitFailure = true;
    CHECK(wireless.start(WirelessMode::Rx) == Result::Unverified && !model.rx);
    model.limitFailure = false;
    CHECK(wireless.start(WirelessMode::Rx) == Result::Ok && model.rx && !model.tx);
    CHECK(model.registers[0x21a1] == sizeof(fod) && model.registers[0x21a3] == 1 && model.registers[0x21a7] == 0xff);
    CHECK(model.registers[0x21a0] == 1);
    CHECK(model.registers[0x2130] == 0x88 && model.registers[0x2131] == 0x13);
    model.output(4990, 950);
    model.flags(1u << 7);
    CHECK(wireless.poll(status) == Result::Ok && status.online && status.outputMv == 4990 && status.outputMa == 950);
    CHECK(getLE(&model.registers[0x2120], 4) == 0);
    CHECK(wireless.poll(status) == Result::Ok && status.online);
    model.flags(1u << 8);
    CHECK(wireless.poll(status) == Result::Ok && !status.online);
    for (uint32_t fault : {1u << 0, 1u << 2, 1u << 5}) {
        model.flags(fault);
        CHECK(wireless.poll(status) == Result::Fault && !model.rx && !model.tx);
        CHECK(wireless.start(WirelessMode::Rx) == Result::Fault);
        CHECK(wireless.clearFault() == Result::Unsafe);
        model.flags(0);
        model.inputs.rxPresent = false;
        CHECK(wireless.clearFault() == Result::Ok);
        model.inputs.rxPresent = true;
        CHECK(wireless.start(WirelessMode::Rx) == Result::Ok);
    }
    model.inputs.rxForeignObject = true;
    CHECK(wireless.poll(status) == Result::Fault && !model.rx);
    model.inputs.rxForeignObject = model.inputs.rxPresent = false;
    CHECK(wireless.clearFault() == Result::Ok);
    model.inputs.rxPresent = true;
    model.registers[0x2111] = 0x31;
    CHECK(wireless.start(WirelessMode::Rx) == Result::Fault && !model.rx);
    model.registers[0x2111] = 4;
    model.inputs.rxPresent = false;
    CHECK(wireless.clearFault() == Result::Ok);
    CHECK(wireless.start(WirelessMode::Tx) == Result::Ok && model.tx && !model.rx);
    CHECK(model.mail.back() == 0x1601);
    model.flags(1u << 23);
    CHECK(wireless.poll(status) == Result::Ok && !status.online);
    CHECK(model.mail[model.mail.size() - 2] == 0x1603);
    model.flags(1u << 21);
    CHECK(wireless.poll(status) == Result::Ok && status.online);
    model.flags(1u << 28);
    CHECK(wireless.poll(status) == Result::Fault && !model.tx);
    model.flags(0);
    CHECK(wireless.clearFault() == Result::Ok);
    CHECK(wireless.start(WirelessMode::Tx) == Result::Ok);
    CHECK(wireless.stop() == Result::Ok && !model.tx && model.mail.back() == 0x1600);
    model.inputs.wiredAttached = true;
    CHECK(wireless.start(WirelessMode::Tx) == Result::Unsafe && !model.tx);
    model.inputs.wiredAttached = false;
    CHECK(wireless.clearFault() == Result::Ok);
    CHECK(wireless.start(WirelessMode::Tx) == Result::Ok);
    model.now += 2000;
    CHECK(wireless.poll(status) == Result::Timeout && !model.tx);
    CHECK(wireless.clearFault() == Result::Ok);
    model.keepBusy = true;
    CHECK(wireless.start(WirelessMode::Tx) == Result::Timeout && !model.tx);
    model.keepBusy = false;
    model.registers[0x212c] = 0;
    CHECK(wireless.clearFault() == Result::Ok);
    CHECK(wireless.start(WirelessMode::Tx) == Result::Ok);
    model.failBus = model.blockOff = true;
    CHECK(wireless.poll(status) == Result::RestoreFailed && model.tx);
    model.blockOff = false;
    CHECK(wireless.clearFault() == Result::Ok && !model.tx);
}

struct ThermalModel {
    uint32_t temps[4][16]{};
    int32_t adc = 25000, pmic = 28000;
    bool adcReady = true;
    ThermalModel()
    {
        for (auto &controller : temps)
            for (auto &value : controller)
                value = (1u << 21) | 350;
    }
    void set(unsigned ctrl, unsigned channel, int32_t deci)
    {
        temps[ctrl][channel] = (1u << 21) | (uint32_t(deci) & 0xfff);
    }
    static bool read(void *p, uint64_t address, uint32_t &result)
    {
        auto &m = *static_cast<ThermalModel *>(p);
        const uint64_t page = address & ~0xfffull;
        const unsigned offset = address & 0xfff;
        if (page >= 0xc222000 && page <= 0xc225000 && offset == 4) {
            result = 1 | (1u << 21) | (0xffffu << 3);
            return true;
        }
        if (page < 0xc228000 || page > 0xc22b000)
            return false;
        const unsigned ctrl = (page - 0xc228000) / 4096;
        if (offset == 0xe4) {
            result = 1;
            return true;
        }
        if (offset < 0xa0 || offset >= 0xe0 || offset % 4)
            return false;
        result = m.temps[ctrl][(offset - 0xa0) / 4];
        return true;
    }
    ThermalIO io()
    {
        return {this, read, [](void *p, uint16_t, int32_t &out) {
                    auto &m = *static_cast<ThermalModel *>(p);
                    out = m.adc;
                    return m.adcReady ? Result::Ok : Result::Timeout;
                },
                [](void *p, uint8_t, uint16_t, int32_t &out) {
                    out = static_cast<ThermalModel *>(p)->pmic;
                    return Result::Ok;
                },
                [](void *, uint16_t, int32_t &out) { out = 30000; return Result::Ok; }};
    }
};

struct AdcModel {
    std::array<uint8_t, 256> regs{};
    uint16_t code = 0x2000;
    unsigned conversions = 0, clears = 0;
    bool forceFault = false, stall = false, mismatch = false, badCalibration = false;
    AdcModel() { regs[0x45] = 1; }

    AdcIO io()
    {
        return {this,
            [](void *p, uint8_t sid, uint16_t address, uint8_t *data, size_t size) {
                auto &m = *static_cast<AdcModel *>(p);
                if (sid || address < 0x9000 || address + size > 0x9100)
                    return false;
                std::memcpy(data, &m.regs[address - 0x9000], size);
                return true;
            },
            [](void *p, uint8_t sid, uint16_t address, const uint8_t *data, size_t size) {
                auto &m = *static_cast<AdcModel *>(p);
                if (sid || address < 0x9000 || address + size > 0x9100)
                    return false;
                const size_t offset = address - 0x9000;
                std::memcpy(&m.regs[offset], data, size);
                if (offset == 0x4f && size == 7 && m.mismatch)
                    m.regs[0x54] ^= 1;
                if (offset == 0xe5) {
                    m.regs[0xe5] = 0;
                    if (m.regs[0x50] & 0x80) {
                        ++m.conversions;
                        if (m.forceFault)
                            m.regs[0x46] = 0x80;
                        else if (!m.stall) {
                            m.regs[0x4a] = 1;
                            putLE(&m.regs[0x5c], m.code, 2);
                        }
                    } else {
                        ++m.clears;
                        if (m.regs[0x4b])
                            m.regs[0x4a] = 0;
                        if (m.regs[0x4e])
                            m.regs[0x46] = 0;
                        m.regs[0x4b] = m.regs[0x4e] = 0;
                    }
                }
                return true;
            },
            noDelay,
            [](void *, uint16_t channel, AdcProfile &profile) {
                profile = {1, 2, 2, channel >= 0x700};
                return true;
            },
            [](void *p, uint16_t, uint16_t raw, int32_t &out) {
                auto &m = *static_cast<AdcModel *>(p);
                out = m.badCalibration ? 200000 : 25000;
                return raw == m.code ? Result::Ok : Result::Invalid;
            }};
    }
};

struct ScmiModel {
    static constexpr uint64_t base = 0x17b4e000, doorbell = 0x17830104;
    uint32_t registers[128]{};
    uint32_t key[2]{10, 20};
    uint32_t setCount = 0;
    bool badHeader = false, duplicate = false, ignoreSet = false, loseReply = false, v3 = false;

    ScmiModel() { registers[1] = 1; }
    void respond()
    {
        auto *const payload = registers + 7;
        const uint32_t command = registers[6] & 0xff, domain = payload[0], arg = payload[1];
        std::vector<uint32_t> words{0};
        switch (command) {
        case 0: words.push_back(v3 ? 0x30000 : 0x40000); break;
        case 1: words.push_back(2); break;
        case 3: words.insert(words.end(), {0x42000000, 0, 1000000, 1000, 0, 0, 0, 0}); break;
        case 4:
            words.push_back(arg == 0 ? 2 | (3u << 16) : 3);
            for (uint32_t i = arg; i < (arg == 0 ? 2u : 5u); ++i) {
                const uint32_t ordinal = i == 0 ? 4 : i - 1;
                const uint32_t khz = 500000 + ordinal * 500000 + domain * 200000;
                words.insert(words.end(), {khz / 1000, 50, 1});
                if (!v3)
                    words.insert(words.end(), {khz, 10 + domain * 10 + (duplicate ? 0 : ordinal)});
            }
            break;
        case 7:
            ++setCount;
            if (!ignoreSet)
                key[domain] = arg;
            break;
        case 8: words.push_back(key[domain]); break;
        default: words[0] = uint32_t(-1); break;
        }
        if (loseReply)
            return;
        for (size_t i = 0; i < words.size(); ++i)
            payload[i] = words[i];
        registers[5] = static_cast<uint32_t>(4 + 4 * words.size());
        if (badHeader)
            registers[6] ^= 1u << 18;
        registers[1] = 1;
    }
    ScmiIO io()
    {
        return {this,
            [](void *p, uint64_t address, uint32_t &value) {
                if (address < base || address >= base + 512 || (address & 3))
                    return false;
                value = static_cast<ScmiModel *>(p)->registers[(address - base) / 4];
                return true;
            },
            [](void *p, uint64_t address, uint32_t value) {
                auto &m = *static_cast<ScmiModel *>(p);
                if (address == doorbell) {
                    m.respond();
                    return true;
                }
                if (address < base || address >= base + 512 || (address & 3))
                    return false;
                m.registers[(address - base) / 4] = value;
                return true;
            }, [](void *) {}, noDelay};
    }
};

void thermal()
{
    ++suites;
    AdcModel analog;
    DodgePmk8550Adc adc(analog.io());
    int32_t temperature = -1;
    analog.regs[0x4a] = 1;
    CHECK(adc.temperature(0x144, temperature) == Result::Ok && temperature == 25000);
    CHECK(analog.clears == 2 && analog.conversions == 1 && !analog.regs[0x4a]);
    CHECK(analog.regs[0x4f] == 1 && analog.regs[0x54] == 0x44 && analog.regs[0x52] == 0x14);
    CHECK(adc.temperature(0x100, temperature) == Result::Invalid && analog.conversions == 1);
    analog.mismatch = true;
    CHECK(adc.temperature(0x144, temperature) == Result::Unverified && analog.conversions == 1);
    analog.mismatch = false;
    analog.forceFault = true;
    CHECK(adc.temperature(0x144, temperature) == Result::Fault && !analog.regs[0x46]);
    analog.forceFault = false;
    analog.stall = true;
    DodgePmk8550Adc delayed(analog.io());
    CHECK(delayed.temperature(0x144, temperature) == Result::Timeout);
    CHECK(delayed.temperature(0x144, temperature) == Result::Unverified);
    analog.stall = false;
    analog.regs[0x45] = 0x80;
    CHECK(adc.temperature(0x144, temperature) == Result::Timeout);
    analog.regs[0x45] = 1;
    analog.code = 0x8000;
    CHECK(adc.temperature(0x144, temperature) == Result::Unverified && temperature == 25000);
    CHECK(adc.temperature(0x74b, temperature) == Result::Ok && analog.regs[0x4f] == 7);
    analog.badCalibration = true;
    CHECK(adc.temperature(0x74b, temperature) == Result::Unverified && temperature == 25000);

    ThermalModel sensors;
    DodgeThermal therm(sensors.io());
    ThermalSnapshot sample{};
    ZoneStatus status{};
    CHECK(therm.status(0, status) == Result::Unverified);
    size_t count;
    const auto *zones = thermalZones(count);
    CHECK(count == 77 && ClusterCores[0] == 6 && ClusterCores[1] == 2);
    size_t index = count;
    for (size_t i = 0; i < count; ++i)
        if (!std::strcmp(zones[i].name, "cpu-0-0-0"))
            index = i;
    CHECK(index < count);
    CHECK(therm.sample(sample) == Result::Ok && sample.global == ThermalLevel::Normal && sample.chargingAllowed);
    sensors.set(0, 1, -53);
    CHECK(therm.sample(sample) == Result::Ok);
    CHECK(therm.status(index, status) == Result::Ok && status.milliC == -5300);
    sensors.set(0, 1, 1050);
    CHECK(therm.sample(sample) == Result::Ok && sample.cpu[0] == ThermalLevel::Passive && sample.cpu[1] == ThermalLevel::Normal);
    CHECK(therm.status(index, status) == Result::Ok && status.activeTrips == 2);
    sensors.set(0, 1, 1010);
    CHECK(therm.sample(sample) == Result::Ok && sample.cpu[0] == ThermalLevel::Passive);
    sensors.set(0, 1, 999);
    CHECK(therm.sample(sample) == Result::Ok && sample.cpu[0] == ThermalLevel::Normal);
    sensors.set(0, 1, 1180);
    CHECK(therm.sample(sample) == Result::Ok && sample.cpu[0] == ThermalLevel::Severe);
    sensors.adc = 90000;
    CHECK(therm.sample(sample) == Result::Ok && !sample.chargingAllowed);
    sensors.adc = 25000;
    sensors.temps[1][2] = UINT32_MAX;
    CHECK(therm.sample(sample) == Result::Unverified && sample.cpuSensorsValid[0] && !sample.cpuSensorsValid[1]);
    ScmiModel fw;
    DodgeCpuFreq cpu(fw.io());
    CHECK(cpu.discover() == Result::Ok);
    const auto *opps = cpu.opps(Cluster::OryonM, count);
    CHECK(count == 5 && opps && opps[0].khz == 500000 && opps[4].khz == 2500000);
    opps = cpu.opps(Cluster::OryonL, count);
    CHECK(count == 5 && opps && opps[0].khz == 700000 && opps[4].khz == 2700000);
    CHECK(!cpu.opps(Cluster(88), count) && !count);
    uint32_t applied = 0;
    CHECK(cpu.apply(Cluster::OryonM, 2500000, sample, applied) == Result::Ok && applied == 1000000);
    CHECK(cpu.apply(Cluster::OryonL, 2700000, sample, applied) == Result::Ok && applied == 700000);
    CHECK(cpu.apply(Cluster::OryonL, 600000, sample, applied) == Result::Unsafe && applied == 700000);
    sensors.set(1, 2, 350);
    sensors.set(0, 1, 1250);
    CHECK(therm.sample(sample) == Result::Ok && sample.cpu[0] == ThermalLevel::Hot && sample.cpu[1] == ThermalLevel::Hot);
    CHECK(!sample.chargingAllowed);
    fw.key[0] = 14;
    fw.key[1] = 24;
    CHECK(cpu.enforce(sample) == Result::Ok && fw.key[0] == 10 && fw.key[1] == 20);
    fw.ignoreSet = true;
    fw.key[0] = 14;
    CHECK(cpu.enforce(sample) == Result::Unverified);
    sensors.pmic = 145000;
    CHECK(therm.sample(sample) == Result::Ok && sample.cutoffRequired);
    sensors.adcReady = false;
    CHECK(therm.sample(sample) == Result::Unverified && !sample.chargingAllowed);
    ScmiModel malformed;
    malformed.badHeader = true;
    DodgeCpuFreq bad(malformed.io());
    CHECK(bad.discover() == Result::Unverified && bad.discover() == Result::Unverified);
    ScmiModel dup;
    dup.duplicate = true;
    DodgeCpuFreq duplicated(dup.io());
    CHECK(duplicated.discover() == Result::Unverified);
    ScmiModel timeout;
    timeout.loseReply = true;
    DodgeCpuFreq unresponsive(timeout.io());
    CHECK(unresponsive.discover() == Result::Timeout);
    CHECK(unresponsive.discover() == Result::Unverified);
    ScmiModel v3;
    v3.v3 = true;
    v3.key[0] = 500;
    v3.key[1] = 700;
    DodgeCpuFreq old(v3.io());
    CHECK(old.discover() == Result::Ok);
}

struct SleepModel {
    static constexpr uint32_t Key = 40, Rtc = 41, Other = 42, Abort = 43;
    enum Action { Acquire = 1, Route, Timer, Rails, Suspend, CoreOff };
    uint32_t enabled[32]{}, pending[32]{};
    uint64_t core = 0;
    bool masked = true, feature = true, secondaryBusy = false, leased = false;
    bool ufsOn = true, failLease = false, failPrepare = false, failRestore = false, rwp = false;
    uint32_t s7iUv = 1224000;
    int64_t suspendRc = 0;
    WakeStatus wake = WakeStatus::Ignore;
    std::vector<int> actions;
    SleepModel() { enabled[0] = 0x990f; enabled[1] = 0xf00; }
    static bool readGic(void *p, uint32_t offset, uint32_t &out)
    {
        auto &m = *static_cast<SleepModel *>(p);
        if (offset == 0)
            out = m.rwp ? 1u << 31 : 0;
        else if (offset == 4)
            out = 3;
        else if (offset >= 0x100 && offset < 0x180)
            out = m.enabled[(offset - 0x100) / 4];
        else if (offset >= 0x200 && offset < 0x280)
            out = m.pending[(offset - 0x200) / 4];
        else
            return false;
        return true;
    }
    static bool writeGic(void *p, uint32_t offset, uint32_t bits)
    {
        auto &m = *static_cast<SleepModel *>(p);
        if (offset >= 0x100 && offset < 0x180)
            m.enabled[(offset - 0x100) / 4] |= bits;
        else if (offset >= 0x180 && offset < 0x200)
            m.enabled[(offset - 0x180) / 4] &= ~bits;
        else if (offset >= 0x200 && offset < 0x280)
            m.pending[(offset - 0x200) / 4] |= bits;
        else if (offset >= 0x280 && offset < 0x300)
            m.pending[(offset - 0x280) / 4] &= ~bits;
        else
            return false;
        return true;
    }
    static int64_t psci(void *p, uint32_t fn, uint64_t a, uint64_t b, uint64_t c)
    {
        auto &m = *static_cast<SleepModel *>(p);
        if (c)
            return -2;
        if (fn == PsciFeatures)
            return a == PsciSystemSuspend && !b && m.feature ? 0 : -1;
        if (fn == PsciAffinityInfo)
            return a && !b ? (m.secondaryBusy ? 0 : 1) : -2;
        if (fn == PsciSystemSuspend && a == 0x44000 && b == 7 && m.leased) {
            m.actions.push_back(Suspend);
            return m.suspendRc;
        }
        if (fn == PsciCpuOff && a == 0 && b == 0) {
            m.actions.push_back(CoreOff);
            return -3;
        }
        return -2;
    }
    SleepIO io()
    {
        return {this, readGic, writeGic, noDelay,
            [](void *p) { auto &m = *static_cast<SleepModel *>(p); return m.masked && m.core == 0; },
            [](void *p) { return static_cast<SleepModel *>(p)->core; }, psci,
            [](void *p, bool acquire) {
                auto &m = *static_cast<SleepModel *>(p);
                m.actions.push_back(acquire ? Acquire : -Acquire);
                if (acquire && m.failLease)
                    return Result::Busy;
                m.leased = acquire;
                return Result::Ok;
            },
            [](void *p, UfsRetention &out) {
                auto &m = *static_cast<SleepModel *>(p);
                out = {m.leased, m.ufsOn, m.ufsOn, m.s7iUv};
                return Result::Ok;
            },
            [](void *p, bool down) {
                auto &m = *static_cast<SleepModel *>(p);
                m.actions.push_back(down ? Rails : -Rails);
                if (down ? m.failPrepare : m.failRestore)
                    return Result::Fault;
                return Result::Ok;
            },
            [](void *p, bool arm) {
                static_cast<SleepModel *>(p)->actions.push_back(arm ? Route : -Route);
                return Result::Ok;
            },
            [](void *p, bool off) {
                static_cast<SleepModel *>(p)->actions.push_back(off ? Timer : -Timer);
                return Result::Ok;
            },
            [](void *p, uint32_t) { return static_cast<SleepModel *>(p)->wake; }};
    }
};

const armcpu_sleep_board *board = nullptr;
int registerBoard(const armcpu_sleep_board *value) { board = value; return 0; }
int rejectBoard(const armcpu_sleep_board *) { return -1; }

void sleep()
{
    ++suites;
    SleepModel model;
    constexpr uint32_t wake[] = {SleepModel::Key, SleepModel::Rtc};
    DodgePlatformSleep driver(model.io(), wake, 2);
    CHECK(driver.suspend(0x44000, 7) == Result::Busy);
    CHECK(driver.offlineNonBootCore() == Result::Unsafe);
    model.core = 0x10100;
    CHECK(driver.offlineNonBootCore() == Result::Busy && model.actions.back() == SleepModel::CoreOff);
    model.actions.clear();
    model.core = 0;
    model.masked = false;
    CHECK(driver.prepare() == Result::Busy && model.actions.empty());
    model.masked = true;
    model.feature = false;
    CHECK(driver.prepare() == Result::Unsupported && model.actions.empty());
    model.feature = true;
    model.secondaryBusy = true;
    CHECK(driver.prepare() == Result::Busy && model.actions.empty());
    model.secondaryBusy = false;
    model.failLease = true;
    CHECK(driver.prepare() == Result::Busy && !model.leased);
    model.failLease = false;
    model.s7iUv = 1200000;
    CHECK(driver.prepare() == Result::Unsafe && !model.leased);
    model.s7iUv = 1224000;
    model.actions.clear();
    CHECK(driver.prepare() == Result::Ok && driver.phase() == SleepPhase::Prepared);
    CHECK(model.enabled[0] == 0x990f && model.enabled[1] == 0x300);
    CHECK(!driver.shouldWake(SleepModel::Other) && !driver.shouldWake(SleepModel::Key));
    CHECK(driver.suspend(0x44000, 7) == Result::Ok && driver.phase() == SleepPhase::Awake);
    CHECK((model.actions == std::vector<int>{1, 2, 3, 4, 5, -4, -3, -2, -1}));
    CHECK(model.enabled[1] == 0xf00 && !model.leased);
    CHECK(driver.prepare() == Result::Ok);
    model.suspendRc = -3;
    CHECK(driver.suspend(0x44000, 7) == Result::Busy && !model.leased);
    model.suspendRc = 0;
    CHECK(driver.prepare() == Result::Ok);
    model.wake = WakeStatus::Pending;
    CHECK(driver.shouldWake(SleepModel::Key) && !driver.shouldWake(SleepModel::Other));
    CHECK(driver.suspend(0x44000, 7) == Result::Busy && !model.leased);
    model.wake = WakeStatus::Ignore;
    model.failPrepare = model.failRestore = true;
    CHECK(driver.prepare() == Result::RestoreFailed && model.leased && driver.phase() == SleepPhase::RestorePending);
    CHECK(driver.prepare() == Result::Busy);
    model.failPrepare = model.failRestore = false;
    CHECK(driver.restore() == Result::Ok && !model.leased && model.enabled[1] == 0xf00);
    model.rwp = true;
    CHECK(driver.prepare() == Result::RestoreFailed && model.leased);
    model.rwp = false;
    CHECK(driver.restore() == Result::Ok && !model.leased && model.enabled[1] == 0xf00);
    CHECK(driver.installArmCpu(SleepModel::Key, registerBoard) == Result::Invalid);
    CHECK(driver.installArmCpu(SleepModel::Abort, rejectBoard) == Result::Unsupported);
    CHECK(driver.installArmCpu(SleepModel::Abort, registerBoard) == Result::Ok);
    CHECK(board && board->wake_spi_count == 3 && board->wake_spis[2] == SleepModel::Abort);
    CHECK(driver.prepare() == Result::Unsupported);
    board->prepare();
    CHECK(driver.phase() == SleepPhase::Prepared && !board->should_wake(SleepModel::Other));
    model.wake = WakeStatus::Pending;
    CHECK(board->should_wake(SleepModel::Key) && !board->should_wake(SleepModel::Abort));
    board->restore();
    CHECK(driver.phase() == SleepPhase::Awake && !model.leased);
    model.failLease = true;
    board->prepare();
    CHECK(board->should_wake(SleepModel::Abort) && model.pending[1] == (1u << 11));
    board->restore();
    CHECK(driver.lastResult() == Result::Busy && !model.pending[1] && !model.leased);
    model.failLease = false;
    model.enabled[1] = 1u << 11;
    board->prepare();
    CHECK(board->should_wake(SleepModel::Abort) && !model.leased);
    board->restore();
    CHECK(driver.lastResult() == Result::Unsafe && !model.pending[1]);
}

} // namespace

int main()
{
    pmgr();
    battery();
    wired();
    wireless();
    thermal();
    sleep();
    std::printf("%s %u/%u checks across %u suites\n", failures ? "FAIL" : "PASS", tests - failures, tests, suites);
    return failures ? 1 : 0;
}
