// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeCamssCci27.h"

namespace dodge::camera27 {
namespace {

using R = Rail;
// Slot roles follow the captured wide rail, the two OIS links, and the front AON node.
constexpr Wiring Ports[] = {
    {Bus::Cci0, 0x0ac7b000, 1, 5, 0x0adb3000, 90, 2,   5, 8,    0, true, true,
     {R::Titan, R::Pm8010L5, R::Pm8010L2, R::WideAnalog, R::Pm8010L6, R::HumuL14, R::Pm8010L7}, 7},
    {Bus::Cci0, 0x0ac7b000, 0, 1, 0x0adab000, 89, 0, 178, 0xff, 0, true, false,
     {R::Titan, R::Pm8010L5, R::V8iL1, R::Pm8010L4, R::Pm8010L7}, 5},
    {Bus::Cci1, 0x0ac7c000, 0, 3, 0x0adaf000, 92, 6,   5, 6,    0, true, true,
     {R::Titan, R::Pm8010L5, R::Pm8010L1, R::Pm8010L3, R::HumuL16}, 5},
    {Bus::Geni, 0x00884000, 0, 4, 0x0adb1000, 93, 8,   7, 0xff, 0x20, false, false,
     {R::Titan, R::Pm8010L5, R::Pm8010L1, R::Pm8010L3}, 4}
};
constexpr uint32_t CsidBases[] = {0x0ad27000, 0x0ad2a000};
constexpr uint32_t IfeBases[] = {0x0ac86000, 0x0ac96000};
constexpr Block Blocks[] = {Block::CsiPhy, Block::Csid, Block::Ife};

constexpr uint16_t Reset = 0x004, Start = 0x008, Halt = 0x034;
constexpr uint16_t IrqGlobalClear = 0xc00, IrqMask = 0xc04, IrqClear = 0xc08, IrqStatus = 0xc0c;
constexpr uint32_t ResetAck = 1u << 24;
constexpr uint32_t ResetMaster[] = {0x000003f1, 0x0003f001};
constexpr uint32_t MasterErrors[] = {0x18000ee6, 0x60ee6000};
constexpr size_t MaxWrite = 10, MaxRead = 12;

size_t index(Slot slot) { return static_cast<size_t>(slot); }
bool addressValid(uint8_t addr) { return addr >= 0x08 && addr <= 0x77; }

bool registerValid(Register reg) {
    return reg.addressBytes == 2 || (reg.addressBytes == 1 && reg.address <= 0xff);
}

Route routeFor(const Wiring &port, uint8_t path) {
    return {port.phy, path, path, port.phyBase, CsidBases[path], IfeBases[path]};
}

} // namespace

const Wiring *wiring(Slot slot) { return index(slot) < SlotCount ? &Ports[index(slot)] : nullptr; }

void CciMaster::clear(uint32_t bits) {
    io_.write(io_.context, IrqClear, bits);
    io_.write(io_.context, IrqGlobalClear, 1);
}

Result CciMaster::wait(uint32_t done, uint32_t errors) {
    for (unsigned attempt = 0; attempt < 2000; ++attempt) {
        const uint32_t status = io_.read(io_.context, IrqStatus);
        if (status == UINT32_MAX || (status & errors)) return Result::Io;
        if ((status & done) == done) {
            clear(done);
            return Result::Ok;
        }
        io_.delayUs(io_.context, 10);
    }
    return Result::Timeout;
}

void CciMaster::timing(uint8_t master) {
    const uint16_t base = 0x100 + master * 0x100;
    // Nominal SM8750 timing values in CCI clock ticks, following EldenCamCci.
    constexpr uint32_t fastMode[] = {
        (38u << 16) | 56u, // SCL high and low.
        (40u << 16) | 40u, // STOP and START setup.
        (22u << 16) | 35u, // Data and START hold.
        62u,              // Bus free time.
        (6u << 4) | 3u    // Read hold and spike suppression.
    };
    for (uint16_t i = 0; i < 5; ++i) io_.write(io_.context, base + i * 4, fastMode[i]);
}

Result CciMaster::initialize() {
    if (!io_.read || !io_.write || !io_.delayUs) return Result::Unavailable;
    ready_[0] = ready_[1] = false;
    const auto revision = io_.read(io_.context, 0);
    if (!revision || revision == UINT32_MAX) return Result::Unavailable;
    io_.write(io_.context, IrqMask, 0);
    clear(UINT32_MAX);
    io_.write(io_.context, Reset, 0x0f73f3f7);
    const auto result = wait(ResetAck, 0);
    if (result != Result::Ok) return result;
    for (uint8_t master = 0; master < 2; ++master) {
        timing(master);
        ready_[master] = true;
    }
    return Result::Ok;
}

void CciMaster::recover(uint8_t master) {
    ready_[master] = false;
    const uint32_t haltAck = 1u << (25 + master);
    io_.write(io_.context, Halt, 1u << master);
    (void)wait(haltAck, 0);
    clear(ResetAck | haltAck | MasterErrors[master] | (0x111u << (12 * master)));
    io_.write(io_.context, Reset, ResetMaster[master]);
    if (wait(ResetAck, 0) == Result::Ok) {
        timing(master);
        ready_[master] = true;
    }
}

Result CciMaster::transfer(uint8_t master, uint8_t address, const uint8_t *tx, size_t txSize,
                           uint8_t *rx, size_t rxSize) {
    if (master > 1 || !addressValid(address) || (!txSize && !rxSize) ||
        (txSize && !tx) || (rxSize && !rx) || txSize > MaxWrite || rxSize > MaxRead)
        return Result::Invalid;
    if (!ready_[master]) return Result::Unavailable;

    // A combined write/read uses a single queue and holds SDA/SCL ownership between phases.
    const uint16_t queue = 0x400 + master * 0x200;
    const uint32_t errors = MasterErrors[master];
    const uint32_t done = (rxSize ? 1u : 1u << 8) << (master * 12);
    if (io_.read(io_.context, queue + 4)) {
        recover(master);
        return Result::Io;
    }

    clear(done | errors);
    io_.write(io_.context, queue + 0x10, 1u | (static_cast<uint32_t>(address) << 4));
    uint32_t words = 1;
    if (txSize) {
        uint32_t word = (rxSize ? 11u : 9u) | (static_cast<uint32_t>(txSize) << 4);
        unsigned shift = 8;
        for (size_t i = 0; i < txSize; ++i) {
            word |= static_cast<uint32_t>(tx[i]) << shift;
            shift += 8;
            if (shift == 32 || i + 1 == txSize) {
                io_.write(io_.context, queue + 0x10, word);
                ++words;
                word = 0;
                shift = 0;
            }
        }
    }
    const uint32_t command = rxSize ? 10u | (static_cast<uint32_t>(rxSize) << 4) : 0x108;
    io_.write(io_.context, queue + 0x10, command);
    io_.write(io_.context, queue, words + 1);
    io_.write(io_.context, Start, 1u << (master * 2 + 1));

    auto result = wait(done, errors);
    if (result == Result::Ok && rxSize) {
        const uint16_t fifo = 0x118 + master * 0x100;
        if (io_.read(io_.context, fifo + 4) != rxSize / 4 + 1) result = Result::Io;
        else {
            // The first FIFO lane is the echoed I2C address, followed by payload bytes.
            uint32_t word = io_.read(io_.context, fifo) >> 8;
            for (size_t i = 0; i < rxSize; ++i) {
                if ((i + 1) % 4 == 0) word = io_.read(io_.context, fifo);
                rx[i] = static_cast<uint8_t>(word);
                word >>= 8;
            }
        }
    }
    if (result != Result::Ok) recover(master);
    return result;
}

Camss::Camss(Platform platform, const SlotProfile (&profiles)[SlotCount], bool dualStream)
    : platform_(platform), dualStream_(dualStream) {
    for (size_t i = 0; i < SlotCount; ++i) profiles_[i] = profiles[i];
}

bool Camss::available() const {
    return platform_.present && platform_.power && platform_.reset && platform_.mclk &&
           platform_.delayUs && platform_.i2c;
}

uint8_t Camss::sensorAddress(Slot slot) const {
    const auto captured = Ports[index(slot)].sensorAddress;
    return captured ? captured : profiles_[index(slot)].sensorAddress;
}

Result Camss::registerIo(Slot slot, uint8_t address, Register reg, const uint8_t *out,
                        size_t outSize, uint8_t *in, size_t inSize) {
    if (!registerValid(reg) || !addressValid(address) || outSize > MaxWrite - reg.addressBytes ||
        inSize > MaxRead || (outSize && !out) || (inSize && !in) || (!outSize && !inSize))
        return Result::Invalid;
    uint8_t bytes[MaxWrite];
    if (reg.addressBytes == 2) bytes[0] = static_cast<uint8_t>(reg.address >> 8);
    bytes[reg.addressBytes - 1] = static_cast<uint8_t>(reg.address);
    for (size_t i = 0; i < outSize; ++i) bytes[reg.addressBytes + i] = out[i];
    const auto &port = Ports[index(slot)];
    return platform_.i2c(platform_.context, port.bus, port.master, address, bytes,
                         reg.addressBytes + outSize, in, inSize);
}

Result Camss::powerOn(Slot slot) {
    const auto *port = wiring(slot);
    if (!port) return Result::Invalid;
    if (!available()) return Result::Unavailable;
    auto &state = states_[index(slot)];
    const auto &profile = profiles_[index(slot)];
    if (state.reserved) return Result::Busy;
    if (!addressValid(sensorAddress(slot)) || !profile.chipIdMask ||
        !registerValid(profile.chipId) || !profile.railDelayUs || !profile.resetDelayUs ||
        (port->sensorAddress && profile.sensorAddress && profile.sensorAddress != port->sensorAddress))
        return Result::Unsupported;

    unsigned used = 0;
    for (const auto &other : states_) {
        if (other.reserved && !other.powered) return Result::Busy;
        if (other.reserved) ++used;
    }
    if (used >= (dualStream_ ? 2u : 1u)) return Result::Busy;
    state.reserved = true;
    state.resetPending = true;
    auto result = platform_.reset(platform_.context, slot, *port, true);
    for (uint8_t i = 0; result == Result::Ok && i < port->railCount; ++i) {
        auto &refs = railUsers_[static_cast<size_t>(port->rails[i])];
        ++state.rails;
        if (refs++ == 0) result = platform_.power(platform_.context, port->rails[i], true);
    }
    if (result == Result::Ok) {
        platform_.delayUs(platform_.context, profile.railDelayUs);
        state.clock = true;
        result = platform_.mclk(platform_.context, slot, *port, MclkHz);
    }
    if (result == Result::Ok) result = platform_.reset(platform_.context, slot, *port, false);
    if (result == Result::Ok) {
        platform_.delayUs(platform_.context, profile.resetDelayUs);
        uint8_t id[2]{};
        result = registerIo(slot, sensorAddress(slot), profile.chipId, nullptr, 0, id, sizeof(id));
        const auto observed = static_cast<uint16_t>((id[0] << 8) | id[1]);
        if (result == Result::Ok && ((observed ^ profile.chipIdExpected) & profile.chipIdMask))
            result = Result::Unavailable;
    }
    if (result == Result::Ok) state.powered = true;
    else if (powerOff(slot) != Result::Ok) return Result::Fault;
    return result;
}

Result Camss::powerOff(Slot slot) {
    const auto *port = wiring(slot);
    if (!port) return Result::Invalid;
    auto &state = states_[index(slot)];
    if (!state.reserved) return Result::Ok;
    state.powered = false;
    if (stopStream(slot) != Result::Ok) return Result::Io;
    bool lensError = false;
    if (state.ois) lensError = setOis(slot, false) != Result::Ok;
    if (state.focused && setFocus(slot, profiles_[index(slot)].focusPark) != Result::Ok)
        lensError = true;
    if (state.resetPending && platform_.reset(platform_.context, slot, *port, true) != Result::Ok)
        return Result::Io;
    state.resetPending = state.ois = state.focused = false;
    if (state.clock && platform_.mclk(platform_.context, slot, *port, 0) != Result::Ok)
        return Result::Io;
    state.clock = false;
    while (state.rails) {
        const auto rail = port->rails[state.rails - 1];
        auto &refs = railUsers_[static_cast<size_t>(rail)];
        if (refs == 1 && platform_.power(platform_.context, rail, false) != Result::Ok)
            return Result::Io;
        --refs;
        --state.rails;
    }
    state = {};
    return lensError ? Result::Io : Result::Ok;
}

Result Camss::startStream(Slot slot) {
    const auto *port = wiring(slot);
    if (!port) return Result::Invalid;
    if (!available() || !platform_.path || !platform_.sensorStream) return Result::Unavailable;
    auto &state = states_[index(slot)];
    if (!state.powered) return Result::Unavailable;
    if (state.blocks || state.sensor) return Result::Busy;
    uint8_t used = 0;
    for (const auto &other : states_) if (other.blocks) used |= 1u << other.route;
    if (used == 3 || (used && !dualStream_)) return Result::Busy;
    state.route = (used & 1) ? 1 : 0;
    const auto route = routeFor(*port, state.route);
    for (auto block : Blocks) {
        ++state.blocks;
        const auto result = platform_.path(platform_.context, slot, route, block, true);
        if (result != Result::Ok) return stopStream(slot) == Result::Ok ? result : Result::Fault;
    }
    state.sensor = true;
    const auto result = platform_.sensorStream(platform_.context, slot, true);
    if (result != Result::Ok) return stopStream(slot) == Result::Ok ? result : Result::Fault;
    state.streamLive = true;
    return Result::Ok;
}

Result Camss::stopStream(Slot slot) {
    const auto *port = wiring(slot);
    if (!port) return Result::Invalid;
    auto &state = states_[index(slot)];
    state.streamLive = false;
    if (state.sensor && platform_.sensorStream(platform_.context, slot, false) != Result::Ok)
        return Result::Io;
    state.sensor = false;
    const auto route = routeFor(*port, state.route);
    while (state.blocks) {
        if (platform_.path(platform_.context, slot, route, Blocks[state.blocks - 1], false) != Result::Ok)
            return Result::Io;
        --state.blocks;
    }
    return Result::Ok;
}

bool Camss::streaming(Slot slot) const {
    return wiring(slot) && states_[index(slot)].streamLive;
}

Result Camss::readSensor(Slot slot, Register reg, uint8_t *data, size_t size) {
    if (!wiring(slot)) return Result::Invalid;
    if (!states_[index(slot)].powered) return Result::Unavailable;
    return registerIo(slot, sensorAddress(slot), reg, nullptr, 0, data, size);
}

Result Camss::writeSensor(Slot slot, Register reg, const uint8_t *data, size_t size) {
    if (!wiring(slot)) return Result::Invalid;
    if (!states_[index(slot)].powered) return Result::Unavailable;
    return registerIo(slot, sensorAddress(slot), reg, data, size, nullptr, 0);
}

Result Camss::setFocus(Slot slot, uint16_t position) {
    const auto &profile = profiles_[index(slot)];
    const uint8_t value[] = {static_cast<uint8_t>(position >> 8), static_cast<uint8_t>(position)};
    return registerIo(slot, profile.actuatorAddress, profile.focusRegister, value, sizeof(value), nullptr, 0);
}

Result Camss::focus(Slot slot, uint16_t position) {
    const auto *port = wiring(slot);
    if (!port) return Result::Invalid;
    const auto &profile = profiles_[index(slot)];
    auto &state = states_[index(slot)];
    if (!port->actuator || !addressValid(profile.actuatorAddress) || !registerValid(profile.focusRegister))
        return Result::Unsupported;
    if (!state.powered) return Result::Unavailable;
    if (position < profile.focusMin || position > profile.focusMax ||
        profile.focusPark < profile.focusMin || profile.focusPark > profile.focusMax)
        return Result::Invalid;
    state.focused = true;
    return setFocus(slot, position);
}

Result Camss::setOis(Slot slot, bool enable) {
    const auto &profile = profiles_[index(slot)];
    const uint8_t mode = enable ? profile.oisOn : profile.oisOff;
    return registerIo(slot, profile.oisAddress, profile.oisModeRegister, &mode, 1, nullptr, 0);
}

Result Camss::stabilize(Slot slot, bool enable) {
    const auto *port = wiring(slot);
    if (!port) return Result::Invalid;
    const auto &profile = profiles_[index(slot)];
    auto &state = states_[index(slot)];
    if (!port->ois || !addressValid(profile.oisAddress) || !registerValid(profile.oisModeRegister) ||
        profile.oisOn == profile.oisOff) return Result::Unsupported;
    if (!state.powered) return Result::Unavailable;
    state.ois = true;
    const auto result = setOis(slot, enable);
    if (result == Result::Ok) state.ois = enable;
    return result;
}

} // namespace dodge::camera27
