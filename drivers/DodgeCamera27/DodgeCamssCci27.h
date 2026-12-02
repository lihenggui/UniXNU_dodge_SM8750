// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::camera27 {

enum class Result { Ok, Unavailable, Invalid, Busy, Io, Timeout, Unsupported, Empty, Fault };
enum class Slot : uint8_t { Wide, Ultrawide, Telephoto, Front };
enum class Bus : uint8_t { Cci0, Cci1, Geni };
enum class Rail : uint8_t {
    Titan, Pm8010L5, Pm8010L2, WideAnalog, Pm8010L6, HumuL14, Pm8010L7,
    V8iL1, Pm8010L4, Pm8010L1, Pm8010L3, HumuL16, Count
};
enum class Block : uint8_t { CsiPhy, Csid, Ife };

struct Wiring {
    Bus bus;
    uint32_t busBase;
    uint8_t master;
    uint8_t phy;
    uint32_t phyBase;
    uint8_t mclkPin;
    uint8_t mclkId;
    uint8_t resetPin;
    uint8_t resetSpmiSid; // 0xff selects TLMM.
    uint8_t sensorAddress;
    bool actuator;
    bool ois;
    Rail rails[7];
    uint8_t railCount;
};

constexpr size_t SlotCount = 4;
constexpr uint32_t MclkHz = 19200000;
const Wiring *wiring(Slot slot);

struct CciMmio {
    void *context;
    uint32_t (*read)(void *, uint16_t offset);
    void (*write)(void *, uint16_t offset, uint32_t value);
    void (*delayUs)(void *, uint32_t);
};

// Owns one clocked SM8750 CCI block. Serialize all accesses, including reset.
class CciMaster {
public:
    explicit CciMaster(CciMmio io) : io_(io) {}
    CciMaster(const CciMaster &) = delete;
    CciMaster &operator=(const CciMaster &) = delete;
    Result initialize(); // Nominal 37.5 MHz block clock, 400 kHz I2C.
    Result transfer(uint8_t master, uint8_t address, const uint8_t *tx, size_t txSize,
                    uint8_t *rx, size_t rxSize);

private:
    void clear(uint32_t bits);
    Result wait(uint32_t done, uint32_t errors);
    void timing(uint8_t master);
    void recover(uint8_t master);

    CciMmio io_;
    bool ready_[2]{};
};

struct Register {
    uint16_t address;
    uint8_t addressBytes;
};

struct SlotProfile {
    uint8_t sensorAddress; // Captured front address may be left at zero.
    Register chipId;
    uint16_t chipIdExpected;
    uint16_t chipIdMask;
    uint32_t railDelayUs;
    uint32_t resetDelayUs;
    uint8_t actuatorAddress;
    Register focusRegister;
    uint16_t focusMin, focusMax, focusPark; // 16-bit big-endian position word.
    uint8_t oisAddress;
    Register oisModeRegister;
    uint8_t oisOff, oisOn;
};

struct Route {
    uint8_t phy, csid, ife;
    uint32_t phyBase, csidBase, ifeBase;
};

struct Platform {
    void *context;
    bool present;
    Result (*power)(void *, Rail, bool enable);
    Result (*reset)(void *, Slot, const Wiring &, bool asserted);
    Result (*mclk)(void *, Slot, const Wiring &, uint32_t hz);
    void (*delayUs)(void *, uint32_t);
    Result (*i2c)(void *, Bus, uint8_t master, uint8_t address,
                  const uint8_t *, size_t, uint8_t *, size_t);
    Result (*path)(void *, Slot, const Route &, Block, bool enable);
    Result (*sensorStream)(void *, Slot, bool enable);
};

// The platform serializes operations on this manager. Off callbacks are idempotent and
// may be called after a partially successful enable. Bindings own pinmux and rail voltages.
class Camss {
public:
    Camss(Platform platform, const SlotProfile (&profiles)[SlotCount], bool dualStream);
    Camss(const Camss &) = delete;
    Camss &operator=(const Camss &) = delete;

    Result powerOn(Slot slot);
    Result powerOff(Slot slot);
    Result startStream(Slot slot);
    Result stopStream(Slot slot);
    Result readSensor(Slot slot, Register reg, uint8_t *data, size_t size);
    Result writeSensor(Slot slot, Register reg, const uint8_t *data, size_t size);
    Result focus(Slot slot, uint16_t position);
    Result stabilize(Slot slot, bool enable);
    bool available() const;
    bool streaming(Slot slot) const;

private:
    struct State {
        bool reserved, powered, clock, resetPending, sensor, ois, focused, streamLive;
        uint8_t rails, blocks, route;
    };

    Result registerIo(Slot slot, uint8_t address, Register reg, const uint8_t *out,
                      size_t outSize, uint8_t *in, size_t inSize);
    Result setFocus(Slot slot, uint16_t position);
    Result setOis(Slot slot, bool enable);
    uint8_t sensorAddress(Slot slot) const;

    Platform platform_;
    SlotProfile profiles_[SlotCount];
    bool dualStream_;
    State states_[SlotCount]{};
    uint8_t railUsers_[static_cast<size_t>(Rail::Count)]{};
};

} // namespace dodge::camera27
