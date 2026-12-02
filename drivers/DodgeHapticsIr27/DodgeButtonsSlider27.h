// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace dodge::hapticsir27 {

enum Button : uint8_t { Power = 1, VolumeUp = 2, VolumeDown = 4 };
enum ButtonAction : uint8_t { PowerLong = 1, VolumeUpLong = 2, VolumeDownLong = 4, Screenshot = 8, ForceReboot = 16 };

struct ButtonUpdate {
    uint8_t held, changed, actions;
    void hidReport(uint8_t (&report)[2]) const { report[0] = 2; report[1] = held; }
};
struct ButtonBus {
    void *context;
    int (*readSpmi)(void *, unsigned ppid, uint8_t reg, uint8_t *);
};

class Buttons {
public:
    static constexpr unsigned ponPpid = 0x013, volumeDownPpid = 0x18d, debounceMs = 32;
    ButtonUpdate sample(uint64_t ms, bool valid, uint8_t pon, uint8_t volumeGpio);
    // Read the board's PON and PMIC GPIO input levels. I/O failure releases held keys.
    int poll(const ButtonBus &, uint64_t ms, ButtonUpdate &);
    static const uint8_t *hidDescriptor(size_t &);
private:
    struct Key { uint64_t since = 0, heldSince = 0; bool candidate = false, held = false, longSent = false; };
    Key keys_[3]{};
    enum class Reboot { Idle, UpHeld, UpReleased, DownHeld, Armed, PowerHeld, Sent };
    Reboot reboot_ = Reboot::Idle;
    uint64_t lastMs_ = 0, stepMs_ = 0;
    uint8_t held_ = 0;
    void updateActions(uint64_t ms, ButtonUpdate &);
};

enum class SliderPosition : uint8_t { Ring, Vibrate, Silent, Unknown };
struct HallVector { int16_t x, y, z; };
struct HallCalibration {
    // On-board measured centers in Ring, Vibrate and Silent order.
    HallVector centers[3];
    unsigned radius = 4000, hysteresis = 500;
};
struct SliderUpdate {
    SliderPosition position;
    bool changed, muteChanged;
    bool muted() const { return position == SliderPosition::Vibrate || position == SliderPosition::Silent; }
    bool hidReport(uint8_t (&report)[2]) const {
        if (position == SliderPosition::Unknown) return false;
        report[0] = 4;
        report[1] = muted() ? 0 : 1;
        return true;
    }
};

struct HallBus {
    void *context;
    int (*read)(void *, uint8_t address, uint8_t reg, uint8_t *, size_t);
    int (*write)(void *, uint8_t address, uint8_t reg, uint8_t);
};

class Ak09970Slider {
public:
    static constexpr uint8_t address = 0x10;
    static constexpr unsigned i2cSe = 0x9a4000, irqGpio = 97;
    explicit Ak09970Slider(const HallCalibration &);
    // The board supplies an already-powered sensor and serializes I2C access.
    int start(const HallBus &);
    int stop(const HallBus &);
    int poll(const HallBus &, SliderUpdate &);
    SliderUpdate sample(HallVector);
    static bool decode(const uint8_t *bytes, size_t, HallVector &);
private:
    HallCalibration calibration_;
    SliderPosition position_ = SliderPosition::Unknown;
    bool calibrated_ = false, running_ = false;
};

} // namespace dodge::hapticsir27
