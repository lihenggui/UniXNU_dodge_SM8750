// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge_display27 {

class DodgeAa569Panel {
public:
    static constexpr uint32_t kWidth = 1440;
    static constexpr uint32_t kHeight = 3168;
    static constexpr uint32_t kRefreshHz = 120;
    static constexpr uint32_t kResetGpio = 98;
    static constexpr uint32_t kTeGpio = 86;
    static constexpr uint32_t kEnablePmicGpio = 7; // PM8550VE GPIO1 in the panel sequence

    struct Mode {
        uint32_t width = kWidth, height = kHeight, refreshHz = kRefreshHz;
        uint32_t dsiClockHz = 1363200000;
        uint32_t sliceWidth = 720, sliceHeight = 22;
    };

    enum class Rail { Vddio, Vci };
    enum class State { Off, Idle, Lit, Sleep, Fault };
    enum class BrightnessBits { Bits12, Bits16 };
    enum class Transfer { LowPower, HighSpeed };

    struct Io {
        void *context;
        // VDDIO = PM Humu L12, VCI = PM Humu L13. A failed enable may still need undo.
        bool (*rail)(void *, Rail, bool enabled, uint32_t microvolts, uint32_t loadMicroamps);
        bool (*enableGpio)(void *, uint32_t pin, bool high);
        bool (*resetGpio)(void *, uint32_t pin, bool high);
        // Programs the primary command-mode host/PHY, DSC PPS and AA569 vendor init
        // around the standard DCS sleep-out sequence. It must preserve zero DBV.
        bool (*prepareDsc)(void *, const Mode &);
        bool (*finishDsc)(void *, const Mode &);
        bool (*dcs)(void *, Transfer, uint8_t command, const uint8_t *, size_t);
        void (*delayMs)(void *, uint32_t);
    };

    explicit DodgeAa569Panel(Io io) : io_(io) {}
    bool powerOn(const Mode &mode);
    bool powerOff();
    bool blank(bool sleep);
    bool unblank(bool frameConfirmed);
    bool setBrightness(uint32_t level, BrightnessBits bits);
    bool advanceBrightness();

    static bool supports(const Mode &mode);
    static uint16_t clampBrightness(uint32_t level, BrightnessBits bits);
    State state() const { return state_; }

private:
    bool wake(const Mode &mode);
    bool disablePower();
    bool send(uint8_t command);
    bool writeBrightness(uint16_t level);

    Io io_;
    State state_ = State::Off;
    bool vddio_ = false, vci_ = false, enable_ = false, resetTouched_ = false;
    uint16_t target_ = 0, applied_ = 0;
};

} // namespace dodge_display27
