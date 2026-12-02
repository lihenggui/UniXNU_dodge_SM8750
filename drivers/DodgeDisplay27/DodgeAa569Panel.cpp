// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeAa569Panel.h"

namespace dodge_display27 {

namespace {
constexpr uint32_t kVddioUv = 1800000, kVciUv = 3000000;
constexpr uint16_t kMaxDbv = 4094, kRampStep = 512;
}

bool DodgeAa569Panel::supports(const Mode &mode)
{
    const Mode native;
    return mode.width == native.width && mode.height == native.height &&
           mode.refreshHz == native.refreshHz && mode.dsiClockHz == native.dsiClockHz &&
           mode.sliceWidth == native.sliceWidth && mode.sliceHeight == native.sliceHeight;
}

uint16_t DodgeAa569Panel::clampBrightness(uint32_t level, BrightnessBits bits)
{
    if (bits == BrightnessBits::Bits16) {
        const uint32_t clamped = level > UINT16_MAX ? UINT16_MAX : level;
        level = (clamped * kMaxDbv + UINT16_MAX / 2) / UINT16_MAX;
        if (clamped && !level)
            level = 1;
    }
    return static_cast<uint16_t>(level > kMaxDbv ? kMaxDbv : level);
}

bool DodgeAa569Panel::send(uint8_t command)
{
    return io_.dcs(io_.context, Transfer::LowPower, command, nullptr, 0);
}

bool DodgeAa569Panel::writeBrightness(uint16_t level)
{
    // The captured inverted-DBV flag swaps the usual DCS byte order.
    const uint8_t payload[] = {static_cast<uint8_t>(level), static_cast<uint8_t>(level >> 8)};
    if (!io_.dcs(io_.context, Transfer::HighSpeed, 0x51, payload, sizeof(payload)))
        return false;
    applied_ = level;
    return true;
}

bool DodgeAa569Panel::wake(const Mode &mode)
{
    if (!io_.prepareDsc(io_.context, mode) || !send(0x11))
        return false;
    io_.delayMs(io_.context, 120);
    const uint8_t teMode = 0;
    return io_.finishDsc(io_.context, mode) && writeBrightness(0) &&
           io_.dcs(io_.context, Transfer::LowPower, 0x35, &teMode, 1) && send(0x29);
}

bool DodgeAa569Panel::powerOn(const Mode &mode)
{
    if (!supports(mode) || !io_.rail || !io_.enableGpio || !io_.resetGpio ||
        !io_.prepareDsc || !io_.finishDsc || !io_.dcs || !io_.delayMs)
        return false;
    if (state_ == State::Idle || state_ == State::Lit)
        return true;
    if (state_ == State::Fault)
        return false;

    if (state_ == State::Off) {
        const auto enable = [&] {
            io_.delayMs(io_.context, 1);
            vddio_ = true;
            if (!io_.rail(io_.context, Rail::Vddio, true, kVddioUv, 220000))
                return false;
            io_.delayMs(io_.context, 5); // 2 ms supply settling + 3 ms sequence
            enable_ = true;
            if (!io_.enableGpio(io_.context, kEnablePmicGpio, true))
                return false;
            io_.delayMs(io_.context, 4); // 3 ms sequence + 1 ms supply pre-on
            vci_ = true;
            if (!io_.rail(io_.context, Rail::Vci, true, kVciUv, 10000))
                return false;
            io_.delayMs(io_.context, 25);
            resetTouched_ = true;
            const bool levels[] = {true, false, true};
            const uint32_t delays[] = {10, 5, 30};
            for (unsigned i = 0; i < 3; ++i) {
                if (!io_.resetGpio(io_.context, kResetGpio, levels[i]))
                    return false;
                io_.delayMs(io_.context, delays[i]);
            }
            return true;
        };
        if (!enable()) {
            disablePower();
            return false;
        }
    }

    if (!wake(mode)) {
        disablePower();
        return false;
    }
    state_ = State::Idle; // Keep TE running at zero brightness for the first swap.
    return true;
}

bool DodgeAa569Panel::disablePower()
{
    state_ = State::Fault;
    if (resetTouched_) {
        if (!io_.resetGpio(io_.context, kResetGpio, false))
            return false;
        resetTouched_ = false;
    }
    io_.delayMs(io_.context, 1);
    if (vci_) {
        io_.delayMs(io_.context, 1);
        if (!io_.rail(io_.context, Rail::Vci, false, kVciUv, 300))
            return false;
        vci_ = false;
        io_.delayMs(io_.context, 3);
    }
    if (enable_) {
        if (!io_.enableGpio(io_.context, kEnablePmicGpio, false))
            return false;
        enable_ = false;
        io_.delayMs(io_.context, 3);
    }
    if (vddio_) {
        io_.delayMs(io_.context, 30);
        if (!io_.rail(io_.context, Rail::Vddio, false, kVddioUv, 8000))
            return false;
        vddio_ = false;
        io_.delayMs(io_.context, 1);
    }

    state_ = State::Off;
    applied_ = 0;
    return true;
}

bool DodgeAa569Panel::powerOff()
{
    if (state_ == State::Off)
        return true;
    const bool slept = state_ == State::Fault || blank(true);
    return disablePower() && slept;
}

bool DodgeAa569Panel::blank(bool sleep)
{
    if (state_ == State::Off || state_ == State::Fault)
        return false;
    if (state_ == State::Sleep)
        return sleep;
    if (applied_ && !writeBrightness(0)) {
        state_ = State::Fault;
        return false;
    }
    state_ = State::Idle;
    if (!sleep)
        return true;
    if (!send(0x28)) {
        state_ = State::Fault;
        return false;
    }
    io_.delayMs(io_.context, 20);
    if (!send(0x10)) {
        state_ = State::Fault;
        return false;
    }
    io_.delayMs(io_.context, 120);
    state_ = State::Sleep;
    return true;
}

bool DodgeAa569Panel::unblank(bool frameConfirmed)
{
    if (!frameConfirmed || (state_ != State::Idle && state_ != State::Lit))
        return false;
    state_ = State::Lit;
    return advanceBrightness();
}

bool DodgeAa569Panel::setBrightness(uint32_t level, BrightnessBits bits)
{
    if (state_ == State::Fault || (bits != BrightnessBits::Bits12 && bits != BrightnessBits::Bits16))
        return false;
    target_ = clampBrightness(level, bits);
    return true;
}

bool DodgeAa569Panel::advanceBrightness()
{
    if (state_ != State::Lit || applied_ == target_)
        return state_ == State::Lit;
    uint16_t next = target_;
    if (applied_ + kRampStep < target_)
        next = applied_ + kRampStep;
    else if (target_ + kRampStep < applied_)
        next = applied_ - kRampStep;
    return writeBrightness(next);
}

} // namespace dodge_display27
