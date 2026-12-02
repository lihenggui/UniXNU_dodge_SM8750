// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgePm8550Flash27.h"

namespace dodge::camera27 {
namespace {

constexpr uint8_t Sid = 1;
constexpr uint16_t Base = 0xee00;
constexpr uint8_t Timer = 0x3e, Current = 0x42, Module = 0x46;
constexpr uint8_t Resolution = 0x49, Strobe = 0x4a, Enable = 0x4e, TorchClamp = 0xed;
constexpr uint8_t CameraChannels = 0x03;
constexpr uint16_t MaxTimeoutMs = 1270; // 7-bit timer with 10 ms units.
constexpr uint32_t TorchStepUa = 5000, FlashStepUa = 12500;
constexpr uint32_t MaxTorchChannelUa = 500000, MaxFlashChannelUa = 1500000;
constexpr uint32_t MaxFlashTotalUa = 2000000;

template <typename T> T min(T a, T b) { return a < b ? a : b; }
Thermal hotter(Thermal a, Thermal b) { return a > b ? a : b; }

} // namespace

Result Pm8550Flash::update(uint8_t offset, uint8_t mask, uint8_t bits, bool verify) {
    uint8_t old = 0;
    auto result = bus_.read(bus_.context, Sid, Base + offset, old);
    if (result != Result::Ok) return result;
    result = bus_.write(bus_.context, Sid, Base + offset, (old & ~mask) | (bits & mask));
    if (verify && result == Result::Ok) {
        uint8_t readback = 0;
        result = bus_.read(bus_.context, Sid, Base + offset, readback);
        if (result == Result::Ok && (readback & mask) != (bits & mask)) return Result::Io;
    }
    return result;
}

Result Pm8550Flash::initialize() {
    if (initialized_) return latched_ ? Result::Fault : Result::Ok;
    if (!bus_.present || !bus_.read || !bus_.write || !bus_.temperature || !bus_.monotonicMs)
        return Result::Unavailable;
    if (limits_.warmChannel > 1 || limits_.torchUa < TorchStepUa ||
        limits_.strobeUa < FlashStepUa || limits_.strobeMs < 10)
        return Result::Invalid;
    uint8_t type = 0, subtype = 0;
    if (bus_.read(bus_.context, Sid, Base + 4, type) != Result::Ok ||
        bus_.read(bus_.context, Sid, Base + 5, subtype) != Result::Ok)
        return Result::Io;
    if (type != 0x18 || subtype != 0x07) return Result::Unavailable;
    // This driver owns the flash peripheral; reject an active independent LED consumer.
    uint8_t channels = 0;
    if (bus_.read(bus_.context, Sid, Base + Enable, channels) != Result::Ok) return Result::Io;
    if (channels & 0x0c) return Result::Busy;
    initialized_ = true;
    const auto result = off();
    if (result != Result::Ok) latched_ = true;
    return result;
}

Result Pm8550Flash::thermal(Thermal &level) {
    auto result = bus_.temperature(bus_.context, level);
    if (result != Result::Ok) return result;
    if (level > Thermal::Critical) return Result::Io;
    uint8_t hardware = 0;
    result = bus_.read(bus_.context, Sid, Base + 7, hardware);
    if (result != Result::Ok) return result;
    if (hardware & 0x40) level = Thermal::Critical; // Boost-buck thermal overload.
    if (hardware & 0x10) level = hotter(level, Thermal::Hot);
    if (hardware & 0x20) level = hotter(level, Thermal::Warm);
    return Result::Ok;
}

Result Pm8550Flash::off() {
    if (!initialized_) return Result::Unavailable;
    const auto channels = update(Enable, CameraChannels, 0, true);
    const auto module = update(Module, 0x80, 0, true);
    const bool confirmed = channels == Result::Ok || module == Result::Ok;
    output_ = {confirmed ? FlashMode::Off : FlashMode::Unknown, 0, 0, 0};
    if (channels != Result::Ok || module != Result::Ok) {
        latched_ = true;
        return Result::Io;
    }
    return Result::Ok;
}

Result Pm8550Flash::fail(Result reason) {
    latched_ = true;
    return off() == Result::Ok ? reason : Result::Fault;
}

Result Pm8550Flash::emergencyOff() {
    latched_ = true;
    return off();
}

Result Pm8550Flash::rearm() {
    if (!initialized_) return Result::Unavailable;
    Thermal level{};
    const auto result = thermal(level);
    if (result != Result::Ok || level != Thermal::Normal) return fail(result == Result::Ok ? Result::Fault : result);
    if (off() != Result::Ok) return Result::Fault;
    latched_ = false;
    return Result::Ok;
}

Result Pm8550Flash::torch(uint32_t totalUa, uint16_t warmPermille) {
    return set(FlashMode::Torch, totalUa, warmPermille, 0);
}

Result Pm8550Flash::strobe(uint32_t totalUa, uint16_t warmPermille, uint16_t timeoutMs) {
    if (timeoutMs < 10 && totalUa) return Result::Invalid;
    return set(FlashMode::Strobe, totalUa, warmPermille, timeoutMs);
}

Result Pm8550Flash::set(FlashMode mode, uint32_t totalUa, uint16_t warm, uint16_t timeout) {
    if (!initialized_) return Result::Unavailable;
    if (warm > 1000) return Result::Invalid;
    if (!totalUa) return off();
    if (latched_) return Result::Fault;
    if (output_.mode == FlashMode::Strobe) return Result::Busy;
    Thermal level{};
    const auto result = thermal(level);
    if (result != Result::Ok || level == Thermal::Critical)
        return fail(result == Result::Ok ? Result::Fault : result);
    return program(mode, totalUa, warm, timeout, level);
}

Result Pm8550Flash::program(FlashMode mode, uint32_t totalUa, uint16_t warm, uint16_t timeout,
                           Thermal level) {
    const bool torchMode = mode == FlashMode::Torch;
    const uint32_t step = torchMode ? TorchStepUa : FlashStepUa;
    const uint32_t channelMax = torchMode ? MaxTorchChannelUa : MaxFlashChannelUa;
    uint32_t total = min(totalUa, torchMode ? limits_.torchUa : limits_.strobeUa);
    total = min(total, torchMode ? 2 * MaxTorchChannelUa : MaxFlashTotalUa);
    if (level == Thermal::Warm) total = min(total, 500000u);
    if (level == Thermal::Hot) total = min(total, 200000u);
    const uint32_t warmUa = (total * warm / 1000) / step * step;
    uint32_t ua[2]{};
    ua[limits_.warmChannel] = min(warmUa, channelMax);
    ua[1 - limits_.warmChannel] = min(total * (1000 - warm) / 1000 / step * step, channelMax);
    if (!torchMode) timeout = min(min(timeout, limits_.strobeMs), MaxTimeoutMs) / 10 * 10;

    if (off() != Result::Ok) return Result::Fault;
    if (!ua[0] && !ua[1]) return Result::Invalid;
    uint8_t mask = 0;
    auto result = update(Resolution, CameraChannels, torchMode ? CameraChannels : 0, true);
    if (torchMode && result == Result::Ok) {
        const auto clamp = min(limits_.torchUa, channelMax) / TorchStepUa - 1;
        result = update(TorchClamp, 0x7f, static_cast<uint8_t>(clamp), true);
    }
    for (uint8_t channel = 0; channel < 2 && result == Result::Ok; ++channel) {
        if (!ua[channel]) continue;
        mask |= 1u << channel;
        const auto timer = static_cast<uint8_t>(torchMode ? 0 : 0x80 | (timeout / 10));
        result = update(Timer + channel, 0xff, timer, true);
        if (result == Result::Ok)
            result = update(Current + channel, 0x7f, static_cast<uint8_t>(ua[channel] / step - 1), true);
        if (result == Result::Ok) result = update(Strobe + channel, 0x04, 0, true);
    }
    if (result == Result::Ok) result = update(Module, 0x80, 0x80, true);
    if (!torchMode) strobeStart_ = bus_.monotonicMs(bus_.context);
    if (result == Result::Ok) result = update(Enable, CameraChannels, mask, true);
    if (result != Result::Ok) return fail(result);
    requestedUa_ = totalUa;
    balance_ = warm;
    level_ = level;
    output_ = {mode, ua[limits_.warmChannel], ua[1 - limits_.warmChannel], timeout};
    return Result::Ok;
}

Result Pm8550Flash::service() {
    if (!initialized_) return Result::Unavailable;
    if (latched_) return Result::Fault;
    if (output_.mode == FlashMode::Off) return Result::Ok;
    Thermal level{};
    const auto result = thermal(level);
    if (result != Result::Ok || level == Thermal::Critical)
        return fail(result == Result::Ok ? Result::Fault : result);
    if (output_.mode == FlashMode::Strobe) {
        const auto now = bus_.monotonicMs(bus_.context);
        if (level > level_ || now < strobeStart_ || now - strobeStart_ >= output_.timeoutMs)
            return off();
    }
    if (output_.mode == FlashMode::Torch && level != level_) {
        // A derating event may reduce both channels below one hardware current step.
        const auto adjusted = program(FlashMode::Torch, requestedUa_, balance_, 0, level);
        return adjusted == Result::Invalid && output_.mode == FlashMode::Off ? Result::Ok : adjusted;
    }
    return Result::Ok;
}

} // namespace dodge::camera27
