// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUltrasonicFp27.h"

namespace dodge::nfcfp27 {
namespace {

constexpr size_t MaxFrameBytes = 512 * 1024;

bool valid(const FpCommand &command) { return command.size && command.size <= sizeof(command.bytes); }

bool valid(const FpCheckedCommand &command) {
    if (!valid(command.command) || !command.replyBytes || command.replyBytes > sizeof(command.mask))
        return false;
    for (uint8_t i = 0; i < command.replyBytes; ++i) if (command.mask[i]) return true;
    return false;
}

} // namespace

Result GeniSpiLink::exchange(const uint8_t *command, size_t commandSize, uint8_t *reply,
                             size_t replySize) const {
    if (!controller || !transfer || !recover) return Result::Unavailable;
    constexpr size_t GeniTransferMax = 0xffffff;
    constexpr int GeniTimeout = -110;
    if (!command || !commandSize || commandSize > GeniTransferMax || replySize > GeniTransferMax ||
        (replySize && !reply)) return Result::Invalid;
    auto status = transfer(controller, command, nullptr, commandSize, replySize ? 1 : 0);
    if (!status && replySize) status = transfer(controller, nullptr, reply, replySize, 0);
    if (!status) return Result::Ok;
    if (recover(controller) != Result::Ok) return Result::Fault;
    return status == GeniTimeout ? Result::Timeout : Result::Io;
}

bool UltrasonicFp::configured() const {
    return valid(profile_.identify) && valid(profile_.calibrate) && valid(profile_.arm) &&
           valid(profile_.read) && scratch_ && profile_.frameBytes &&
           profile_.frameBytes <= MaxFrameBytes && profile_.frameBytes <= capacity_ &&
           profile_.railDelayUs && profile_.resetDelayUs && profile_.captureTimeoutMs;
}

Result UltrasonicFp::exchange(const FpCheckedCommand &command) {
    uint8_t reply[8]{};
    const auto result = io_.spi(io_.context, command.command.bytes, command.command.size,
                                reply, command.replyBytes);
    if (result != Result::Ok) return result;
    for (uint8_t i = 0; i < command.replyBytes; ++i) {
        if ((reply[i] ^ command.expected[i]) & command.mask[i]) return Result::Protocol;
    }
    return Result::Ok;
}

void UltrasonicFp::wipe() {
    volatile uint8_t *data = scratch_;
    for (size_t i = 0; i < profile_.frameBytes; ++i) data[i] = 0;
}

Result UltrasonicFp::powerOn() {
    if (!io_.present || !io_.rail || !io_.reset || !io_.irqMask || !io_.irqActive ||
        !io_.spi || !io_.delayUs || !io_.monotonicMs) return Result::Unavailable;
    if (state_ != FpState::Off) return Result::Busy;
    if (!configured()) return Result::Unsupported;
    ownsPower_ = true;
    wipe();
    auto result = io_.irqMask(io_.context, FpIrqGpio, true);
    if (result == Result::Ok) result = io_.reset(io_.context, FpResetGpio, true);
    if (result == Result::Ok) result = io_.rail(io_.context, true, FpRailUv, FpRailLoadUa);
    if (result == Result::Ok) {
        io_.delayUs(io_.context, profile_.railDelayUs);
        result = io_.reset(io_.context, FpResetGpio, false);
    }
    if (result != Result::Ok) return fail(result);
    io_.delayUs(io_.context, profile_.resetDelayUs);
    result = exchange(profile_.identify);
    if (result != Result::Ok) return fail(result);
    state_ = FpState::Idle;
    return Result::Ok;
}

Result UltrasonicFp::calibrate() {
    if (state_ != FpState::Idle && state_ != FpState::Calibrated)
        return state_ == FpState::Off ? Result::Unavailable : Result::Busy;
    const auto result = exchange(profile_.calibrate);
    if (result != Result::Ok) return fail(result);
    state_ = FpState::Calibrated;
    return Result::Ok;
}

Result UltrasonicFp::beginCapture() {
    if (state_ != FpState::Calibrated)
        return state_ == FpState::Off ? Result::Unavailable : Result::Busy;
    bool active = false;
    auto result = io_.irqActive(io_.context, FpIrqGpio, active);
    if (result != Result::Ok || active) return fail(result == Result::Ok ? Result::Protocol : result);
    wipe();
    started_ = io_.monotonicMs(io_.context);
    state_ = FpState::Capturing;
    result = io_.irqMask(io_.context, FpIrqGpio, false);
    if (result == Result::Ok) result = exchange(profile_.arm);
    return result == Result::Ok ? result : fail(result);
}

Result UltrasonicFp::service() {
    if (state_ != FpState::Capturing) return state_ == FpState::Fault ? Result::Fault : Result::Ok;
    const auto now = io_.monotonicMs(io_.context);
    if (now < started_ || now - started_ >= profile_.captureTimeoutMs) return fail(Result::Timeout);
    return Result::Ok;
}

Result UltrasonicFp::onIrq() {
    if (state_ != FpState::Capturing) return Result::Unavailable;
    auto result = service();
    if (result != Result::Ok) return result;
    bool active = false;
    result = io_.irqActive(io_.context, FpIrqGpio, active);
    if (result != Result::Ok) return fail(result);
    if (!active) return Result::Busy;
    result = io_.irqMask(io_.context, FpIrqGpio, true);
    if (result == Result::Ok)
        result = io_.spi(io_.context, profile_.read.bytes, profile_.read.size, scratch_, profile_.frameBytes);
    if (result != Result::Ok) return fail(result);
    result = service();
    if (result != Result::Ok) return result;
    result = io_.irqActive(io_.context, FpIrqGpio, active);
    if (result != Result::Ok || active) return fail(result == Result::Ok ? Result::Protocol : result);
    state_ = FpState::FrameReady;
    return Result::Ok;
}

Result UltrasonicFp::takeCapture(uint8_t *out, size_t capacity, size_t &actual) {
    actual = 0;
    if (state_ != FpState::FrameReady) return Result::Unavailable;
    if (!out) return Result::Invalid;
    if (capacity < profile_.frameBytes) return Result::NoSpace;
    const auto a = reinterpret_cast<uintptr_t>(out);
    const auto b = reinterpret_cast<uintptr_t>(scratch_);
    if ((a >= b ? a - b : b - a) < profile_.frameBytes) return Result::Invalid;
    for (size_t i = 0; i < profile_.frameBytes; ++i) out[i] = scratch_[i];
    actual = profile_.frameBytes;
    return discardCapture();
}

Result UltrasonicFp::discardCapture() {
    if (state_ != FpState::FrameReady) return Result::Unavailable;
    wipe();
    state_ = FpState::Calibrated;
    return Result::Ok;
}

Result UltrasonicFp::powerOff() {
    if (!ownsPower_) return Result::Ok;
    wipe();
    const auto irq = io_.irqMask(io_.context, FpIrqGpio, true);
    const auto reset = io_.reset(io_.context, FpResetGpio, true);
    const auto rail = io_.rail(io_.context, false, FpRailUv, FpRailLoadUa);
    ownsPower_ = irq != Result::Ok || reset != Result::Ok || rail != Result::Ok;
    state_ = ownsPower_ ? FpState::Fault : FpState::Off;
    return ownsPower_ ? Result::Fault : Result::Ok;
}

Result UltrasonicFp::fail(Result reason) { return powerOff() == Result::Ok ? reason : Result::Fault; }

Result authorizeAppleBiometric(BiometricUse, const uint8_t *, size_t) { return Result::Denied; }

} // namespace dodge::nfcfp27
