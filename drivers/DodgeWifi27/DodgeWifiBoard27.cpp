// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeWifiBoard27.h"
#include "DodgeWifiTransport27.h"
#include "DodgeWifi.h"

namespace dodge::wifi27 {
namespace {
using namespace pagani_wifi;
static_assert(sizeof kRails / sizeof kRails[0] == 6 && sizeof kPins / sizeof kPins[0] == 8);
static_assert(phy::kSequenceCount == 128 && kSidEndpoint == kEndpointStream && kSidRootPort == kRootStream);
static_assert(kEndpointVendorDevice == (uint32_t(kDevice) << 16 | kVendor));
constexpr uint16_t kS7i = 0x8ad;

void driveLow(const Hw &hw, unsigned gpio) {
    const uint32_t offset = gpio * kTlmmPinStride;
    hw.write(hw.ctx, kWinTlmm, offset + 4, 0);
    hw.write(hw.ctx, kWinTlmm, offset, pinConfig(-1, 0, 2, true));
    hw.write(hw.ctx, kWinTlmm, offset + 4, 0);
}
} // namespace

Result Board::start(const BoardOps *ops, unsigned generation) {
    if (state_ != BoardState::Off) return Result::Busy;
    if (!ops || !ops->hardware) return Result::Unavailable;
    const auto &hw = *ops->hardware;
    if (generation < 1 || generation > 2 || !ops->claim || !ops->configureSideband ||
        !ops->fenceDma || !ops->release || !hw.read || !hw.write || !hw.pmic ||
        !hw.sleep_clock || !hw.udelay || !hw.msleep || !hw.now_ms ||
        !hw.vote_lock || !hw.vrm || !hw.bcm) return Result::Invalid;
    uint8_t status, enabled, mode;
    uint16_t millivolts;
    if (hw.pmic(hw.ctx, kS7i, &status, &enabled, &mode, &millivolts) ||
        !(enabled & 0x80) || !(status & 0x80) || millivolts < 1312 || millivolts > 1340)
        return Result::Denied;
    if (!ops->claim(hw.ctx)) return Result::Unavailable;
    ops_ = *ops;
    error_ = 0;
    state_ = BoardState::Quarantined;
    for (const auto &pin : kPins) {
        // PERST#, CLKREQ# and WLAN_EN are sequenced by the existing driver.
        if (pin.gpio == 16 || pin.gpio == 102 || pin.gpio == 103) continue;
        if (!ops_.configureSideband(hw.ctx, pin)) {
            shutdown();
            return Result::Fault;
        }
    }
    linkAttempted_ = true;
    Bringup bringup{};
    error_ = dodge_wifi_prepare(&bringup, ops_.hardware, 3, generation);
    if (error_ || bringup.endpointId != kEndpointVendorDevice) {
        shutdown();
        return Result::Fault;
    }
    endpoint_ = bringup.endpointId;
    state_ = BoardState::Ready;
    return Result::Ok;
}

Result Board::pollLink() {
    if (state_ != BoardState::Ready) return Result::Unavailable;
    const auto &hw = *ops_.hardware;
    const uint32_t status = hw.read(hw.ctx, kWinDbi, dbi::kPortDebug1);
    if (status != UINT32_MAX && (status & dbi::kPortDebug1LinkUp)) return Result::Ok;
    shutdown();
    return Result::Fault;
}

Result Board::shutdown() {
    if (state_ == BoardState::Off) return Result::Ok;
    state_ = BoardState::Quarantined;
    if (transport_ && transport_->stop() != Result::Ok) return Result::Fault;
    const auto &hw = *ops_.hardware;
    if (!fenced_) {
        if (linkAttempted_) {
            if (!ops_.fenceDma(hw.ctx)) return Result::Fault;
            driveLow(hw, 102);
            driveLow(hw, 16);
        }
        fenced_ = true;
    }
    if (!ops_.release(hw.ctx)) return Result::Fault;
    endpoint_ = 0;
    linkAttempted_ = fenced_ = false;
    state_ = BoardState::Off;
    return Result::Ok;
}

} // namespace dodge::wifi27
