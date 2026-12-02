// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUsbDwc327.h"
#include "DodgeUsbAbi27.generated.h"

namespace dodge::usb27 {
namespace {
constexpr uint32_t kGctl = 0xc110, kGsnpsid = 0xc120;
constexpr uint32_t kDcfg = 0xc700, kDctl = 0xc704;
constexpr uint32_t kUsb2PhyCfg = 0xc200, kUsb3PipeCtl = 0xc2c0;
constexpr uint32_t kCoreSoftReset = 1u << 11, kPhySoftReset = 1u << 31;
constexpr uint32_t kDeviceSoftReset = 1u << 30, kRoleMask = 3u << 12;
constexpr unsigned kNormal = 1, kControlSetup = 2, kStatus2 = 3, kStatus3 = 4, kControlData = 5;
constexpr uint32_t kTrbHwo = 1u << 0, kTrbLast = 1u << 1, kTrbIoc = 1u << 11;
constexpr uint32_t kMaxTrbBytes = 0x00ffffff;

uint16_t le16(const uint8_t *bytes) {
    return uint16_t(bytes[0]) | uint16_t(uint16_t(bytes[1]) << 8);
}
} // namespace

const AbiIdentity *expectedAbi(Role role) {
    switch (role) {
    case Role::Device: return &kXdciAbi;
    case Role::Host: return &kXhciAbi;
    default: return nullptr;
    }
}

bool matchesAbi(Role role, const AbiIdentity &actual) {
    const auto *expected = expectedAbi(role);
    if (!expected || actual.build != expected->build || actual.instanceBytes != expected->instanceBytes ||
        actual.slots != expected->slots) return false;
    for (size_t i = 0; i < sizeof(actual.fixtureSha256); ++i)
        if (actual.fixtureSha256[i] != expected->fixtureSha256[i]) return false;
    return true;
}

Result Dwc3::bind(const Dwc3Ops *ops, const AbiIdentity *device, const AbiIdentity *host) {
    if (role_ != Role::Drp || fault_) return Result::Busy;
    if (!ops) return Result::Unavailable;
    if (!ops->read || !ops->write || !ops->delayUs || !ops->activate || !ops->stop ||
        !ops->suspend || !ops->cancel || !ops->stallEp0 || !ops->publish || !ops->validDma ||
        !ops->configuration || !ops->finished) return Result::Invalid;
    if ((device && !matchesAbi(Role::Device, *device)) || (host && !matchesAbi(Role::Host, *host)))
        return Result::Invalid;
    if (!device && !host) return Result::Unavailable;
    ops_ = *ops;
    deviceAbi_ = device != nullptr;
    hostAbi_ = host != nullptr;
    return Result::Ok;
}

bool Dwc3::update(uint32_t offset, uint32_t mask, uint32_t value) {
    uint32_t old;
    return ops_.read(ops_.context, offset, old) &&
           ops_.write(ops_.context, offset, (old & ~mask) | value);
}

bool Dwc3::setAddress(uint8_t value) {
    if (!update(kDcfg, 0x7fu << 3, uint32_t(value) << 3)) return false;
    address_ = value;
    return true;
}

bool Dwc3::resetCore() {
    uint32_t id;
    if (!ops_.read(ops_.context, kGsnpsid, id) ||
        ((id >> 16) != 0x5533 && (id >> 16) != 0x3331 && (id >> 16) != 0x3332)) return false;
    if (!update(kGctl, kCoreSoftReset, kCoreSoftReset) ||
        !update(kUsb2PhyCfg, kPhySoftReset, kPhySoftReset) ||
        !update(kUsb3PipeCtl, kPhySoftReset, kPhySoftReset)) return false;
    ops_.delayUs(ops_.context, 1000);
    if (!update(kUsb2PhyCfg, kPhySoftReset, 0) || !update(kUsb3PipeCtl, kPhySoftReset, 0)) return false;
    ops_.delayUs(ops_.context, 1000);
    return update(kGctl, kCoreSoftReset, 0);
}

Result Dwc3::setRole(Role role, bool superSpeed) {
    if (role == Role::Drp) return disconnect();
    if (role != Role::Device && role != Role::Host) return Result::Invalid;
    if ((role == Role::Device && !deviceAbi_) || (role == Role::Host && !hostAbi_))
        return Result::Unavailable;
    if (disconnect() != Result::Ok) return Result::Fault;
    if (!resetCore() || !update(kGctl, kRoleMask, (role == Role::Host ? 1u : 2u) << 12))
        return Result::Fault;
    if (role == Role::Device) {
        if (!update(kDctl, kDeviceSoftReset, kDeviceSoftReset)) return Result::Fault;
        uint32_t control = kDeviceSoftReset;
        for (unsigned attempt = 0; attempt < 1000 && (control & kDeviceSoftReset); ++attempt) {
            ops_.delayUs(ops_.context, 10);
            if (!ops_.read(ops_.context, kDctl, control)) return Result::Fault;
        }
        if ((control & kDeviceSoftReset) || !setAddress(0) ||
            !update(kDcfg, 7, superSpeed ? 4 : 0)) return Result::Fault;
    }
    role_ = role;
    if (ops_.activate(ops_.context, role, superSpeed ? Speed::Super : Speed::High)) return Result::Ok;
    disconnect();
    return Result::Fault;
}

void Dwc3::drain(uint8_t ep) {
    auto &ring = rings_[ep];
    while (ring.count) {
        const auto entry = ring.entries[ring.head];
        ring.head = (ring.head + 1) % kRingDepth;
        --ring.count;
        ops_.finished(ops_.context, ep, {entry.token, 0, false});
    }
    ring.head = 0;
}

bool Dwc3::clearEndpoint(uint8_t ep) {
    if (!ops_.cancel(ops_.context, ep)) return false;
    drain(ep);
    return true;
}

Result Dwc3::disconnect() {
    if (role_ == Role::Drp) return Result::Ok;
    fault_ = true;
    if (!ops_.stop(ops_.context, role_)) return Result::Fault;
    for (uint8_t ep = 0; ep < 4; ++ep) drain(ep);
    role_ = Role::Drp;
    address_ = config_ = 0;
    stage_ = Ep0Stage::Setup;
    suspended_ = fault_ = false;
    return Result::Ok;
}

Result Dwc3::suspend() {
    if (role_ == Role::Drp) return Result::Unavailable;
    if (fault_) return Result::Fault;
    if (!suspended_ && !ops_.suspend(ops_.context, role_, true)) return Result::Fault;
    suspended_ = true;
    return Result::Ok;
}

Result Dwc3::resume() {
    if (role_ == Role::Drp) return Result::Unavailable;
    if (fault_) return Result::Fault;
    if (suspended_ && !ops_.suspend(ops_.context, role_, false)) return Result::Fault;
    suspended_ = false;
    return Result::Ok;
}

Result Dwc3::busReset() {
    if (role_ != Role::Device) return Result::Unavailable;
    fault_ = true;
    for (uint8_t ep = 0; ep < 4; ++ep)
        if (!clearEndpoint(ep)) return Result::Fault;
    if (!ops_.stallEp0(ops_.context, false) || !setAddress(0) ||
        !ops_.configuration(ops_.context, 0)) return Result::Fault;
    config_ = 0;
    stage_ = Ep0Stage::Setup;
    fault_ = suspended_ = false;
    return Result::Ok;
}

Result Dwc3::setup(const uint8_t *bytes, size_t length, SetupPacket &packet) {
    if (!deviceReady()) return Result::Unavailable;
    if (!bytes || length != 8) return Result::Invalid;
    if (!clearEndpoint(0) || !clearEndpoint(1) || !ops_.stallEp0(ops_.context, false)) {
        fault_ = true;
        return Result::Fault;
    }
    setup_ = {bytes[0], bytes[1], le16(bytes + 2), le16(bytes + 4), le16(bytes + 6)};
    packet = setup_;
    stage_ = setup_.length ? Ep0Stage::Data : Ep0Stage::Status;
    if (setup_.type == 0 &&
        ((setup_.request == 5 && (setup_.value > 127 || setup_.index || setup_.length || config_)) ||
         (setup_.request == 9 && (setup_.value > 1 || setup_.index || setup_.length || !address_)))) {
        const auto result = stallControl();
        return result == Result::Ok ? Result::Invalid : result;
    }
    return Result::Ok;
}

Result Dwc3::armSetup(Transfer transfer, uint64_t &token) {
    token = 0;
    if (!deviceReady()) return Result::Unavailable;
    if (stage_ != Ep0Stage::Setup && stage_ != Ep0Stage::Stalled) return Result::Busy;
    if (rings_[0].count || rings_[1].count) return Result::Busy;
    if (transfer.bytes != sizeof(SetupPacket)) return Result::Invalid;
    return queue(0, kControlSetup, transfer, token);
}

Result Dwc3::queue(uint8_t ep, unsigned type, Transfer transfer, uint64_t &token) {
    token = 0;
    auto &ring = rings_[ep];
    if (ring.count == kRingDepth) return Result::Full;
    if (transfer.bytes > kMaxTrbBytes ||
        (transfer.bytes && (!transfer.iova || transfer.iova > UINT64_MAX - (transfer.bytes - 1) ||
         !ops_.validDma(ops_.context, transfer, !(ep & 1)))) ||
        (!transfer.bytes && transfer.iova)) return Result::Invalid;
    if (transfer.bytes) {
        const uint64_t end = transfer.iova + (transfer.bytes - 1);
        for (const auto &pending : rings_) {
            for (uint8_t i = 0; i < pending.count; ++i) {
                const auto &other = pending.entries[(pending.head + i) % kRingDepth].transfer;
                if (other.bytes && transfer.iova <= other.iova + (other.bytes - 1) && other.iova <= end)
                    return Result::Busy;
            }
        }
    }
    if (serial_ == UINT64_MAX) return Result::Fault;
    const Trb trb{uint32_t(transfer.iova), uint32_t(transfer.iova >> 32), transfer.bytes,
                  (type << 4) | kTrbHwo | kTrbLast | kTrbIoc};
    const uint64_t next = ++serial_;
    if (!ops_.publish(ops_.context, ep, trb, next)) return Result::Fault;
    ring.entries[(ring.head + ring.count) % kRingDepth] = {next, transfer, uint8_t(type)};
    ++ring.count;
    token = next;
    return Result::Ok;
}

Result Dwc3::queueControl(Transfer transfer, uint64_t &token) {
    token = 0;
    if (!deviceReady()) return Result::Unavailable;
    if (rings_[0].count || rings_[1].count) return Result::Busy;
    if (stage_ == Ep0Stage::Data) {
        const bool in = setup_.type & 0x80;
        if (transfer.bytes > setup_.length || (!in && transfer.bytes != setup_.length)) return Result::Invalid;
        return queue(in ? 1 : 0, kControlData, transfer, token);
    }
    if (stage_ != Ep0Stage::Status || transfer.bytes) return Result::Invalid;
    return queue(setup_.length && (setup_.type & 0x80) ? 0 : 1,
                 setup_.length ? kStatus3 : kStatus2, transfer, token);
}

Result Dwc3::stallControl() {
    if (!deviceReady()) return Result::Unavailable;
    if (!clearEndpoint(0) || !clearEndpoint(1) || !ops_.stallEp0(ops_.context, true)) {
        fault_ = true;
        return Result::Fault;
    }
    stage_ = Ep0Stage::Stalled;
    return Result::Ok;
}

Result Dwc3::queueBulk(uint8_t address, Transfer transfer, uint64_t &token) {
    token = 0;
    if (!deviceReady() || !config_) return Result::Unavailable;
    if (address != 0x01 && address != 0x81) return Result::Invalid;
    return queue(address & 0x80 ? 3 : 2, kNormal, transfer, token);
}

Result Dwc3::complete(uint8_t ep, Completion completion) {
    if (role_ != Role::Device || fault_) return Result::Unavailable;
    if (ep >= 4) return Result::Invalid;
    auto &ring = rings_[ep];
    const auto entry = ring.entries[ring.head];
    if (!ring.count || completion.token != entry.token) return Result::Stale;
    if (completion.actual > entry.transfer.bytes) return Result::Invalid;
    ring.head = (ring.head + 1) % kRingDepth;
    --ring.count;
    if (entry.type == kControlSetup) {
        completion.success = completion.success && completion.actual == sizeof(SetupPacket);
        ops_.finished(ops_.context, ep, completion);
        return Result::Ok;
    }
    Result result = Result::Ok;
    if (ep < 2) {
        if (!completion.success) {
            if (!ops_.stallEp0(ops_.context, true)) fault_ = true;
            stage_ = Ep0Stage::Stalled;
        } else if (stage_ == Ep0Stage::Data) {
            stage_ = Ep0Stage::Status;
        } else {
            stage_ = Ep0Stage::Setup;
            if (setup_.type == 0 && setup_.request == 5)
                fault_ = !setAddress(uint8_t(setup_.value));
            if (setup_.type == 0 && setup_.request == 9) {
                fault_ = !clearEndpoint(2) || !clearEndpoint(3) ||
                         !ops_.configuration(ops_.context, uint8_t(setup_.value));
                if (!fault_) config_ = uint8_t(setup_.value);
            }
        }
        if (fault_) {
            completion.success = false;
            result = Result::Fault;
        }
    }
    ops_.finished(ops_.context, ep, completion);
    return result;
}

} // namespace dodge::usb27
