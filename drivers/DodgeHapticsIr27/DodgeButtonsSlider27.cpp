// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeButtonsSlider27.h"

namespace dodge::hapticsir27 {
namespace {
constexpr unsigned longMs = 800, screenshotWindowMs = 250, rebootStepMs = 600, rebootHoldMs = 8000;
constexpr uint8_t screenshotKeys = Power | VolumeUp;
constexpr uint8_t descriptor[] = {
    // Consumer Control: Power, Volume Increment, Volume Decrement.
    0x05,0x0c,0x09,1,0xa1,1,0x85,2,0x09,0x30,0x09,0xe9,0x09,0xea,
    0x15,0,0x25,1,0x75,1,0x95,3,0x81,2,0x75,5,0x95,1,0x81,3,0xc0,
    // Telephony Ringer on/off switch.
    0x05,0x0b,0x09,1,0xa1,1,0x85,4,0x09,0x2e,0x15,0,0x25,1,
    0x75,1,0x95,1,0x81,2,0x75,7,0x81,3,0xc0
};

uint64_t squaredDistance(HallVector a, HallVector b) {
    int64_t x = int(a.x) - int(b.x), y = int(a.y) - int(b.y), z = int(a.z) - int(b.z);
    return uint64_t(x * x + y * y + z * z);
}
uint64_t square(unsigned a) { return uint64_t(a) * a; }

int16_t signedBigEndian(const uint8_t *p) {
    int value = (int(p[0]) << 8) | p[1];
    return int16_t(value >= 0x8000 ? value - 0x10000 : value);
}
} // namespace

ButtonUpdate Buttons::sample(uint64_t ms, bool valid, uint8_t pon, uint8_t gpio) {
    if (!valid || ms < lastMs_) {
        auto released = held_;
        for (auto &key : keys_) key = {};
        held_ = 0;
        reboot_ = Reboot::Idle;
        lastMs_ = ms;
        return {0, released, 0};
    }
    lastMs_ = ms;
    bool pressed[] = {bool(pon & 0x80), bool(pon & 0x40), !(gpio & 1)};
    uint8_t previous = held_;
    for (unsigned i = 0; i < 3; ++i) {
        auto &key = keys_[i];
        if (key.candidate != pressed[i]) {
            key.candidate = pressed[i];
            key.since = ms;
        } else if (key.held != key.candidate && ms - key.since >= debounceMs) {
            key.held = key.candidate;
            key.heldSince = ms;
            key.longSent = false;
            held_ ^= uint8_t(1u << i);
        }
    }
    ButtonUpdate out{held_, uint8_t(held_ ^ previous), 0};
    updateActions(ms, out);
    return out;
}

void Buttons::updateActions(uint64_t ms, ButtonUpdate &out) {
    if (held_ == screenshotKeys && (out.changed & screenshotKeys) &&
        ms - keys_[0].heldSince <= screenshotWindowMs && ms - keys_[1].heldSince <= screenshotWindowMs)
        out.actions |= Screenshot;

    if (reboot_ != Reboot::PowerHeld && reboot_ != Reboot::Sent && ms - stepMs_ > rebootStepMs)
        reboot_ = Reboot::Idle;

    if (out.changed) {
        Reboot next = Reboot::Idle;
        switch (reboot_) {
        case Reboot::UpHeld:
            if (!held_) next = Reboot::UpReleased;
            break;
        case Reboot::UpReleased:
            if (held_ == VolumeDown) next = Reboot::DownHeld;
            break;
        case Reboot::DownHeld:
            if (!held_) next = Reboot::Armed;
            break;
        case Reboot::Armed:
            if (held_ == Power) next = Reboot::PowerHeld;
            break;
        default:
            break;
        }
        if (next == Reboot::Idle && held_ == VolumeUp && out.changed == VolumeUp)
            next = Reboot::UpHeld;
        reboot_ = next;
        stepMs_ = ms;
    }
    if (reboot_ == Reboot::PowerHeld && ms - stepMs_ >= rebootHoldMs) {
        out.actions |= ForceReboot;
        reboot_ = Reboot::Sent;
    }
    for (unsigned i = 0; i < 3; ++i) {
        auto &key = keys_[i];
        if (key.held && !key.longSent && ms - key.heldSince >= longMs) {
            key.longSent = true;
            if (i || (reboot_ != Reboot::PowerHeld && reboot_ != Reboot::Sent))
                out.actions |= uint8_t(1u << i);
        }
    }
}

int Buttons::poll(const ButtonBus &bus, uint64_t ms, ButtonUpdate &out) {
    uint8_t pon = 0, gpio = 0;
    int rc = bus.readSpmi ? bus.readSpmi(bus.context, ponPpid, 0x10, &pon) : -22;
    if (!rc) rc = bus.readSpmi(bus.context, volumeDownPpid, 0x10, &gpio);
    out = sample(ms, !rc, pon, gpio);
    return rc;
}

const uint8_t *Buttons::hidDescriptor(size_t &size) {
    size = sizeof(descriptor);
    return descriptor;
}

Ak09970Slider::Ak09970Slider(const HallCalibration &cal) : calibration_(cal) {
    if (!cal.radius || cal.radius > 32767 || !cal.hysteresis || cal.hysteresis >= cal.radius) return;
    for (unsigned i = 0; i < 3; ++i) {
        for (unsigned j = 0; j < i; ++j)
            if (squaredDistance(cal.centers[i], cal.centers[j]) <= square(2 * cal.hysteresis)) return;
    }
    calibrated_ = true;
}

int Ak09970Slider::start(const HallBus &bus) {
    if (!calibrated_ || !bus.read || !bus.write) return -22;
    if (running_) return 0;
    uint8_t id[2]{};
    int rc = bus.read(bus.context, address, 0x00, id, sizeof(id));
    if (rc) return rc;
    if (id[0] != 0x48 || id[1] != 0xc1) return -19;
    rc = bus.write(bus.context, address, 0x21, 0x2a);
    running_ = !rc;
    return rc;
}

int Ak09970Slider::stop(const HallBus &bus) {
    if (!bus.write) return -22;
    if (!running_) return 0;
    int rc = bus.write(bus.context, address, 0x21, 0);
    if (!rc) {
        running_ = false;
        position_ = SliderPosition::Unknown;
    }
    return rc;
}

bool Ak09970Slider::decode(const uint8_t *p, size_t size, HallVector &out) {
    if (!p || size != 7 || !(p[0] & 1)) return false;
    out = {signedBigEndian(p + 5), signedBigEndian(p + 3), signedBigEndian(p + 1)};
    return true;
}

int Ak09970Slider::poll(const HallBus &bus, SliderUpdate &out) {
    out = {position_, false, false};
    if (!calibrated_ || !bus.read) return -22;
    if (!running_) return -19;
    uint8_t bytes[7]{};
    int rc = bus.read(bus.context, address, 0x17, bytes, sizeof(bytes));
    if (rc) return rc;
    HallVector v{};
    if (!decode(bytes, sizeof(bytes), v)) return 0;
    out = sample(v);
    return out.changed ? 1 : 0;
}

SliderUpdate Ak09970Slider::sample(HallVector v) {
    SliderUpdate out{position_, false, false};
    if (!calibrated_) return out;
    uint64_t distance[3];
    unsigned nearest = 0;
    for (unsigned i = 0; i < 3; ++i) {
        distance[i] = squaredDistance(v, calibration_.centers[i]);
        if (distance[i] < distance[nearest]) nearest = i;
    }
    auto previous = static_cast<unsigned>(position_);
    if (nearest == previous || distance[nearest] > square(calibration_.radius)) return out;

    if (previous < 3) {
        // Prefer the active center until the challenger wins by the
        // hysteresis margin in Euclidean distance. Compare without sqrt.
        uint64_t delta = distance[previous] - distance[nearest];
        uint64_t margin = square(calibration_.hysteresis);
        if (delta <= margin) return out;
        uint64_t gap = delta - margin;
        // Compare gap^2 with 4 * margin * distance[nearest] without overflow.
        if (gap <= (4 * margin * distance[nearest]) / gap) return out;
    } else {
        for (unsigned i = 0; i < 3; ++i)
            if (i != nearest && distance[i] == distance[nearest]) return out;
    }
    position_ = static_cast<SliderPosition>(nearest);
    SliderUpdate changed{position_, true, false};
    changed.muteChanged = previous >= 3 || changed.muted() != out.muted();
    return changed;
}

} // namespace dodge::hapticsir27
