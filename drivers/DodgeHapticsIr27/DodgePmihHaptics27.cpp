// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgePmihHaptics27.h"

namespace dodge::hapticsir27 {
namespace {
constexpr unsigned absoluteMaxMv = 5000, boostTimeUs = 40000;
constexpr unsigned serviceMarginUs = 100000;
constexpr uint8_t enable = 0x80;
constexpr unsigned minUnsigned(unsigned a, unsigned b) { return a < b ? a : b; }
} // namespace

bool PmihHaptics::valid() const {
    return ops_.claim && ops_.release && ops_.read && ops_.write && ops_.drivePower &&
        ops_.temperature && limits_.ratedMv && limits_.peakMv >= limits_.ratedMv &&
        limits_.maxMilliCelsius > 0 && limits_.maxMilliCelsius <= 85000;
}

int PmihHaptics::read(uint16_t reg, uint8_t *out, size_t bytes) {
    return ops_.read(ops_.context, sid, reg, out, bytes);
}

int PmihHaptics::set(uint16_t reg, uint8_t value) {
    return ops_.write(ops_.context, sid, reg, &value, 1);
}

int PmihHaptics::update(uint16_t reg, uint8_t mask, uint8_t value) {
    uint8_t current = 0;
    int rc = read(reg, &current, 1);
    return rc ? rc : set(reg, uint8_t((current & ~mask) | (value & mask)));
}

int PmihHaptics::status(uint16_t selector, uint8_t (&data)[2]) {
    int rc = set(cfg + 0x71, uint8_t(selector >> 8));
    if (!rc) rc = set(cfg + 0x70, uint8_t(selector));
    return rc ? rc : read(cfg + 0x09, data, sizeof(data));
}

int PmihHaptics::checkTemperature() {
    int milliCelsius = 0;
    int rc = ops_.temperature(ops_.context, &milliCelsius);
    if (rc) return rc;
    return (milliCelsius < -40000 || milliCelsius >= limits_.maxMilliCelsius) ? -75 : 0;
}

int PmihHaptics::fill(size_t available) {
    size_t count = total_ - written_;
    if (count > available) count = available;
    uint8_t ready = 0;
    int rc = read(pattern + 0x08, &ready, 1);
    if (rc) return rc;
    if (!(ready & 1)) return -16;
    while (count) {
        size_t chunk = count >= 4 ? 4 : 1;
        uint16_t address = pattern + (chunk == 4 ? 0x20 : 0x2c);
        rc = ops_.write(ops_.context, sid, address, samples_ + written_, chunk);
        if (rc) return rc;
        written_ += chunk;
        count -= chunk;
    }
    return 0;
}

int PmihHaptics::prepare(unsigned mv, bool overdrive) {
    uint8_t rev[2]{}, active = 0, hw = 0, mmap = 0;
    int rc = read(cfg, rev, sizeof(rev));
    if (!rc && rev[1] != 5) rc = -19;
    if (!rc) rc = read(pattern, rev, sizeof(rev));
    if (!rc && rev[1] != 5) rc = -19;
    if (!rc) rc = read(cfg + 0x4c, &active, 1);
    if (!rc && (active & enable)) rc = -16;
    if (!rc) rc = read(cfg + 0x46, &active, 1);
    if (!rc && (active & enable)) rc = -16;
    if (!rc) rc = read(cfg + 0x0d, &hw, 1);
    if (!rc) rc = read(pattern + 0xa0, &mmap, 1);
    if (!rc) rc = checkTemperature();
    if (rc) return rc;
    capacity_ = mmap & 0x80 ? unsigned(mmap & 0x7f) * 64 : 8912;
    if (!capacity_) return -71;

    unsigned step = hw & 2 ? 50 : 32;
    unsigned rated = minUnsigned(limits_.ratedMv, absoluteMaxMv);
    unsigned peak = minUnsigned(minUnsigned(limits_.peakMv, absoluteMaxMv), rated + rated / 5);
    ratedCode_ = rated / step;
    appliedMv_ = (minUnsigned(mv, overdrive ? peak : rated) / step) * step;
    if (!appliedMv_ || !ratedCode_) return -22;

    rc = ops_.drivePower(ops_.context, true);
    if (rc) return rc;
    power_ = true;
    // Latch before an ambiguous write so the cleanup attempts standby.
    module_ = true;
    rc = update(cfg + 0x46, enable, enable);
    if (!rc) rc = set(cfg + 0x48, uint8_t(appliedMv_ / step));
    if (!rc) rc = update(cfg + 0x4a, 1u << 2, 0); // Disable hold after FIFO drains.
    unsigned ticks = nominalPeriodUs / 5;
    uint8_t period[] = {uint8_t(ticks >> 8), uint8_t(ticks)};
    if (!rc) rc = ops_.write(ops_.context, sid, cfg + 0x5c, period, sizeof(period));
    if (!rc) rc = update(cfg + 0x63, 0xff, enable | (12 << 2) | 1);
    if (!rc) rc = update(pattern + 0x24, 0x0f, 3); // T_LRA_DIV_8
    if (!rc) rc = set(pattern + 0x2d, 1); // Flush FIFO memory.
    if (!rc) rc = set(pattern + 0x2d, 0);
    if (!rc) rc = fill(capacity_);
    if (rc) return rc;
    drive_ = true;
    return set(cfg + 0x4c, enable); // FIFO pattern source zero.
}

int PmihHaptics::play(const int8_t *samples, size_t count, unsigned mv, bool overdrive, uint64_t nowUs) {
    if (!valid() || !samples || !count || count > maxSamples || !mv) return -22;
    if (claimed_) return -16;
    int rc = ops_.claim(ops_.context);
    if (rc) return rc;
    claimed_ = true;
    written_ = 0;
    total_ = count;
    resonanceTicks_ = 0;
    for (size_t i = 0; i < count; ++i) samples_[i] = uint8_t(samples[i] == -128 ? -127 : samples[i]);
    // The FIFO itself bounds peak duration even when service is delayed.
    bool shortEffect = count * nominalPeriodUs * 5 <= boostTimeUs * 32;
    rc = prepare(mv, overdrive && shortEffect);
    if (rc) return abort(rc);
    startedUs_ = lastUs_ = nowUs;
    playing_ = true;
    return 0;
}

int PmihHaptics::service(uint64_t nowUs) {
    if (!playing_) return claimed_ ? stop() : 0;
    if (nowUs < lastUs_ ||
        nowUs - startedUs_ > (total_ * nominalPeriodUs * 5 / 32) + serviceMarginUs)
        return abort(-110);
    lastUs_ = nowUs;

    int rc = checkTemperature();
    uint8_t data[2]{};
    if (!rc) rc = read(cfg + 0x0c, data, 1);
    if (!rc && (data[0] & 7)) rc = -5;
    if (!rc) rc = read(cfg + 0x4c, data, 1);
    if (!rc && ((data[0] & 0x07) || !(data[0] & enable))) rc = -16;
    if (rc) return abort(rc);

    uint8_t hw = 0;
    rc = read(cfg + 0x0d, &hw, 1);
    if (rc) return abort(rc);
    unsigned step = hw & 2 ? 50 : 32;
    if (appliedMv_ > ratedCode_ * step && nowUs - startedUs_ >= boostTimeUs) {
        rc = set(cfg + 0x48, uint8_t(ratedCode_));
        if (rc) return abort(rc);
        appliedMv_ = ratedCode_ * step;
    }

    rc = status(0x8005, data);
    if (rc) return abort(rc);
    size_t queued = (size_t(data[0] & 0x1f) << 8) | data[1];
    if (queued > capacity_) return abort(-71);
    if (!queued || (data[0] & 0x40)) return abort(written_ == total_ ? 0 : -32);
    if (written_ < total_ && !(data[0] & 0x20) && queued < capacity_) {
        rc = fill(capacity_ - queued);
        if (rc) return abort(rc);
    }
    rc = status(3, data); // Last good closed-loop resonance measurement.
    if (rc) return abort(rc);
    unsigned ticks = (unsigned(data[0] & 0x1f) << 8) | data[1];
    if (ticks) resonanceTicks_ = ticks;
    return 1;
}

int PmihHaptics::abort(int result) {
    int rc = stop();
    return rc ? rc : result;
}

int PmihHaptics::stop() {
    if (!claimed_) return 0;
    playing_ = false;
    int result = 0;
    if (drive_) {
        int rc = set(cfg + 0x4c, 0);
        if (!rc) drive_ = false;
        else result = rc;
    }
    if (module_) {
        int rc = update(cfg + 0x46, enable, 0);
        if (!rc) module_ = false;
        else if (!result) result = rc;
    }
    if (power_) {
        int rc = ops_.drivePower(ops_.context, false);
        if (!rc) power_ = false;
        else if (!result) result = rc;
    }
    if (!result) {
        appliedMv_ = 0;
        claimed_ = false;
        ops_.release(ops_.context);
    }
    return result;
}

} // namespace dodge::hapticsir27
