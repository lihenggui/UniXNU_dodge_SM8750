// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeSensorsFusion27.h"

namespace dodge::sensors {
namespace {

constexpr AxisCalibration identity{{{1, 0, 0}, {0, 1, 0}, {0, 0, 1}},
                                   {0, 0, 0}, {fixedOne, fixedOne, fixedOne}};
constexpr AxisCalibration appleGravity{{{-1, 0, 0}, {0, -1, 0}, {0, 0, -1}},
                                       {0, 0, 0}, {fixedOne, fixedOne, fixedOne}};
constexpr uint64_t nsPerSecond = 1000000000;
constexpr uint32_t proximityNearMask = 0x0440;

int32_t saturate(int64_t value)
{
    if (value < INT32_MIN)
        return INT32_MIN;
    if (value > INT32_MAX)
        return INT32_MAX;
    return int32_t(value);
}

bool binary32(uint32_t bits, uint32_t scale, int64_t &result, unsigned scaleShift = 0)
{
    const unsigned rawExponent = (bits >> 23) & 255;
    const bool negative = bits >> 31;
    if (rawExponent == 255)
        return false;
    if (!rawExponent) {
        result = 0;
        return true;
    }
    const uint64_t product = uint64_t((bits & 0x7fffff) | 0x800000) * scale;
    const int shift = int(rawExponent) - 150 - int(scaleShift);
    uint64_t scaled = 0;
    if (shift >= 0)
        scaled = shift >= 32 || product > (uint64_t(INT32_MAX) >> shift) ? INT32_MAX : product << shift;
    else if (shift > -63)
        scaled = (product + (uint64_t(1) << (-shift - 1))) >> -shift;
    if (scaled > INT32_MAX)
        scaled = INT32_MAX;
    result = negative ? -int64_t(scaled) : int64_t(scaled);
    return true;
}

bool nonnegative(uint32_t bits, uint32_t scale, int32_t minimum, int32_t maximum, int32_t &out)
{
    int64_t value;
    if (((bits >> 31) && (bits & 0x7fffffff)) || !binary32(bits, scale, value) ||
        value < minimum || value > maximum)
        return false;
    out = int32_t(value);
    return true;
}

bool ticksToNs(uint64_t ticks, uint64_t &ns)
{
    const uint64_t seconds = ticks / qtimerHz;
    const uint64_t part = ticks % qtimerHz * nsPerSecond / qtimerHz;
    if (seconds > (UINT64_MAX - part) / nsPerSecond)
        return false;
    ns = seconds * nsPerSecond + part;
    return true;
}

} // namespace

DodgeSensorsFusion27::DodgeSensorsFusion27() : axes_{appleGravity, identity, identity} {}

bool DodgeSensorsFusion27::setCalibration(SensorKind kind, const AxisCalibration &calibration)
{
    const auto i = unsigned(kind);
    if (i >= 3)
        return false;
    unsigned columns = 0;
    for (unsigned row = 0; row < 3; ++row) {
        if (!calibration.scaleQ16[row] || calibration.scaleQ16[row] > 4 * fixedOne)
            return false;
        unsigned rowMask = 0;
        for (unsigned col = 0; col < 3; ++col) {
            const int value = calibration.portrait[row][col];
            if (value < -1 || value > 1)
                return false;
            if (value)
                rowMask |= 1u << col;
        }
        if (!rowMask || (rowMask & (rowMask - 1)) || (rowMask & columns))
            return false;
        columns |= rowMask;
    }
    axes_[i] = calibration;
    return true;
}

void DodgeSensorsFusion27::setClockAnchor(uint64_t ticks, uint64_t ns)
{
    anchorTicks_ = ticks;
    anchorNs_ = ns;
    clockValid_ = true;
}

void DodgeSensorsFusion27::resetClock()
{
    clockValid_ = false;
    flickerValid_ = false;
}

bool DodgeSensorsFusion27::setFlicker(uint32_t milliHz, uint64_t hostNanoseconds)
{
    if (milliHz > 20000000 || (flickerValid_ && hostNanoseconds < flickerTime_))
        return false;
    flicker_ = milliHz;
    flickerTime_ = hostNanoseconds;
    flickerValid_ = true;
    return true;
}

bool DodgeSensorsFusion27::timestamp(const RawSample &sample, uint64_t &ns) const
{
    if (sample.hostClock) {
        ns = sample.timestamp;
        return true;
    }
    if (!clockValid_)
        return false;
    const bool earlier = sample.timestamp < anchorTicks_;
    const auto deltaTicks = earlier ? anchorTicks_ - sample.timestamp : sample.timestamp - anchorTicks_;
    uint64_t deltaNs;
    if (!ticksToNs(deltaTicks, deltaNs) ||
        (earlier ? deltaNs > anchorNs_ : deltaNs > UINT64_MAX - anchorNs_))
        return false;
    ns = earlier ? anchorNs_ - deltaNs : anchorNs_ + deltaNs;
    return true;
}

bool DodgeSensorsFusion27::motion(const RawSample &in, SensorSample &out) const
{
    if (in.count < 3)
        return false;
    const bool accel = in.kind == SensorKind::Accel;
    const auto &cal = axes_[unsigned(in.kind)];
    int64_t calibrated[3]{};
    for (unsigned i = 0; i < 3; ++i) {
        int64_t value;
        // Multiply by (65536 / 9.80665) for acceleration, or 65536 for gyro/mag.
        if (!binary32(in.data[i], accel ? 109491193 : fixedOne, value, accel ? 14 : 0))
            return false;
        calibrated[i] = (value - cal.biasQ16[i]) * cal.scaleQ16[i] / fixedOne;
    }
    for (unsigned row = 0; row < 3; ++row) {
        int64_t value = 0;
        for (unsigned col = 0; col < 3; ++col)
            value += cal.portrait[row][col] * calibrated[col];
        out.values[row] = saturate(value);
    }
    out.count = 3;
    return true;
}

bool DodgeSensorsFusion27::light(const RawSample &in, SensorSample &out) const
{
    if (in.kind == SensorKind::Als) {
        out.count = 1;
        return nonnegative(in.data[0], 1000, 0, 1000000000, out.values[0]);
    }
    if (in.count < 7 || !nonnegative(in.data[1], 1, 1000, 50000, out.values[0]) ||
        !nonnegative(in.data[2], fixedOne, 0, fixedOne, out.values[1]) ||
        !nonnegative(in.data[3], fixedOne, 0, fixedOne, out.values[2]) ||
        out.values[1] + out.values[2] > fixedOne)
        return false;
    out.count = 4;
    if (flickerValid_ && flickerTime_ <= out.timestampNs &&
        out.timestampNs - flickerTime_ <= colorCorrelationWindowNs) {
        out.values[3] = int32_t(flicker_);
        out.flags |= flickerValidFlag;
    }
    return true;
}

bool DodgeSensorsFusion27::convert(const RawSample &in, SensorSample &out) const
{
    if (!in.count || in.count > 8 || !in.accuracy || in.accuracy > 3)
        return false;
    SensorSample sample{in.kind, in.accuracy, 0, 0, 0, {}};
    if (!timestamp(in, sample.timestampNs))
        return false;
    switch (in.kind) {
    case SensorKind::Accel:
    case SensorKind::Gyro:
    case SensorKind::Mag:
        if (!motion(in, sample))
            return false;
        break;
    case SensorKind::Als:
    case SensorKind::ColorFlicker:
        if (!light(in, sample))
            return false;
        break;
    case SensorKind::Proximity:
    case SensorKind::Hall:
        if (in.data[0] > 1)
            return false;
        sample.values[0] = int32_t(in.data[0]);
        sample.count = 1;
        if (in.kind == SensorKind::Proximity) {
            sample.values[1] = in.data[0] ? proximityNearMask : 0;
            sample.values[2] = saturate(in.auxiliary);
            sample.count = 3;
        }
        break;
    case SensorKind::Barometer:
        if (!nonnegative(in.data[0], 100, 1, 200000, sample.values[0]))
            return false;
        sample.count = 1;
        break;
    default:
        return false;
    }
    out = sample;
    return true;
}

} // namespace dodge::sensors
