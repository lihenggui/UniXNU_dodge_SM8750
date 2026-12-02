// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeSscQmi27.h"

namespace dodge::sensors {

constexpr int32_t fixedOne = 65536;
constexpr uint8_t syntheticFlag = 1;
constexpr uint8_t flickerValidFlag = 2;
constexpr uint64_t colorCorrelationWindowNs = 1000000000;

struct AxisCalibration {
    int8_t portrait[3][3];
    int32_t biasQ16[3];
    uint32_t scaleQ16[3];
};

struct SensorSample {
    SensorKind kind;
    uint8_t accuracy;
    uint8_t count;
    uint8_t flags;
    uint64_t timestampNs;
    // IMU: Q16.16 g/rad/s/uT. ALS: millilux. Color: K, CIE x/y (Q16.16),
    // flicker (mHz). Proximity: near, detection mask, ADC. Pressure: Pa. Hall: closed.
    int32_t values[4];
};

class DodgeSensorsFusion27 {
public:
    DodgeSensorsFusion27();
    bool setCalibration(SensorKind, const AxisCalibration &);
    void setClockAnchor(uint64_t ticks, uint64_t hostNanoseconds);
    void resetClock();
    bool setFlicker(uint32_t milliHz, uint64_t hostNanoseconds);
    bool convert(const RawSample &, SensorSample &) const;

private:
    bool timestamp(const RawSample &, uint64_t &) const;
    bool motion(const RawSample &, SensorSample &) const;
    bool light(const RawSample &, SensorSample &) const;

    AxisCalibration axes_[3];
    uint64_t anchorTicks_ = 0;
    uint64_t anchorNs_ = 0;
    uint64_t flickerTime_ = 0;
    uint32_t flicker_ = 0;
    bool clockValid_ = false;
    bool flickerValid_ = false;
};

} // namespace dodge::sensors
