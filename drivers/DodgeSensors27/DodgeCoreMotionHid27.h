// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeSensorsFusion27.h"

namespace dodge::sensors {

enum class SensorMode : uint8_t { Device, QemuIdle, QemuSynthetic };

struct HidUsage {
    uint16_t page;
    uint16_t usage;
};

constexpr unsigned hidReportBytes = 32;

struct HidReport {
    uint8_t data[hidReportBytes];
};

struct HidEventSink {
    void *context;
    // Publish on the sensor workloop. The native service converts nanoseconds
    // to mach absolute time and maps the sample fields to IOHIDEvent objects.
    bool (*publish)(void *, const SensorSample &, HidUsage, const HidReport &);
};

// Serializes the bridge's report layout, independently of IOHIDEvent's private layout.
class DodgeCoreMotionHid27 {
public:
    DodgeCoreMotionHid27(SensorMode, HidEventSink, DodgeSscQmi27 * = nullptr);
    static HidUsage usage(SensorKind);
    static uint32_t clampInterval(SensorKind, uint32_t microseconds);
    static bool serialize(const SensorSample &, HidReport &);
    bool setReportInterval(SensorKind, uint32_t microseconds, unsigned batchSamples = 1);
    bool setClockAnchor(uint64_t generation, uint64_t ticks, uint64_t hostNanoseconds);
    bool setFlicker(uint32_t milliHz, uint64_t hostNanoseconds);
    bool setCalibration(SensorKind kind, const AxisCalibration &calibration);
    unsigned drain(bool flush = false);
    unsigned tick(uint64_t hostNanoseconds);

private:
    struct Stream {
        uint64_t lastSource = 0;
        uint32_t interval = 0;
        int32_t state = 0;
        bool sent = false;
        bool stateKnown = false;
    };

    bool publish(SensorSample, bool &sent);
    void syncGeneration();

    SensorMode mode_;
    HidEventSink sink_;
    DodgeSscQmi27 *transport_;
    DodgeSensorsFusion27 fusion_;
    Stream streams_[sensorCount]{};
    SensorSample pending_{};
    SensorSample lastColor_{};
    SensorSample pendingFlicker_{};
    uint64_t generation_ = 0;
    uint64_t lastTimestamp_ = 0;
    bool anchored_ = false;
    bool timestampValid_ = false;
    bool hasPending_ = false;
    bool hasColor_ = false;
    bool hasPendingFlicker_ = false;
};

} // namespace dodge::sensors
