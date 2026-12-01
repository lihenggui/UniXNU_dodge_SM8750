// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgePowerTypes.h"

namespace dodge::power {

enum class SensorBus : uint8_t { Tsens, Adc, PmicAlarm, Qmi };
enum class ThermalLevel : uint8_t { Normal, Passive, Severe, Hot, Critical };
enum class Cluster : uint8_t { OryonM = 0, OryonL = 1 };
inline constexpr uint8_t ClusterCores[] = {6, 2};
struct ThermalTrip { int32_t milliC, hysteresis; ThermalLevel level; };
struct ThermalZone {
    const char *name;
    SensorBus bus;
    uint8_t selector; // TSENS controller or SPMI SID
    uint16_t channel; // sensor, ADC selector, PMIC peripheral or QMI sensor
    uint8_t cpuMask;  // bit per SCMI cluster
    const ThermalTrip *trips;
    uint8_t tripCount;
};

const ThermalZone *thermalZones(size_t &count);
struct AdcProfile { uint8_t decimation, averaging, settle; bool gen4; };
struct AdcIO {
    void *context;
    // All conversions and status clears run under the SPMI ADC owner's
    // serialization. SID 0 offset 0x9000 is the immediate-conversion SDAM.
    bool (*read)(void *, uint8_t sid, uint16_t address, uint8_t *, size_t);
    bool (*write)(void *, uint8_t sid, uint16_t address, const uint8_t *, size_t);
    void (*delayUs)(void *, uint32_t);
    bool (*profile)(void *, uint16_t channel, AdcProfile &);
    Result (*calibrate)(void *, uint16_t channel, uint16_t raw, int32_t &milliC);
};

class DodgePmk8550Adc {
public:
    explicit DodgePmk8550Adc(AdcIO io) : io_(io) {}
    Result temperature(uint16_t channel, int32_t &milliC);

private:
    bool read(uint8_t offset, uint8_t *data, size_t size);
    bool write(uint8_t offset, const uint8_t *data, size_t size);
    bool writeByte(uint8_t offset, uint8_t value);
    Result waitReady();
    Result clear(bool eoc, bool fault);
    Result status(bool &eoc, bool &fault);
    AdcIO io_;
    bool quarantined_ = false;
};

struct ThermalIO {
    void *context;
    bool (*read32)(void *, uint64_t physicalAddress, uint32_t &);
    // Adapter to the board's DodgePmk8550Adc instance or an existing ADC owner.
    Result (*readAdc)(void *, uint16_t channel, int32_t &milliC);
    Result (*readPmicAlarm)(void *, uint8_t sid, uint16_t peripheral, int32_t &milliC);
    Result (*readQmi)(void *, uint16_t sensor, int32_t &milliC);
};
struct ZoneStatus {
    int32_t milliC;
    uint16_t activeTrips;
    bool valid;
};
struct ThermalSnapshot {
    ThermalLevel cpu[2];
    ThermalLevel global;
    uint32_t missingSensors;
    bool cpuSensorsValid[2];
    bool chargingAllowed;
    bool cutoffRequired;
};

class DodgeThermal {
public:
    explicit DodgeThermal(ThermalIO io) : io_(io) {}
    Result sample(ThermalSnapshot &);
    Result status(size_t zone, ZoneStatus &) const;

private:
    Result read(const ThermalZone &, int32_t &);
    ThermalIO io_;
    ZoneStatus zones_[92]{};
    bool sampled_ = false;
};

// Mapped CPUCP TX shared-memory and mailbox, serialized with all SCMI users.
struct ScmiIO {
    void *context;
    bool (*read32)(void *, uint64_t, uint32_t &);
    bool (*write32)(void *, uint64_t, uint32_t);
    void (*barrier)(void *);
    void (*delayUs)(void *, uint32_t);
};
struct CpuOpp { uint32_t khz, key, latencyUs; };

class DodgeCpuFreq {
public:
    explicit DodgeCpuFreq(ScmiIO io) : io_(io) {}
    Result discover();
    const CpuOpp *opps(Cluster, size_t &count) const;
    // No transition above the requested maximum or the active thermal
    // ceiling. A caller request below the lowest OPP is refused.
    Result apply(Cluster, uint32_t requestedKhz, const ThermalSnapshot &, uint32_t &actualKhz);
    Result enforce(const ThermalSnapshot &);

private:
    static constexpr unsigned MaxOpps = 32;
    struct Table { CpuOpp levels[MaxOpps]; unsigned count; };
    Result call(uint8_t command, const uint32_t *args, unsigned argCount,
                uint32_t *out, unsigned &outCount);
    Result waitFree(unsigned polls);
    Result discoverDomain(unsigned domain, uint32_t version, Table &);
    Result readLevel(unsigned domain, unsigned &index);
    unsigned ceiling(unsigned domain, const ThermalSnapshot &) const;
    Result setLevel(unsigned domain, unsigned index);

    ScmiIO io_;
    uint32_t token_ = 0;
    Table tables_[2]{};
    bool quarantined_ = false, ready_ = false;
};

} // namespace dodge::power
