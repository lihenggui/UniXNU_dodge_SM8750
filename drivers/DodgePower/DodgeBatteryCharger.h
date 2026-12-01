// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgePowerTypes.h"

#if defined(DODGE_POWER_XNU)
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#endif

namespace dodge::power {

struct GaugeIO {
    void *context;
    // Serialized PMIC GLINK request/response transport. An unsequenced timeout
    // requires draining or resetting the channel before another transaction.
    Result (*transact)(void *, const uint8_t *tx, size_t txSize, uint8_t *rx, size_t &rxSize);
    uint32_t (*linkEpoch)(void *);
    bool dischargePositive;
};
struct BatterySnapshot {
    uint32_t voltageMv, socCenti, cycles, remainingMah, fullMah;
    int32_t currentMa, temperatureCenti;
    bool present, external, charging, full;
};
Result readPm8550Gauge(const GaugeIO &, BatterySnapshot &);

#if defined(DODGE_POWER_XNU)
class DodgePowerSource : public IOPMPowerSource {
    OSDeclareDefaultStructors(DodgePowerSource)
public:
    Result refresh(const GaugeIO &);
};
#endif

enum class WiredMode : uint8_t { Off, UsbPd, Pps, SuperVooc };
struct WiredSource {
    // From the USB/ADSP owner, with a new ID on attachment, link reset or
    // unsolicited contract change. Zero and expired observations are invalid.
    uint64_t session;
    bool attached, sink, fresh, adapterAuthenticated, cableAuthenticated;
    WiredMode mode;
    uint32_t pdo[7], count, rdo;
    uint32_t minMv, maxMv, maxMa, cableMa; // ADSP offer for SuperVOOC
};
struct ChargeTarget { WiredMode mode; uint32_t mv, ma; };
struct WiredStatus {
    uint64_t session;
    ChargeTarget target;
    uint32_t busMv, busMa;
    bool fault, enabled;
};
struct WiredIO {
    void *context;
    Result (*source)(void *, WiredSource &);
    // Program the source and an independent PMIC input-current limit.
    // status() observes the resulting contract and hardware limit.
    Result (*program)(void *, uint64_t session, ChargeTarget);
    Result (*status)(void *, WiredStatus &);
    // Hardware input inhibit, independent of the negotiation transport.
    bool (*inhibit)(void *, bool);
    bool (*inhibited)(void *, bool &);
    bool (*wirelessOff)(void *, bool &);
};
struct ChargeTemperatures {
    bool fresh;
    int32_t batteryMilliC, connectorMilliC;
};

class DodgeWiredCharger {
public:
    explicit DodgeWiredCharger(WiredIO io) : io_(io) {}
    // Run on a common wired/wireless work loop on attach, temperature changes,
    // firmware events, and a periodic watchdog. Programming waits for readback
    // while the charger input stays inhibited.
    Result update(ChargeTarget requested, ChargeTemperatures);
    Result stop();
    ChargeTarget active() const { return active_; }

private:
    Result cutoff(Result);
    bool setInhibit(bool);
    WiredIO io_;
    ChargeTarget active_{};
    uint64_t session_ = 0, faultSession_ = 0;
    bool cutoffUnverified_ = false;
};

inline constexpr uint8_t Nu1669Address = 0x36;
enum class WirelessMode : uint8_t { Off, Rx, Tx };
struct WirelessInputs {
    bool fresh, wiredAttached, wiredOff, rxPresent, rxForeignObject;
    uint32_t socCenti;
    int32_t batteryMilliC, coilMilliC;
};
struct WirelessIO {
    void *context;
    // Register address is sent as high byte then low byte via I2C regmap.
    bool (*read)(void *, uint8_t address, uint16_t reg, uint8_t *, size_t);
    bool (*write)(void *, uint8_t address, uint16_t reg, const uint8_t *, size_t);
    void (*delayUs)(void *, uint32_t);
    uint64_t (*nowMs)(void *);
    Result (*inputs)(void *, WirelessInputs &);
    // Board power path controls (RX enable GPIO and qualified TX boost).
    // Both paths must be physically isolated and verifiable on cutoff.
    bool (*gate)(void *, WirelessMode, bool);
    bool (*gateEnabled)(void *, WirelessMode, bool &);
    // Program and verify hardware OVP/current protection while both gates
    // are off. TX also requires a settled boost supply before I2C access.
    bool (*configureLimits)(void *, WirelessMode, uint32_t maxMv, uint32_t maxMa);
};
struct WirelessStatus {
    WirelessMode mode;
    bool online;
    uint32_t flags;
    uint16_t outputMv, outputMa;
};
struct RxFodProfile {
    // Calibrated board profile for the basic-power mode. Owned by the caller.
    const uint8_t *bytes;
    uint8_t length;
};

class DodgeNu1669 {
public:
    DodgeNu1669(WirelessIO io, RxFodProfile fod) : io_(io), fod_(fod) {}
    Result start(WirelessMode);
    Result poll(WirelessStatus &);
    Result stop();
    // Faults remain latched until the power path is off and the pad removed.
    Result clearFault();
    WirelessMode mode() const { return mode_; }

private:
    bool ready() const;
    bool read(uint16_t reg, uint32_t &value, unsigned count) const;
    bool write(uint16_t reg, uint32_t value, unsigned count) const;
    Result waitMailbox() const;
    Result mailbox(uint8_t offset, const uint8_t *data, uint8_t count) const;
    Result configureRx() const;
    Result checkInputs(WirelessMode) const;
    Result readStatus(WirelessMode, WirelessStatus &) const;
    Result cutoff(Result);
    bool setGate(WirelessMode mode, bool enabled) const;

    WirelessIO io_;
    RxFodProfile fod_;
    WirelessMode mode_ = WirelessMode::Off;
    bool fault_ = false, verifiedOff_ = false, online_ = false;
    bool txPinging_ = false;
    uint64_t txStartedMs_ = 0;
};

} // namespace dodge::power
