// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgePowerTypes.h"

namespace dodge::power {

// Only the kernel's board resource owner supplies this immutable map and transport.
// RPMh read must observe the applied resource state through hardware (for example
// VRM readback), rather than return an ACK, a queued sleep vote, or a local cache.
enum class PowerBus : uint8_t { Mmio, Spmi, Rpmh };
struct PowerRegister { PowerBus bus; uint32_t address; };
struct PmgrIO {
    void *context;
    bool (*read)(void *, PowerRegister, uint32_t &);
    // Masked update under the transport owner's lock, including reserved-bit handling.
    bool (*update)(void *, PowerRegister, uint32_t mask, uint32_t value);
    void (*delayUs)(void *, uint32_t);
};
enum class PowerState : uint8_t { Off = 0, ClockGated = 4, Active = 15 };
inline constexpr uint32_t PmgrTarget = 0x0f, PmgrActual = 0xf0;
inline constexpr uint32_t PmgrWasPowerGated = 1u << 8, PmgrWasClockGated = 1u << 9;

struct StateEncoding { uint32_t off, clockGated, active; };
struct PowerStep {
    PowerRegister request, status;
    uint32_t requestMask, statusMask;
    StateEncoding commands, observations;
};

enum class SecurityQuery : uint8_t { SecureBoot, DebugLocked };
enum class SecurityState : uint8_t { Unknown, Deasserted, Asserted };
struct SecurityField {
    uint32_t mask, asserted, deasserted;
};
struct SecurityIO {
    void *context;
    // Two independent observations through the platform's verified security
    // authority and its hardware latch. These cannot be PMGR votes or DT flags.
    bool (*readAuthority)(void *, SecurityQuery, uint32_t &);
    bool (*readLatch)(void *, SecurityQuery, uint32_t &);
    SecurityField authority[2], latch[2];
};

class DodgePmgrSecurity {
public:
    // Steps are in bring-up order. Teardown uses the inverse order. For a
    // protected shared rail (such as UFS S7I), use only read-only observation.
    DodgePmgrSecurity(PmgrIO io, const PowerStep *steps, size_t count, bool clockGating,
                      SecurityIO security, bool readOnly = false)
        : io_(io), steps_(steps), count_(count), clockGating_(clockGating),
          readOnly_(readOnly), security_(security) {}

    // Serialized by the domain owner. Failed reads leave the output untouched.
    Result readRegister(uint32_t &value);
    // Handles state target and W1C history fields. Reset, autonomous state and
    // other controls require a separately qualified hardware implementation.
    Result writeRegister(uint32_t value);
    Result query(SecurityQuery selector, SecurityState &state) const;

private:
    static constexpr size_t MaxSteps = 8;
    bool valid() const;
    Result observe(PowerState &state);
    Result transition(PowerState before, PowerState target);
    Result poll(const PowerStep &, PowerState) const;

    PmgrIO io_;
    const PowerStep *steps_;
    size_t count_;
    bool clockGating_;
    bool readOnly_;
    SecurityIO security_;
    bool initialized_ = false;
    PowerState target_ = PowerState::Off;
    PowerState lastActual_ = PowerState::Off;
    uint32_t history_ = 0;
};

} // namespace dodge::power
