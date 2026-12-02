// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeUsbPhy27.h"
#include <stddef.h>

namespace dodge::usb27 {

constexpr uint64_t kDwc3Base = 0x0a600000;
constexpr uint16_t kDwc3IrqSpi = 133;

struct AbiIdentity {
    uint32_t build;
    uint16_t instanceBytes;
    uint16_t slots;
    uint8_t fixtureSha256[32];
};
constexpr uint32_t kBuild24A446 = 0x24a446;
const AbiIdentity *expectedAbi(Role);
bool matchesAbi(Role, const AbiIdentity &);

struct alignas(16) Trb { uint32_t addressLo, addressHi, size, control; };
static_assert(sizeof(Trb) == 16 && alignof(Trb) == 16, "DWC3 TRB layout");
struct SetupPacket { uint8_t type, request; uint16_t value, index, length; };
static_assert(sizeof(SetupPacket) == 8, "USB setup packet layout");
struct Transfer {
    uint64_t iova;
    uint32_t bytes;
};
struct Completion {
    uint64_t token;
    uint32_t actual;
    bool success;
};

enum class Ep0Stage : uint8_t { Setup, Data, Status, Stalled };
enum class Speed : uint8_t { High, Super };

// The work loop serializes callbacks, setup events, completions and role changes.
// activate binds the admitted stack. AppleUSBXHCI owns its command/event rings.
// publish copies a DWC3 TRB into a DMA ring, orders it, then starts the endpoint
// transfer. Failed publish retains caller ownership. cancel/stop must be DMA
// fences and release borrowed mappings only after hardware is quiescent.
struct Dwc3Ops {
    void *context;
    bool (*read)(void *, uint32_t, uint32_t &);
    bool (*write)(void *, uint32_t, uint32_t);
    void (*delayUs)(void *, unsigned);
    bool (*activate)(void *, Role, Speed);
    bool (*stop)(void *, Role);
    bool (*suspend)(void *, Role, bool suspended);
    bool (*cancel)(void *, uint8_t physicalEndpoint);
    bool (*stallEp0)(void *, bool stalled);
    bool (*publish)(void *, uint8_t physicalEndpoint, const Trb &, uint64_t token);
    bool (*validDma)(void *, const Transfer &, bool deviceWrites);
    bool (*configuration)(void *, uint8_t value);
    void (*finished)(void *, uint8_t physicalEndpoint, const Completion &);
};

class Dwc3 {
public:
    Result bind(const Dwc3Ops *, const AbiIdentity *device, const AbiIdentity *host);
    Result setRole(Role, bool superSpeed);
    Result disconnect();
    Result suspend();
    Result resume();
    Result busReset();
    Result armSetup(Transfer, uint64_t &token);
    // setup() takes a completed 8-byte SETUP stage from the xDCI event path.
    Result setup(const uint8_t *, size_t, SetupPacket &);
    Result queueControl(Transfer, uint64_t &token);
    Result stallControl();
    Result queueBulk(uint8_t endpointAddress, Transfer, uint64_t &token);
    Result complete(uint8_t physicalEndpoint, Completion);

    Role role() const { return role_; }
    Ep0Stage ep0Stage() const { return stage_; }
    uint8_t address() const { return address_; }
    uint8_t configuration() const { return config_; }
    bool suspended() const { return suspended_; }

private:
    static constexpr uint8_t kRingDepth = 8;
    struct Entry { uint64_t token; Transfer transfer; uint8_t type; };
    struct Ring { Entry entries[kRingDepth]; uint8_t head, count; };

    Result queue(uint8_t hardwareEp, unsigned trbType, Transfer, uint64_t &);
    void drain(uint8_t ep);
    bool clearEndpoint(uint8_t ep);
    bool update(uint32_t offset, uint32_t mask, uint32_t value);
    bool setAddress(uint8_t);
    bool resetCore();
    bool deviceReady() const { return role_ == Role::Device && !suspended_ && !fault_; }

    Dwc3Ops ops_{};
    Ring rings_[4]{};
    SetupPacket setup_{};
    Role role_ = Role::Drp;
    Ep0Stage stage_ = Ep0Stage::Setup;
    uint64_t serial_ = 0;
    uint8_t address_ = 0, config_ = 0;
    bool deviceAbi_ = false, hostAbi_ = false, suspended_ = false, fault_ = false;
};

} // namespace dodge::usb27
