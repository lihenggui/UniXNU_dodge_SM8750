// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stdint.h>
#include <stddef.h>

namespace dodge::usb27 {

enum class Result { Ok, Invalid, Unavailable, Busy, Fault, Stale, Full };
enum class Role : uint8_t { Drp, Device, Host };
enum class Orientation : uint8_t { None, Cc1, Cc2 };
enum class DpPin : uint8_t { None = 0, C = 3, D = 4, E = 5 };
enum class PhyBlock : uint8_t { Eusb2, Qmp };
enum class PhyResource : uint8_t { Eusb2Supply, Repeater, Eusb2Clock, QmpSupply, QmpClock, PipeClock };

constexpr uint64_t kEusb2Base = 0x088e3000;
constexpr uint64_t kQmpBase = 0x088e8000;
constexpr uint8_t kRepeaterSid = 7;
constexpr uint16_t kRepeaterBase = 0xfd00;

struct DpRoute {
    Orientation orientation;
    DpPin pin;
    uint8_t lanes;
    bool hpd;
    bool irq;
};

// The platform owns RPMh/GCC/SPMI resources and GLINK command serialization.
// Calls into the PHY and its callbacks run on one serialized work loop.
struct PhyOps {
    void *context;
    bool (*resource)(void *, PhyResource, bool enable);
    bool (*reset)(void *, PhyBlock, bool asserted);
    bool (*read)(void *, PhyBlock, uint16_t offset, uint32_t &);
    bool (*write)(void *, PhyBlock, uint16_t offset, uint32_t);
    void (*delayUs)(void *, unsigned);
    bool (*repeaterRole)(void *, Role);
    bool (*controllerRole)(void *, Role, bool superSpeed);
    bool (*display)(void *, const DpRoute &);
    bool (*ucsiCommand)(void *, uint64_t control, uint64_t token);
};

class Phy {
public:
    Result start(const PhyOps *);
    Result stop();
    // GET_CONNECTOR_STATUS word from connector 1. A confirmed role comes from
    // the partner type, while orientation arrives with the port notification.
    Result connectorStatus(uint32_t status, Orientation);
    Result altMode(Orientation, DpPin, bool hpd, bool irq);
    // Port 0 USBC_PAN notification. The GLINK owner acknowledges delivery
    // and supplies connector attachment status through connectorStatus().
    Result altModeNotification(const uint8_t *, size_t);
    Result requestRole(Role, uint64_t &token);
    Result roleCommandComplete(uint64_t token, bool accepted);
    Result expireRole(uint64_t token);

    Role role() const { return role_; }
    Orientation orientation() const { return route_.orientation; }
    DpRoute route() const { return route_; }
    bool started() const { return started_; }
    bool rolePending() const { return pending_ != 0; }

private:
    bool acquire(PhyResource);
    bool release(PhyResource);
    bool update(PhyBlock, uint16_t, uint32_t mask, uint32_t value);
    bool initEusb2();
    bool setMux(const DpRoute &);
    Result apply(Role, const DpRoute &);

    PhyOps ops_{};
    uint8_t resources_ = 0;
    bool started_ = false;
    bool fault_ = false;
    Role role_ = Role::Drp;
    DpRoute route_{};
    uint64_t serial_ = 0;
    uint64_t pending_ = 0;
    Role requested_ = Role::Drp;
    bool commandAccepted_ = false;
};

} // namespace dodge::usb27
