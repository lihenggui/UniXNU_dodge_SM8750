// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stdint.h>

// The callback and pin definitions come from the pinned WifiBringup.h and
// PaganiWifiTables.h used by the existing DodgeWifi board integration.
namespace pagani_wifi { struct Hw; struct Pin; }

namespace dodge::wifi27 {

enum class Result { Ok, Invalid, Unavailable, Busy, Fault, Stale, Full, Denied, TimedOut };
enum class BoardState { Off, Ready, Quarantined };
constexpr uint16_t kVendor = 0x17cb, kDevice = 0x110e;
constexpr uint16_t kRootStream = 0x1400, kEndpointStream = 0x1401;
class Transport;

// Resource ownership, pinctrl and DMA fences come from the platform.
// release restores exclusive controller resources and removes this owner's
// votes through the resource manager. It must preserve shared rail votes,
// including the S7I voltage/enable state. All calls run on one work loop.
// Keep the hardware callback table alive through shutdown.
struct BoardOps {
    const pagani_wifi::Hw *hardware;
    bool (*claim)(void *);
    bool (*configureSideband)(void *, const pagani_wifi::Pin &);
    bool (*fenceDma)(void *);
    bool (*release)(void *);
};

class Board {
public:
    Board() = default;
    Board(const Board &) = delete;
    Board &operator=(const Board &) = delete;
    Result start(const BoardOps *, unsigned generation = 2);
    Result pollLink();
    Result shutdown();
    BoardState state() const { return state_; }
    uint32_t pciIdentity() const { return endpoint_; }
    int bringupError() const { return error_; }

private:
    friend class Transport;
    Transport *transport_ = nullptr;
    BoardOps ops_{};
    uint32_t endpoint_ = 0;
    int error_ = 0;
    BoardState state_ = BoardState::Off;
    bool linkAttempted_ = false;
    bool fenced_ = false;
};

} // namespace dodge::wifi27
