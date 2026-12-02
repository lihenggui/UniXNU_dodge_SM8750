// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::bt {

enum class Status { Ok, Unavailable, Invalid, Busy, Io, Timeout, Protocol };
enum class Radio { Wifi, Bluetooth };
enum class Rail { AonRfa075, DigitalWlanAon, Rfa125, Rfa18, Io12, Aon18, Count };
extern const char *const railNames[static_cast<unsigned>(Rail::Count)];

struct RailOps {
    void *context;
    void (*lock)(void *);
    void (*unlock)(void *);
    bool (*vote)(void *, Rail, bool);
};

// Wi-Fi and BT must use the same coordinator. The platform lock must allow
// sleeping regulator calls. A failed vote must leave the previous vote intact.
class SharedRails {
public:
    explicit SharedRails(RailOps ops) : ops_(ops) {}
    SharedRails(const SharedRails &) = delete;
    SharedRails &operator=(const SharedRails &) = delete;
    Status acquire(Radio radio);
    Status release(Radio radio);
    Status retryUnused();

private:
    static constexpr unsigned count = static_cast<unsigned>(Rail::Count);
    bool disableUnused();
    RailOps ops_;
    unsigned wifi_ = 0;
    unsigned bluetooth_ = 0;
    bool enabled_[count]{};
};

struct GeniUart {
    uintptr_t base;
    unsigned cts, rts, tx, rx;
    unsigned irq, rxWakeGpio;
    uint8_t wakeByte;
};

// Captured hsuart0 candidate, with no direct Peach UART phandle.
inline constexpr GeniUart peachUart{0x898000, 24, 25, 26, 27, 461, 27, 0xfd};
inline constexpr unsigned peachEnablePmicPin = 3; // PM8550VE SID 5, active high
inline constexpr unsigned peachSwCtrlTlmmPin = 18; // observe, never drive
inline constexpr unsigned peachWakeMpmLine = 9;
inline constexpr unsigned bootRate = 115200;
enum class Rate : unsigned { M3_2 = 3200000, M4 = 4000000 };
bool baudCode(Rate rate, uint8_t &code);

struct BoardOps {
    void *context;
    bool present;
    bool (*btEnable)(void *, unsigned pmicPin, bool enabled);
    bool (*rfClock)(void *, bool);
    bool (*uart)(void *, const GeniUart &, unsigned rate, bool rtsCts);
    // Hold inbound flow with RTS during the speed change, preserving TX CTS.
    bool (*holdRx)(void *, bool);
    bool (*uartOff)(void *);
    bool (*rxWake)(void *, unsigned tlmmPin, bool armed);
    void (*delayMs)(void *, unsigned);
    // Write drains the entire frame with CTS and a bounded deadline.
    // Read uses an absolute monotonic deadline, shared with nowMs.
    Status (*write)(void *, const uint8_t *, size_t);
    Status (*readByte)(void *, uint64_t deadline, uint8_t &);
    uint64_t (*nowMs)(void *);
};

// Board and HCI operations run on one platform executor.
class Board {
public:
    Board(SharedRails &rails, BoardOps ops) : rails_(rails), ops_(ops) {}
    Board(const Board &) = delete;
    Board &operator=(const Board &) = delete;
    Status start();
    Status stop();
    Status ramp(Rate rate);
    Status armWake(bool armed);
    Status write(const uint8_t *bytes, size_t size);
    Status read(uint64_t deadline, uint8_t &byte);
    uint64_t now() const { return ops_.nowMs(ops_.context); }
    bool present() const { return ops_.present; }

private:
    SharedRails &rails_;
    BoardOps ops_;
    bool held_ = false, clock_ = false, uart_ = false, wake_ = false;
    bool ready_ = false, ramped_ = false, holdingRx_ = false, railCleanup_ = false;
};

} // namespace dodge::bt
