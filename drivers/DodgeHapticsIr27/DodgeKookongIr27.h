// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace dodge::hapticsir27 {

struct IrPulse { uint32_t us; bool mark; };
struct IrFrame {
    static constexpr unsigned maxPulses = 256;
    IrPulse pulses[maxPulses]{};
    unsigned count = 0;
};

class IrEncoder {
public:
    static constexpr unsigned spiHz = 2000000;
    static constexpr unsigned maxFrameUs = 100000, maxMarkUs = 12000, maxTotalMarkUs = 40000;
    static constexpr unsigned minCarrierHz = 36000, maxCarrierHz = 56000;
    static constexpr unsigned minDutyPercent = 10, maxDutyPercent = 40;
    static constexpr size_t maxBytes = (maxFrameUs * 2 + 8) / 8;
    static bool raw(const uint32_t *markSpaceUs, size_t, IrFrame &);
    static void nec(uint8_t address, uint8_t command, IrFrame &);
    static bool rc5(uint8_t address, uint8_t command, bool toggle, IrFrame &);
    static void rc6(uint8_t address, uint8_t command, bool toggle, IrFrame &);
    // MSB-first SPI, LED on when MOSI is high. Always finishes with MOSI low.
    // Validates the complete frame and capacity before filling the output.
    static int encode(const IrFrame &, unsigned hz, unsigned dutyPercent,
                      uint8_t *out, size_t capacity, size_t &bytes, uint32_t &frameUs);
};

struct KookongOps {
    void *context;
    // Exclusive SE5 lease also votes for QUP1. Failed acquisition leaves no lease.
    int (*claim)(void *, uintptr_t se, uintptr_t wrapper);
    void (*release)(void *);
    int (*power)(void *, const char *rail, unsigned uv, bool enable);
    // Synchronous write. The backend leaves MOSI low on successful completion.
    int (*write)(void *, unsigned mode, unsigned hz, const uint8_t *, size_t);
    // Stop the engine and prove MOSI is low after any failed transaction.
    int (*quiesce)(void *);
    uint64_t (*timeUs)(void *);
};

class KookongIr {
public:
    static constexpr uintptr_t se = 0xa94000, wrapper = 0xac0000;
    static constexpr unsigned railUv = 3056000;
    explicit KookongIr(KookongOps ops) : ops_(ops) {}
    KookongIr(const KookongIr &) = delete;
    KookongIr &operator=(const KookongIr &) = delete;
    // One board-owned transmitter serializes all calls, including cooldown and stop.
    int transmit(const IrFrame &, unsigned carrierHz, unsigned dutyPercent,
                 uint8_t *scratch, size_t capacity);
    int stop();
private:
    KookongOps ops_;
    bool claimed_ = false, powered_ = false, needsQuiesce_ = false, cooldown_ = false;
    uint64_t lastEnd_ = 0;
    unsigned cooldownUs_ = 0;
};

} // namespace dodge::hapticsir27
