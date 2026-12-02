// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeCamssCci27.h"

namespace dodge::camera27 {

enum class Thermal { Normal, Warm, Hot, Critical };
enum class FlashMode { Off, Torch, Strobe, Unknown };

struct Spmi {
    void *context;
    bool present;
    Result (*read)(void *, uint8_t sid, uint16_t address, uint8_t &value);
    Result (*write)(void *, uint8_t sid, uint16_t address, uint8_t value);
    Result (*temperature)(void *, Thermal &level);
    uint64_t (*monotonicMs)(void *);
};

struct FlashLimits {
    uint32_t torchUa; // Board-qualified continuous total limit.
    uint32_t strobeUa; // Board-qualified peak total limit.
    uint16_t strobeMs;
    uint8_t warmChannel; // The FDT identifies channels 0 and 1 but omits their color order.
};

struct FlashOutput {
    FlashMode mode;
    uint32_t warmUa, coolUa;
    uint16_t timeoutMs;
};

class Pm8550Flash {
public:
    Pm8550Flash(Spmi bus, FlashLimits limits) : bus_(bus), limits_(limits) {}
    Pm8550Flash(const Pm8550Flash &) = delete;
    Pm8550Flash &operator=(const Pm8550Flash &) = delete;
    Result initialize();
    Result torch(uint32_t totalUa, uint16_t warmPermille);
    Result strobe(uint32_t totalUa, uint16_t warmPermille, uint16_t timeoutMs);
    Result service(); // Call periodically and on thermal notification. Poll before querying output.
    Result emergencyOff(); // Call from a serialized LED fault / thermal shutdown handler.
    Result off();
    Result rearm(); // Requires a fresh Normal thermal sample after shutdown.
    FlashOutput output() const { return output_; }

private:
    Result update(uint8_t offset, uint8_t mask, uint8_t bits, bool verify = false);
    Result thermal(Thermal &level);
    Result program(FlashMode mode, uint32_t totalUa, uint16_t warm, uint16_t timeout, Thermal level);
    Result set(FlashMode mode, uint32_t totalUa, uint16_t warm, uint16_t timeout);
    Result fail(Result reason);

    Spmi bus_;
    FlashLimits limits_;
    bool initialized_{};
    bool latched_{};
    Thermal level_{};
    FlashOutput output_{FlashMode::Unknown, 0, 0, 0};
    uint32_t requestedUa_{};
    uint16_t balance_{};
    uint64_t strobeStart_{};
};

} // namespace dodge::camera27
