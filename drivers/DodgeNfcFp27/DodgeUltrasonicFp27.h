// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeNfcFp27.h"

struct geni_spi;

namespace dodge::nfcfp27 {

constexpr uint16_t FpResetGpio = 78, FpIrqGpio = 99;
constexpr char FpRegulator[] = "pm_humu_l9";
constexpr uint32_t FpRailUv = 3008000, FpRailLoadUa = 150000;

enum class FpState { Off, Idle, Calibrated, Capturing, FrameReady, Fault };
struct FingerprintIo {
    void *context;
    bool present;
    Result (*rail)(void *, bool enable, uint32_t microvolts, uint32_t loadMicroamps);
    Result (*reset)(void *, uint16_t pin, bool asserted);
    Result (*irqMask)(void *, uint16_t pin, bool masked);
    Result (*irqActive)(void *, uint16_t pin, bool &active); // Applies board polarity.
    Result (*spi)(void *, const uint8_t *command, size_t commandSize, uint8_t *reply, size_t replySize);
    void (*delayUs)(void *, uint32_t);
    uint64_t (*monotonicMs)(void *);
};

// Adapter for the UniXNU QcomGeniSpi FIFO/DMA controller after board-specific
// clock, chip-select and mode setup. recover must idle the engine and release CS.
struct GeniSpiLink {
    geni_spi *controller;
    int (*transfer)(geni_spi *, const uint8_t *, uint8_t *, size_t, int keepCs);
    Result (*recover)(geni_spi *);
    Result exchange(const uint8_t *command, size_t commandSize, uint8_t *reply, size_t replySize) const;
};

// A sensor-specific, independently verified command profile. The FDT does not identify
// SPI chip select, speed, mode, silicon, command bytes, or expected capture dimensions.
struct FpCommand {
    uint8_t bytes[16];
    uint8_t size;
};
struct FpCheckedCommand {
    FpCommand command;
    uint8_t replyBytes;
    uint8_t expected[8], mask[8];
};
struct FpProfile {
    FpCheckedCommand identify, calibrate, arm;
    FpCommand read;
    size_t frameBytes;
    uint32_t railDelayUs, resetDelayUs, captureTimeoutMs;
};

// This interface exposes raw capture to the trusted diagnostic caller. The buffer and
// I/O objects must outlive the driver. Serialize calls and powerOff before disposing.
class UltrasonicFp {
public:
    UltrasonicFp(FingerprintIo io, FpProfile profile, uint8_t *scratch, size_t capacity)
        : io_(io), profile_(profile), scratch_(scratch), capacity_(capacity) {}
    UltrasonicFp(const UltrasonicFp &) = delete;
    UltrasonicFp &operator=(const UltrasonicFp &) = delete;
    Result powerOn();
    Result calibrate();
    Result beginCapture();
    Result onIrq(); // Invoke on the serialized worker after the GPIO interrupt.
    Result service(); // Enforce the capture deadline even when no IRQ arrives.
    Result takeCapture(uint8_t *out, size_t capacity, size_t &actual);
    Result discardCapture();
    Result powerOff();
    FpState state() const { return state_; }

private:
    bool configured() const;
    Result exchange(const FpCheckedCommand &command);
    Result fail(Result reason);
    void wipe();

    FingerprintIo io_;
    FpProfile profile_;
    uint8_t *scratch_;
    size_t capacity_;
    FpState state_{};
    bool ownsPower_{};
    uint64_t started_{};
};

enum class BiometricUse { TouchId, FaceId, DeviceUnlock, ApplePay, BiometricKit };

// The Dodge SPI transport has no SEP-authenticated sensor channel. Every claim
// through this boundary is denied, including claims made after a valid capture.
// No SEP/Apple Pay tokens or OS authentication events can be emitted by the driver.
Result authorizeAppleBiometric(BiometricUse use, const uint8_t *claim, size_t claimSize);

} // namespace dodge::nfcfp27
