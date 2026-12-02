// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace dodge::hapticsir27 {

struct PmihOps {
    void *context;
    // Serializes the SPMI and SoundWire drive owners. A failed claim acquires nothing.
    int (*claim)(void *);
    void (*release)(void *);
    int (*read)(void *, uint8_t sid, uint16_t address, uint8_t *, size_t);
    int (*write)(void *, uint8_t sid, uint16_t address, const uint8_t *, size_t);
    // Board-specific HBOOST/external supply sequencing. A failed disable is retryable.
    int (*drivePower)(void *, bool);
    int (*temperature)(void *, int *milliCelsius);
};

struct HapticLimits {
    // Board or actuator qualification provides these limits before playback.
    unsigned ratedMv, peakMv;
    int maxMilliCelsius;
};

class PmihHaptics {
public:
    static constexpr uint8_t sid = 7;
    static constexpr uint16_t cfg = 0xf000, pattern = 0xf100, boost = 0xf200;
    static constexpr unsigned nominalPeriodUs = 7692;
    static constexpr size_t maxSamples = 512;
    PmihHaptics(PmihOps ops, HapticLimits limits) : ops_(ops), limits_(limits) {}
    PmihHaptics(const PmihHaptics &) = delete;
    PmihHaptics &operator=(const PmihHaptics &) = delete;
    // Invoke on a single work-loop gate. Samples are copied before return.
    // FIFO samples are signed 8-bit, at 8 samples per tracked LRA period.
    int play(const int8_t *, size_t, unsigned requestedMv, bool overdrive, uint64_t nowUs);
    // Schedule while playing. 1: active, 0: idle, negative: aborted/error.
    int service(uint64_t nowUs);
    int stop();
    unsigned appliedMv() const { return appliedMv_; }
    unsigned resonanceTicks() const { return resonanceTicks_; }
private:
    PmihOps ops_;
    HapticLimits limits_;
    uint8_t samples_[maxSamples]{};
    size_t total_ = 0, written_ = 0, capacity_ = 0;
    uint64_t startedUs_ = 0, lastUs_ = 0;
    unsigned appliedMv_ = 0, ratedCode_ = 0, resonanceTicks_ = 0;
    bool claimed_ = false, module_ = false, power_ = false, drive_ = false, playing_ = false;
    bool valid() const;
    int set(uint16_t, uint8_t);
    int update(uint16_t, uint8_t mask, uint8_t value);
    int read(uint16_t, uint8_t *, size_t);
    int status(uint16_t, uint8_t (&)[2]);
    int checkTemperature();
    int fill(size_t available);
    int prepare(unsigned mv, bool overdrive);
    int abort(int result);
};

} // namespace dodge::hapticsir27
