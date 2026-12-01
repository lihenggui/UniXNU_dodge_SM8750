#pragma once

#include "Sm8750Io.h"

namespace dodge::sm8750 {

enum class Pull : uint8_t { none, down, keeper, up };
enum class GpioIrq : uint8_t { low, high, falling, rising, both };

class Tlmm {
public:
    static constexpr unsigned GpioCount = 215; // Regular GPIOs. The next group is dedicated UFS_RESET.
    static constexpr uint32_t GpioBase = 0x100000, GpioStride = 0x1000;

    explicit Tlmm(Mmio regs) : regs_(regs) {}
    // mux is the pin-specific APPS function selector. Output applies to GPIO mode.
    Status configure(unsigned pin, unsigned mux, Pull pull, unsigned driveMa, bool output, bool high);
    Status read(unsigned pin, bool &high);
    Status write(unsigned pin, bool high);
    Status configureIrq(unsigned pin, GpioIrq trigger, bool enable);
    Status irqPending(unsigned pin, bool &pending);
    Status acknowledgeIrq(unsigned pin);

private:
    bool pinOffset(unsigned pin, uint32_t &offset) const;
    Mmio regs_;
    TryLock lock_;
};

class Spmi {
public:
    // Both buses share one arbiter. Bus 1 is disabled in the captured tree
    // and may be omitted by passing an empty config1 window.
    Spmi(Mmio core, Mmio config0, Mmio config1, Mmio observer, Mmio channels)
        : core_(core), config_{config0, config1}, observer_(observer), channels_(channels) {}
    Status read(unsigned bus, unsigned sid, uint16_t address, uint8_t *data, size_t bytes, unsigned polls);
    Status write(unsigned bus, unsigned sid, uint16_t address, const uint8_t *data, size_t bytes, unsigned polls);
    // Default expects a Unix counter. Pass a verified firmware offset for a
    // different epoch. Output is published only for a plausible running clock.
    Status readRtc(uint64_t &unixSeconds, unsigned polls, int64_t epochOffset = 0);

private:
    Status transfer(unsigned bus, unsigned sid, uint16_t address, uint8_t *out,
                    const uint8_t *in, size_t bytes, unsigned polls);
    Mmio core_, config_[2], observer_, channels_;
    TryLock lock_;
    const Mmio *inFlight_ = nullptr;
    uint32_t inFlightStatus_ = 0;
};

} // namespace dodge::sm8750
