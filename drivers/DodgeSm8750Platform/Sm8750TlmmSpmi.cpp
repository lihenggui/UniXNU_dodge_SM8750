#include "Sm8750TlmmSpmi.h"
#include "Sm8750BoardMap.h"

namespace dodge::sm8750 {

namespace {
constexpr uint32_t GpioMuxMask = 0x3c, GpioOutputEnable = 1u << 9;
constexpr uint32_t EgpioPresent = 1u << 11, EgpioApps = 1u << 12;
constexpr uint32_t PinIo = 4, IntrConfig = 8, IntrStatus = 12;
constexpr uint32_t IntrEnable = 1, IntrPolarity = 2, IntrRawEnable = 1u << 4;
constexpr uint32_t IntrDetection = 3u << 2, IntrTarget = 7u << 8, IntrApps = 3u << 8;

bool appsGpio(uint32_t control) {
    return !(control & GpioMuxMask) && (!(control & EgpioPresent) || (control & EgpioApps));
}
}

bool Tlmm::pinOffset(unsigned pin, uint32_t &offset) const {
    if (pin >= GpioCount) return false;
    offset = GpioBase + pin * GpioStride;
    return fits(offset, 16, board::Tlmm.bytes) && regs_.has(offset, 16);
}

Status Tlmm::configure(unsigned pin, unsigned mux, Pull pull, unsigned drive,
                       bool output, bool high) {
    uint32_t offset;
    if (!pinOffset(pin, offset) || mux > 10 || (mux && output) || unsigned(pull) > 3 ||
        drive < 2 || drive > 16 || (drive & 1)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (mux || output) regs_.update(offset + IntrConfig, IntrEnable, 0);
    if (output) {
        regs_.update(offset + PinIo, 2, high ? 2 : 0);
        deviceBarrier();
    }
    const uint32_t old = regs_.get(offset);
    const uint32_t claim = (old & EgpioPresent) ? EgpioApps : 0;
    const uint32_t mask = GpioMuxMask | GpioOutputEnable | 0x1c3 | claim;
    const uint32_t value = (mux << 2) | ((drive / 2 - 1) << 6) | unsigned(pull) |
                           (output ? GpioOutputEnable : 0) | claim;
    regs_.put(offset, (old & ~mask) | value);
    return (regs_.get(offset) & mask) == value ? Status::ok : Status::ioError;
}

Status Tlmm::read(unsigned pin, bool &high) {
    uint32_t offset;
    if (!pinOffset(pin, offset)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (!appsGpio(regs_.get(offset))) return Status::denied;
    high = (regs_.get(offset + PinIo) & 1) != 0;
    return Status::ok;
}

Status Tlmm::write(unsigned pin, bool high) {
    uint32_t offset;
    if (!pinOffset(pin, offset)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    const auto control = regs_.get(offset);
    if (!appsGpio(control) || !(control & GpioOutputEnable)) return Status::denied;
    regs_.update(offset + PinIo, 2, high ? 2 : 0);
    return ((regs_.get(offset + PinIo) & 2) != 0) == high ? Status::ok : Status::ioError;
}

Status Tlmm::configureIrq(unsigned pin, GpioIrq trigger, bool enable) {
    uint32_t offset;
    if (!pinOffset(pin, offset) || trigger > GpioIrq::both) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    const auto control = regs_.get(offset);
    if (!appsGpio(control) || (control & GpioOutputEnable)) return Status::denied;
    // Level, positive edge, negative edge, both edges.
    constexpr uint8_t modes[] = {0, IntrPolarity, (2u << 2) | IntrPolarity,
                                 (1u << 2) | IntrPolarity, (3u << 2) | IntrPolarity};
    const auto irq = offset + IntrConfig;
    regs_.update(irq, IntrEnable, 0);
    regs_.update(irq, IntrDetection | IntrPolarity | IntrRawEnable | IntrTarget,
                 modes[unsigned(trigger)] | IntrApps | (enable ? IntrRawEnable : 0));
    regs_.put(offset + IntrStatus, 0); // TLMM's write-low acknowledgement
    if (enable) regs_.update(irq, IntrEnable, IntrEnable);
    const uint32_t expected = modes[unsigned(trigger)] | IntrApps | (enable ? IntrRawEnable | IntrEnable : 0);
    constexpr uint32_t fields = IntrDetection | IntrPolarity | IntrRawEnable | IntrTarget | IntrEnable;
    return (regs_.get(irq) & fields) == expected ? Status::ok : Status::ioError;
}

Status Tlmm::irqPending(unsigned pin, bool &pending) {
    uint32_t offset;
    if (!pinOffset(pin, offset)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    pending = (regs_.get(offset + IntrStatus) & 1) != 0;
    return Status::ok;
}

Status Tlmm::acknowledgeIrq(unsigned pin) {
    uint32_t offset;
    if (!pinOffset(pin, offset)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    regs_.put(offset + IntrStatus, 0);
    return Status::ok;
}

Status Spmi::transfer(unsigned bus, unsigned sid, uint16_t address, uint8_t *out,
                      const uint8_t *in, size_t bytes, unsigned polls) {
    constexpr uint32_t Map = 0x2000, Done = 1, Errors = 0x0e;
    const unsigned reg = address & 0xff;
    if (bus > 1 || sid > 15 || !bytes || bytes > 8 || reg + bytes > 0x100 ||
        !polls || polls > MaxPolls || (!in && !out) || !core_.has(0, 12)) return Status::invalid;
    if (inFlight_) {
        const auto previous = inFlight_->get(inFlightStatus_);
        if (previous == UINT32_MAX || !(previous & Done)) return Status::busy;
        inFlight_ = nullptr;
    }
    if ((core_.get(0) >> 28) != 7) return Status::unsupported;
    const unsigned first = bus ? core_.get(4) & 0x7ff : 0;
    const unsigned count = core_.get(4 + bus * 4) & 0x7ff;
    if (!count || first + count > 1024) return Status::unsupported;
    if (!config_[bus].has(0, count * 4) || !core_.has(Map + first * 4, count * 4))
        return Status::invalid;

    const unsigned ppid = (sid << 8) | (address >> 8);
    unsigned apid = 1024;
    bool owned = false;
    for (unsigned i = 0; i < count; ++i) {
        const auto map = core_.get(Map + (first + i) * 4);
        if (!map || ((map >> 8) & 0xfff) != ppid) continue;
        apid = first + i;
        owned = (config_[bus].get(i * 4) & 7) == 0;
        if (owned) break;
    }
    if (apid == 1024) return Status::missing;
    if (in && !owned) return Status::denied;
    const auto &io = in ? channels_ : observer_;
    const uint32_t base = apid * (in ? 0x1000 : 0x20);
    if (!io.has(base, 0x20) || !io.delay) return Status::invalid;
    if (in) {
        uint32_t words[2]{};
        for (size_t i = 0; i < bytes; ++i) words[i / 4] |= uint32_t(in[i]) << (8 * (i % 4));
        io.put(base + 0x10, words[0]);
        if (bytes > 4) io.put(base + 0x14, words[1]);
        deviceBarrier();
    }
    io.put(base, (in ? 0u : 1u << 27) | (reg << 4) | uint32_t(bytes - 1));
    deviceBarrier();
    for (unsigned i = 0; i < polls; ++i) {
        const auto status = io.get(base + 8);
        if (status == UINT32_MAX) {
            inFlight_ = &io;
            inFlightStatus_ = base + 8;
            return Status::ioError;
        }
        if (status & Done) {
            if (status & Errors) return (status & 4) ? Status::denied : Status::ioError;
            if (out) {
                const uint32_t words[] = {io.get(base + 0x18), bytes > 4 ? io.get(base + 0x1c) : 0};
                for (size_t j = 0; j < bytes; ++j) out[j] = uint8_t(words[j / 4] >> (8 * (j % 4)));
            }
            return Status::ok;
        }
        io.wait();
    }
    inFlight_ = &io;
    inFlightStatus_ = base + 8;
    return Status::timeout;
}

Status Spmi::read(unsigned bus, unsigned sid, uint16_t address, uint8_t *data,
                  size_t bytes, unsigned polls) {
    Hold hold(lock_);
    return hold ? transfer(bus, sid, address, data, nullptr, bytes, polls) : Status::busy;
}

Status Spmi::write(unsigned bus, unsigned sid, uint16_t address, const uint8_t *data,
                   size_t bytes, unsigned polls) {
    Hold hold(lock_);
    return hold ? transfer(bus, sid, address, nullptr, data, bytes, polls) : Status::busy;
}

Status Spmi::readRtc(uint64_t &unixSeconds, unsigned polls, int64_t epochOffset) {
    Hold hold(lock_);
    if (!hold) return Status::busy;
    const auto read = [&](uint16_t reg, uint8_t *out, size_t bytes) {
        return transfer(0, board::Pmk8550Sid, uint16_t(board::Pmk8550Rtc + reg), out, nullptr, bytes, polls);
    };
    uint8_t control, count[4], low;
    auto result = read(0x46, &control, 1);
    if (result != Status::ok) return result;
    if (!(control & 0x80) || control == 0xff) return Status::uninitialized;

    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        if ((result = read(0x48, count, sizeof count)) != Status::ok ||
            (result = read(0x48, &low, 1)) != Status::ok) return result;
        if (low < count[0]) continue; // Re-read a sample taken across a low-byte rollover.
        const int64_t raw = le32(count);
        constexpr int64_t earliest = 1704067200, latest = 4102444800; // 2024 through 2099 UTC
        if (!raw || raw == UINT32_MAX || epochOffset < earliest - raw || epochOffset >= latest - raw)
            return Status::uninitialized;
        unixSeconds = uint64_t(raw + epochOffset);
        return Status::ok;
    }
    return Status::again;
}

} // namespace dodge::sm8750
