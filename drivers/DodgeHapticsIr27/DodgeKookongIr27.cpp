// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeKookongIr27.h"

namespace dodge::hapticsir27 {
namespace {
constexpr char rail[] = "pm_humu_l9";

void append(IrFrame &frame, bool mark, unsigned us) {
    if (frame.count && frame.pulses[frame.count - 1].mark == mark)
        frame.pulses[frame.count - 1].us += us;
    else
        frame.pulses[frame.count++] = {us, mark};
}

void manchester(IrFrame &frame, bool bit, unsigned halfPeriod, bool invert) {
    bool first = bit != invert;
    append(frame, first, halfPeriod);
    append(frame, !first, halfPeriod);
}

bool timing(const IrFrame &frame, uint32_t &duration, unsigned minMark = 1) {
    if (!frame.count || frame.count > IrFrame::maxPulses) return false;
    duration = 0;
    uint32_t marks = 0, run = 0;
    for (unsigned i = 0; i < frame.count; ++i) {
        const auto &pulse = frame.pulses[i];
        if (!pulse.us || pulse.us > IrEncoder::maxFrameUs - duration) return false;
        duration += pulse.us;
        if (pulse.mark) {
            run += pulse.us;
            marks += pulse.us;
            if (run > IrEncoder::maxMarkUs || marks > IrEncoder::maxTotalMarkUs) return false;
        } else {
            if (run && run < minMark) return false;
            run = 0;
        }
    }
    return marks && (!run || run >= minMark);
}
} // namespace

bool IrEncoder::raw(const uint32_t *durations, size_t count, IrFrame &out) {
    out.count = 0;
    if (!durations || !count || count > IrFrame::maxPulses) return false;
    for (size_t i = 0; i < count; ++i) out.pulses[i] = {durations[i], !(i & 1)};
    out.count = unsigned(count);
    uint32_t duration = 0;
    if (timing(out, duration)) return true;
    out.count = 0;
    return false;
}

void IrEncoder::nec(uint8_t address, uint8_t command, IrFrame &out) {
    out.count = 0;
    append(out, true, 9000);
    append(out, false, 4500);
    const uint8_t bytes[] = {address, uint8_t(~address), command, uint8_t(~command)};
    for (uint8_t b : bytes) {
        for (unsigned bit = 0; bit < 8; ++bit) {
            append(out, true, 562);
            append(out, false, b & (1u << bit) ? 1687 : 562);
        }
    }
    append(out, true, 562);
}

bool IrEncoder::rc5(uint8_t address, uint8_t command, bool toggle, IrFrame &out) {
    out.count = 0;
    if (address > 31 || command > 127) return false;
    unsigned bits = 0x2000u | (command < 64 ? 0x1000u : 0) | (unsigned(toggle) << 11) |
        (unsigned(address) << 6) | (command & 63);
    for (unsigned bit = 14; bit > 0; --bit)
        manchester(out, bits & (1u << (bit - 1)), 889, true);
    return true;
}

void IrEncoder::rc6(uint8_t address, uint8_t command, bool toggle, IrFrame &out) {
    out.count = 0;
    append(out, true, 2666);
    append(out, false, 889);
    manchester(out, true, 444, false);
    for (unsigned i = 0; i < 3; ++i) manchester(out, false, 444, false); // Mode 0.
    manchester(out, toggle, 888, false);
    unsigned bits = (unsigned(address) << 8) | command;
    for (unsigned bit = 16; bit > 0; --bit)
        manchester(out, bits & (1u << (bit - 1)), 444, false);
}

int IrEncoder::encode(const IrFrame &frame, unsigned hz, unsigned duty, uint8_t *out,
                      size_t capacity, size_t &bytes, uint32_t &frameUs) {
    bytes = frameUs = 0;
    if (!out || hz < minCarrierHz || hz > maxCarrierHz ||
        duty < minDutyPercent || duty > maxDutyPercent) return -22;
    uint32_t duration = 0;
    if (!timing(frame, duration, (1000000u + hz - 1) / hz)) return -75;
    size_t needed = (duration * 2 + 8) / 8;
    if (needed > capacity) return -28;

    for (size_t i = 0; i < needed; ++i) out[i] = 0;
    size_t index = 0;
    for (unsigned i = 0; i < frame.count;) {
        const auto pulse = frame.pulses[i++];
        unsigned samples = pulse.us * 2;
        if (!pulse.mark) {
            index += samples;
            continue;
        }
        while (i < frame.count && frame.pulses[i].mark)
            samples += frame.pulses[i++].us * 2;
        unsigned phase = 0;
        while (samples) {
            unsigned cycle = (spiHz - phase + hz - 1) / hz;
            if (cycle > samples) cycle = samples;
            unsigned high = cycle * duty / 100;
            for (unsigned j = 0; j < high; ++j) {
                size_t bit = index + j;
                out[bit / 8] |= uint8_t(0x80 >> (bit % 8));
            }
            index += cycle;
            samples -= cycle;
            phase = (phase + cycle * hz) % spiHz;
        }
    }
    bytes = needed;
    frameUs = duration;
    return 0;
}

int KookongIr::transmit(const IrFrame &frame, unsigned hz, unsigned duty, uint8_t *scratch, size_t capacity) {
    if (!ops_.claim || !ops_.release || !ops_.power || !ops_.write || !ops_.quiesce || !ops_.timeUs) return -22;
    if (claimed_) return -16;
    uint64_t now = ops_.timeUs(ops_.context);
    if (cooldown_ && (now < lastEnd_ || now - lastEnd_ < cooldownUs_)) return -11;
    size_t bytes = 0;
    uint32_t frameUs = 0;
    int rc = IrEncoder::encode(frame, hz, duty, scratch, capacity, bytes, frameUs);
    if (rc) return rc;
    rc = ops_.claim(ops_.context, se, wrapper);
    if (rc) return rc;
    claimed_ = true;
    rc = ops_.power(ops_.context, rail, railUv, true);
    if (!rc) {
        powered_ = true;
        rc = ops_.write(ops_.context, 0, IrEncoder::spiHz, scratch, bytes);
        needsQuiesce_ = rc != 0;
        cooldown_ = true;
        cooldownUs_ = frameUs < 40000 ? 80000 : 2 * frameUs;
        lastEnd_ = ops_.timeUs(ops_.context);
    }
    int cleanup = stop();
    return cleanup ? cleanup : rc;
}

int KookongIr::stop() {
    if (!claimed_) return 0;
    int reset = 0, power = 0;
    if (needsQuiesce_) {
        reset = ops_.quiesce(ops_.context);
        if (!reset) needsQuiesce_ = false;
    }
    if (powered_) {
        power = ops_.power(ops_.context, rail, railUv, false);
        if (!power) powered_ = false;
    }
    if (reset || power) return reset ? reset : power;
    if (cooldown_) lastEnd_ = ops_.timeUs(ops_.context);
    claimed_ = false;
    ops_.release(ops_.context);
    return 0;
}

} // namespace dodge::hapticsir27
