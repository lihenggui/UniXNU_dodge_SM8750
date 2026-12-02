// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeButtonsSlider27.h"
#include "DodgeKookongIr27.h"
#include "DodgePmihHaptics27.h"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace dodge::hapticsir27;

namespace {

void buttonsDebounce() {
    Buttons buttons;
    uint8_t gpio = 1;
    struct Bus {
        uint8_t pon = 0, gpio = 1;
        bool fail = false;
        unsigned reads = 0;
    } peer;
    ButtonBus bus{&peer, [](void *p, unsigned ppid, uint8_t reg, uint8_t *out) {
        auto &s = *static_cast<Bus *>(p);
        assert(reg == 0x10);
        ++s.reads;
        if (s.fail) return -5;
        assert(ppid == Buttons::ponPpid || ppid == Buttons::volumeDownPpid);
        *out = ppid == Buttons::ponPpid ? s.pon : s.gpio;
        return 0;
    }};
    ButtonUpdate out{};
    assert(buttons.poll(bus, 0, out) == 0 && !out.held && peer.reads == 2);
    assert(!buttons.sample(1, true, 0x80, gpio).held);
    assert(!buttons.sample(10, true, 0, gpio).held);
    assert(!buttons.sample(15, true, 0x80, gpio).held);
    assert(!buttons.sample(46, true, 0x80, gpio).held);
    out = buttons.sample(47, true, 0x80, gpio);
    assert(out.held == Power && out.changed == Power && !out.actions);
    assert(buttons.sample(847, true, 0x80, gpio).actions == PowerLong);
    assert(!buttons.sample(1000, true, 0x80, gpio).actions);
    peer.fail = true;
    assert(buttons.poll(bus, 1001, out) == -5 && !out.held && out.changed == Power);
    peer.fail = false;
    peer.gpio = 0;
    assert(buttons.poll(bus, 1002, out) == 0 && !out.held);
    assert(buttons.poll(bus, 1034, out) == 0 && out.held == VolumeDown);
    uint8_t report[2]{};
    out.hidReport(report);
    assert(report[0] == 2 && report[1] == VolumeDown);
    assert(buttons.sample(1, true, 0, 1).changed == VolumeDown);
    size_t descriptorSize = 0;
    assert(Buttons::hidDescriptor(descriptorSize)[0] == 5 && descriptorSize > 45);
}

ButtonUpdate hold(Buttons &b, uint64_t ms, uint8_t pon, uint8_t gpio = 1) {
    b.sample(ms, true, pon, gpio);
    return b.sample(ms + Buttons::debounceMs, true, pon, gpio);
}

void buttonCombos() {
    Buttons b;
    assert(hold(b, 0, 0x80).held == Power);
    auto both = hold(b, 70, 0xc0);
    assert(both.held == (Power | VolumeUp) && both.actions == Screenshot);
    assert(!b.sample(110, true, 0xc0, 1).actions);
    assert(hold(b, 115, 0).held == 0);
    assert(hold(b, 160, 0x40).held == VolumeUp);
    assert(hold(b, 500, 0xc0).actions == 0);

    Buttons reboot;
    assert(hold(reboot, 0, 0x40).held == VolumeUp);
    assert(hold(reboot, 100, 0).held == 0);
    assert(hold(reboot, 200, 0, 0).held == VolumeDown);
    assert(hold(reboot, 300, 0).held == 0);
    assert(hold(reboot, 400, 0x80).held == Power);
    assert(!reboot.sample(8431, true, 0x80, 1).actions);
    assert(reboot.sample(8432, true, 0x80, 1).actions == ForceReboot);
    assert(!reboot.sample(9000, true, 0x80, 1).actions);

    Buttons wrong;
    hold(wrong, 1, 0x40);
    hold(wrong, 700, 0);
    hold(wrong, 800, 0, 0);
    hold(wrong, 900, 0);
    hold(wrong, 1000, 0x80);
    assert(wrong.sample(10000, true, 0x80, 1).actions == PowerLong);
}

void hallHysteresis() {
    static constexpr HallCalibration samples{{{-6000,200,100},{0,200,100},{6000,200,100}}, 4000, 500};
    Ak09970Slider slider(samples);
    assert(slider.sample({-3000, 200, 100}).position == SliderPosition::Unknown);
    auto ring = slider.sample({-6000, 200, 100});
    assert(ring.position == SliderPosition::Ring && ring.changed && ring.muteChanged && !ring.muted());
    uint8_t report[2]{};
    assert(ring.hidReport(report) && report[0] == 4 && report[1] == 1);
    assert(!slider.sample({-2950, 200, 100}).changed);
    auto vibrate = slider.sample({-2700, 200, 100});
    assert(vibrate.position == SliderPosition::Vibrate && vibrate.muteChanged && vibrate.muted());
    assert(vibrate.hidReport(report) && report[1] == 0);
    assert(!slider.sample({-3100, 200, 100}).changed);
    assert(!slider.sample({3100, 200, 100}).changed);
    auto silent = slider.sample({3300, 200, 100});
    assert(silent.position == SliderPosition::Silent && silent.changed && !silent.muteChanged);
    assert(!slider.sample({3000, 200, 9000}).changed);
    assert(!slider.sample({2900, 200, 100}).changed);
    assert(slider.sample({2650, 200, 100}).position == SliderPosition::Vibrate);
    assert(slider.sample({-6000, 200, 100}).position == SliderPosition::Ring);

    Ak09970Slider invalid({{{0,0,0},{0,0,0},{0,0,0}}, 4000, 500});
    assert(invalid.sample({0,0,0}).position == SliderPosition::Unknown);
}

void hallI2c() {
    struct Hall {
        uint8_t data[7]{1, 0xff, 0xff, 0, 2, 0xe8, 0x90};
        uint8_t mode = 0;
        bool wrongId = false;
    } peer;
    HallBus bus{&peer,
        [](void *p, uint8_t address, uint8_t reg, uint8_t *out, size_t bytes) {
            auto &h = *static_cast<Hall *>(p);
            assert(address == 0x10);
            if (reg == 0) {
                assert(bytes == 2);
                out[0] = h.wrongId ? 0 : 0x48;
                out[1] = 0xc1;
            } else {
                assert(reg == 0x17 && bytes == 7 && h.mode == 0x2a);
                std::memcpy(out, h.data, bytes);
            }
            return 0;
        },
        [](void *p, uint8_t address, uint8_t reg, uint8_t mode) {
            assert(address == 0x10 && reg == 0x21);
            static_cast<Hall *>(p)->mode = mode;
            return 0;
        }};
    Ak09970Slider s({{{-6000,2,-1},{0,2,-1},{6000,2,-1}}, 4000, 500});
    peer.wrongId = true;
    assert(s.start(bus) == -19 && !peer.mode);
    peer.wrongId = false;
    assert(s.start(bus) == 0 && peer.mode == 0x2a);
    HallVector v{};
    assert(s.decode(peer.data, 7, v) && v.x == -6000 && v.y == 2 && v.z == -1);
    SliderUpdate out{};
    assert(s.poll(bus, out) == 1 && out.position == SliderPosition::Ring);
    peer.data[0] = 0;
    assert(s.poll(bus, out) == 0 && !out.changed);
    assert(s.stop(bus) == 0 && !peer.mode);
    assert(s.poll(bus, out) == -19 && out.position == SliderPosition::Unknown);
}

struct PmihModel {
    bool claimed = false, powered = false, failDisable = false, refuseClaim = false;
    int millic = 22000;
    uint8_t regs[0x300]{};
    unsigned fill = 0, resonance = 2450, bulkWrites = 0, singleWrites = 0;
    std::vector<uint8_t> written;
    uint8_t &reg(unsigned address) { return regs[address - PmihHaptics::cfg]; }
    PmihModel() {
        reg(0xf001) = reg(0xf101) = 5;
        reg(0xf00d) = 2;
        reg(0xf108) = 1;
        reg(0xf04a) = 4;
        reg(0xf1a0) = 0x81;
    }
    bool idle() { return !claimed && !powered && !(reg(0xf046) & 0x80) && !reg(0xf04c); }
    PmihOps ops() {
        return {this,
            [](void *p) {
                auto &m = *static_cast<PmihModel *>(p);
                if (m.claimed || m.refuseClaim) return -16;
                m.claimed = true;
                return 0;
            },
            [](void *p) {
                auto &m = *static_cast<PmihModel *>(p);
                assert(m.claimed && !m.powered);
                m.claimed = false;
            },
            [](void *p, uint8_t sid, uint16_t address, uint8_t *out, size_t size) {
                auto &m = *static_cast<PmihModel *>(p);
                assert(sid == 7 && address >= 0xf000 && address + size <= 0xf300 && m.claimed);
                if (address == 0xf009 && size == 2) {
                    unsigned selector = unsigned(m.reg(0xf071)) << 8 | m.reg(0xf070);
                    assert(selector == 3 || selector == 0x8005);
                    unsigned v = selector == 3 ? m.resonance : m.fill;
                    out[0] = uint8_t(v >> 8);
                    out[1] = uint8_t(v);
                    if (selector == 0x8005 && !v) out[0] |= 0x40;
                } else {
                    std::copy_n(&m.reg(address), size, out);
                }
                return 0;
            },
            [](void *p, uint8_t sid, uint16_t address, const uint8_t *data, size_t size) {
                auto &m = *static_cast<PmihModel *>(p);
                assert(sid == 7 && address >= 0xf000 && address + size <= 0xf300 && m.claimed && m.powered);
                if (address == 0xf120 || address == 0xf12c) {
                    assert(m.fill + size <= (m.reg(0xf1a0) & 0x7f) * 64u);
                    m.fill += size;
                    if (address == 0xf120) { assert(size == 4); ++m.bulkWrites; }
                    else { assert(size == 1); ++m.singleWrites; }
                    m.written.insert(m.written.end(), data, data + size);
                } else {
                    if (address == 0xf12d && data[0] == 1) m.fill = 0;
                    std::copy_n(data, size, &m.reg(address));
                }
                return 0;
            },
            [](void *p, bool enable) {
                auto &m = *static_cast<PmihModel *>(p);
                assert(m.claimed && m.powered != enable);
                if (!enable && m.failDisable) return -5;
                m.powered = enable;
                return 0;
            },
            [](void *p, int *out) { *out = static_cast<PmihModel *>(p)->millic; return 0; }};
    }
};

void hapticsFifo() {
    PmihModel m;
    PmihHaptics chip(m.ops(), {3800, 4500, 65000});
    int8_t pattern[71]{};
    pattern[0] = -128;
    pattern[70] = 127;
    assert(chip.play(pattern, sizeof(pattern), 9000, true, 100) == 0);
    assert(chip.appliedMv() == 3800 && m.reg(0xf048) == 76);
    assert(m.powered && m.fill == 64 && m.reg(0xf04c) == 0x80);
    assert(m.reg(0xf05c) == 6 && m.reg(0xf05d) == 2 && (m.reg(0xf063) & 0x80));
    assert(!m.reg(0xf04a) && (m.reg(0xf124) & 15) == 3);
    assert(m.written[0] == uint8_t(-127));
    assert(chip.play(pattern, sizeof(pattern), 3000, false, 110) == -16);
    pattern[70] = 0;
    m.fill = 8;
    assert(chip.service(25000) == 1 && chip.resonanceTicks() == 2450 && m.written.size() == 71);
    assert(m.written.back() == 127 && m.bulkWrites == 17 && m.singleWrites == 3);
    m.fill = 0;
    assert(chip.service(75000) == 0 && m.idle() && !chip.appliedMv());
}

void hapticsSafety() {
    PmihModel m;
    PmihHaptics chip(m.ops(), {4200, 6000, 65000});
    const int8_t pattern[]{-8, 8, -12, 12};
    assert(chip.play(pattern, sizeof(pattern), UINT32_MAX, true, 0) == 0);
    assert(chip.appliedMv() == 5000 && m.reg(0xf048) == 100);
    m.fill = 2;
    assert(chip.service(40000) == 1 && chip.appliedMv() == 4200 && m.reg(0xf048) == 84);
    m.millic = 65000;
    assert(chip.service(41000) == -75 && m.idle());
    assert(chip.play(pattern, sizeof(pattern), 4000, false, 42000) == -75 && m.idle());
    m.millic = 22000;
    m.reg(0xf04c) = 0x84; // An independent SoundWire owner is active.
    assert(chip.play(pattern, sizeof(pattern), 4000, false, 43000) == -16 && !m.powered && !m.claimed);
    assert(m.reg(0xf04c) == 0x84);
    m.reg(0xf04c) = 0;
    assert(chip.play(pattern, sizeof(pattern), 4000, false, 45000) == 0);
    m.reg(0xf00c) = 4; // Short-circuit status.
    m.failDisable = true;
    assert(chip.service(46000) == -5 && m.claimed && m.powered && !m.reg(0xf04c));
    m.failDisable = false;
    assert(chip.stop() == 0 && m.idle());
    m.reg(0xf00c) = 0;
    assert(chip.play(pattern, sizeof(pattern), 4000, false, 50000) == 0);
    assert(chip.service(300000) == -110 && m.idle());
    int8_t larger[65]{};
    assert(chip.play(larger, sizeof(larger), 3000, false, 400000) == 0);
    m.fill = 0;
    assert(chip.service(420000) == -32 && m.idle());
}

bool bit(const std::vector<uint8_t> &data, size_t offset) {
    return data[offset / 8] & (0x80 >> (offset % 8));
}

void irNecAndManchester() {
    IrFrame nec;
    IrEncoder::nec(0xa5, 0x0c, nec);
    assert(nec.count == 67 && nec.pulses[0].us == 9000 && !nec.pulses[1].mark && nec.pulses[1].us == 4500);
    unsigned word = 0;
    for (unsigned i = 0; i < 32; ++i) {
        assert(nec.pulses[2 + 2 * i].mark && nec.pulses[2 + 2 * i].us == 562);
        if (nec.pulses[3 + 2 * i].us == 1687) word |= 1u << i;
    }
    assert(word == 0xf30c5aa5);
    std::vector<uint8_t> scratch(IrEncoder::maxBytes);
    size_t bytes = 0;
    uint32_t duration = 0;
    assert(IrEncoder::encode(nec, 38000, 33, scratch.data(), scratch.size(), bytes, duration) == 0);
    assert(duration == 68030 && bytes == (duration * 2 + 8) / 8);
    assert(!bit(scratch, bytes * 8 - 1));
    assert(bit(scratch, 0) && !bit(scratch, 18) && bit(scratch, 53));
    for (size_t i = 18000; i < 27000; ++i) assert(!bit(scratch, i));

    IrFrame rc5, rc6;
    assert(!IrEncoder::rc5(32, 1, false, rc5));
    assert(IrEncoder::rc5(5, 100, true, rc5));
    auto expand = [](const IrFrame &frame, unsigned period) {
        unsigned bits = 0, count = 0;
        for (unsigned i = 0; i < frame.count; ++i) {
            assert(frame.pulses[i].us % period == 0);
            for (unsigned j = 0; j < frame.pulses[i].us / period; ++j) {
                bits = (bits << 1) | frame.pulses[i].mark;
                ++count;
            }
        }
        assert(count == 28);
        return bits;
    };
    unsigned expanded = expand(rc5, 889), decoded = 0;
    for (unsigned i = 14; i; --i) {
        unsigned pair = (expanded >> (2 * (i - 1))) & 3;
        assert(pair == 1 || pair == 2);
        decoded = decoded << 1 | (pair == 1);
    }
    assert(decoded == (0x2000 | 0x0800 | (5 << 6) | 36));
    IrEncoder::rc6(0x12, 0x34, false, rc6);
    assert(rc6.pulses[0].mark && rc6.pulses[0].us == 2666);
    assert(!rc6.pulses[1].mark && rc6.pulses[1].us == 889);
    unsigned halves = 0;
    bool doubleTrailer = false;
    for (unsigned i = 2; i < rc6.count; ++i) {
        assert(rc6.pulses[i].us % 444 == 0);
        if (halves == 8 && !rc6.pulses[i].mark && rc6.pulses[i].us >= 888)
            doubleTrailer = true;
        halves += rc6.pulses[i].us / 444;
    }
    assert(halves == 44 && doubleTrailer);
}

struct IrModel {
    uint64_t now = 1000;
    unsigned transfers = 0, resets = 0;
    bool claimed = false, powered = false, failWrite = false, failReset = false;
    KookongOps ops() {
        return {this,
            [](void *p, uintptr_t se, uintptr_t wrapper) {
                auto &m = *static_cast<IrModel *>(p);
                assert(!m.claimed && se == 0xa94000 && wrapper == 0xac0000);
                m.claimed = true;
                return 0;
            },
            [](void *p) {
                auto &m = *static_cast<IrModel *>(p);
                assert(m.claimed && !m.powered);
                m.claimed = false;
            },
            [](void *p, const char *rail, unsigned uv, bool enable) {
                auto &m = *static_cast<IrModel *>(p);
                assert(m.claimed && m.powered != enable && !std::strcmp(rail, "pm_humu_l9") && uv == 3056000);
                m.powered = enable;
                return 0;
            },
            [](void *p, unsigned mode, unsigned rate, const uint8_t *data, size_t bytes) {
                auto &m = *static_cast<IrModel *>(p);
                assert(m.claimed && m.powered && mode == 0 && rate == 2000000 && bytes && !(data[bytes - 1] & 1));
                ++m.transfers;
                m.now += bytes * 4;
                return m.failWrite ? -5 : 0;
            },
            [](void *p) {
                auto &m = *static_cast<IrModel *>(p);
                ++m.resets;
                return m.failReset ? -110 : 0;
            },
            [](void *p) { return static_cast<IrModel *>(p)->now; }};
    }
};

void irRawThermalAndPower() {
    IrFrame frame;
    uint32_t raw[]{1000, 500, 100};
    assert(IrEncoder::raw(raw, 3, frame));
    assert(!IrEncoder::raw(raw, 257, frame));
    assert(IrEncoder::raw(raw, 3, frame));
    std::vector<uint8_t> scratch(IrEncoder::maxBytes, 0xaa);
    size_t bytes = 0;
    uint32_t duration = 0;
    assert(IrEncoder::encode(frame, 35999, 40, scratch.data(), scratch.size(), bytes, duration) == -22);
    assert(IrEncoder::encode(frame, 56001, 40, scratch.data(), scratch.size(), bytes, duration) == -22);
    assert(IrEncoder::encode(frame, 56000, 41, scratch.data(), scratch.size(), bytes, duration) == -22);
    assert(IrEncoder::encode(frame, 56000, 9, scratch.data(), scratch.size(), bytes, duration) == -22);
    assert(IrEncoder::encode(frame, 56000, 40, scratch.data(), 1, bytes, duration) == -28 && scratch[0] == 0xaa);
    for (unsigned hz : {36000, 56000}) {
        assert(IrEncoder::encode(frame, hz, 40, scratch.data(), scratch.size(), bytes, duration) == 0);
        assert(duration == 1600 && bytes == 401);
        unsigned high = 0, edges = 0;
        for (unsigned i = 0; i < 2000; ++i) {
            if (bit(scratch, i)) {
                ++high;
                if (i == 0 || !bit(scratch, i - 1)) ++edges;
            }
        }
        assert(high <= 800 && edges >= hz / 1000 && edges <= hz / 1000 + 1);
        for (unsigned i = 2000; i < 3000; ++i) assert(!bit(scratch, i));
    }

    const uint32_t shortMark[] = {1, 100, 100};
    assert(IrEncoder::raw(shortMark, 3, frame));
    assert(IrEncoder::encode(frame, 38000, 40, scratch.data(), scratch.size(), bytes, duration) == -75);
    const uint32_t longMark[] = {12001};
    const uint32_t longFrame[] = {10, 100000};
    const uint32_t excessMarks[] = {11000,1,11000,1,11000,1,11000};
    assert(!IrEncoder::raw(longMark, 1, frame));
    assert(!IrEncoder::raw(longFrame, 2, frame));
    assert(!IrEncoder::raw(excessMarks, 7, frame));
    frame.count = 2;
    frame.pulses[0] = {8000, true};
    frame.pulses[1] = {8000, true};
    assert(IrEncoder::encode(frame, 38000, 30, scratch.data(), scratch.size(), bytes, duration) == -75);

    assert(IrEncoder::raw(raw, 3, frame));
    IrModel m;
    KookongIr blaster(m.ops());
    auto send = [&] { return blaster.transmit(frame, 38000, 33, scratch.data(), scratch.size()); };
    assert(send() == 0 && !m.powered && !m.claimed && m.transfers == 1);
    assert(send() == -11 && m.transfers == 1);
    m.now += 80000;
    m.failWrite = m.failReset = true;
    assert(send() == -110 && m.claimed && !m.powered && m.resets == 1);
    assert(send() == -16);
    m.failReset = false;
    m.now += 50000;
    assert(blaster.stop() == 0 && !m.claimed && m.resets == 2);
    assert(send() == -11);
    m.failWrite = false;
    m.now += 80000;
    assert(send() == 0 && m.transfers == 3 && !m.claimed && !m.powered);
}

} // namespace

int main() {
    const struct { const char *name; void (*run)(); } tests[] = {
        {"buttons-independent-debounce-and-gpio-error-liftoff", buttonsDebounce},
        {"button-long-press-screenshot-and-force-reboot", buttonCombos},
        {"three-axis-slider-hysteresis-and-ringer-mapping", hallHysteresis},
        {"ak09970-i2c-id-sample-and-standby", hallI2c},
        {"pmih010x-fifo-refill-resonance-and-idle", hapticsFifo},
        {"pmih010x-overdrive-voltage-thermal-busy-and-abort", hapticsSafety},
        {"ir-nec-rc5-and-rc6-framing", irNecAndManchester},
        {"ir-raw-carrier-duty-limit-cooldown-and-recovery", irRawThermalAndPower},
    };
    for (auto test : tests) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
    size_t count = sizeof(tests) / sizeof(tests[0]);
    std::printf("RESULT %zu/%zu\n", count, count);
}
