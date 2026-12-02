// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeAdspAudioReach27.h"
#include "DodgeCoreAudioHal27.h"
#include "DodgeSoundWireAwinic27.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <vector>

using namespace dodge::audio;

namespace {

using Bytes = std::vector<uint8_t>;

uint32_t word(const Bytes &p, size_t offset)
{
    assert(offset + 4 <= p.size());
    return uint32_t(p[offset]) | uint32_t(p[offset + 1]) << 8 |
           uint32_t(p[offset + 2]) << 16 | uint32_t(p[offset + 3]) << 24;
}

Bytes reply(const Bytes &request, uint32_t opcode, std::initializer_list<uint32_t> payload)
{
    const std::vector<uint32_t> header{uint32_t((24 + payload.size() * 4) << 8 | 0x60),
                                       0x0203, word(request, 12), word(request, 8),
                                       word(request, 16), opcode};
    Bytes p;
    for (const auto &words : {header, std::vector<uint32_t>(payload)})
        for (auto value : words)
            for (unsigned i = 0; i < 4; ++i)
                p.push_back(uint8_t(value >> (i * 8)));
    return p;
}

constexpr uint64_t dspAddress = 0x100400000;
constexpr uint32_t fixtureHandle = 0x100;
constexpr uint8_t openDevice[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1, 2, 3, 4};
constexpr uint8_t openStream[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 5, 6, 7, 8};
constexpr uint8_t configuration[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 48, 24, 2, 4};
constexpr StreamDescription playback{
    {0x4010, {openDevice, sizeof(openDevice)}, {configuration, sizeof(configuration)}},
    {0x4011, {openStream, sizeof(openStream)}, {configuration, sizeof(configuration)}},
    0x6010, 0x2010, {configuration, sizeof(configuration)}};
constexpr StreamDescription capture{
    {0x4020, {openDevice, sizeof(openDevice)}, {configuration, sizeof(configuration)}},
    {0x4021, {openStream, sizeof(openStream)}, {configuration, sizeof(configuration)}},
    0x6020, 0x2020, {configuration, sizeof(configuration)}};

struct Dsp {
    alignas(dmaSlotBytes) int32_t memory[dmaBytes / sizeof(int32_t)]{};
    std::vector<Bytes> commands;
    std::vector<Bytes> pending;
    std::vector<unsigned> syncs;
    unsigned boots = 0;
    unsigned resets = 0;
    uint32_t failOpcode = 0;
    bool ready = true;
    bool online = false;
    bool wrongToken = false;
    bool blockPost = false;
    DodgeAdspAudioReach27 driver{
        {this, boot, quiesce, exchange, post, sync},
        {memory, dspAddress, sizeof(memory)}, {playback, capture}
    };

    static bool boot(void *ctx)
    {
        auto &d = *static_cast<Dsp *>(ctx);
        ++d.boots;
        d.online = true;
        return true;
    }

    static void quiesce(void *ctx)
    {
        auto &d = *static_cast<Dsp *>(ctx);
        ++d.resets;
        d.online = false;
        d.pending.clear();
    }

    static bool exchange(void *ctx, Payload payload, uint8_t *rx, size_t cap, size_t &size)
    {
        auto &d = *static_cast<Dsp *>(ctx);
        assert(d.online);
        const Bytes tx(payload.data, payload.data + payload.size);
        d.commands.push_back(tx);
        assert(word(tx, 0) == (tx.size() << 8 | 0x60) && word(tx, 4) == 0x0302);
        const auto op = word(tx, 20);
        Bytes response;
        if (op == d.failOpcode)
            response = reply(tx, 0x02001005, {op, 1});
        else if (op == 0x01001021)
            response = reply(tx, 0x02001007, {unsigned(d.ready)});
        else if (op == 0x0100100c) {
            assert(word(tx, 24) == 0x00010003);
            assert(word(tx, 32) == uint32_t(dspAddress) && word(tx, 36) == dspAddress >> 32);
            assert(word(tx, 40) == dmaBytes);
            response = reply(tx, 0x02001001, {fixtureHandle});
        } else
            response = reply(tx, 0x02001005, {op, 0});
        if (d.wrongToken)
            response[16] ^= 1;
        assert(response.size() <= cap);
        size = response.size();
        std::copy(response.begin(), response.end(), rx);
        return true;
    }

    static bool post(void *ctx, Payload payload)
    {
        auto &d = *static_cast<Dsp *>(ctx);
        assert(d.online);
        if (d.blockPost)
            return false;
        d.pending.emplace_back(payload.data, payload.data + payload.size);
        return true;
    }

    static void sync(void *ctx, size_t offset, size_t bytes, Direction direction, bool forDevice)
    {
        auto &d = *static_cast<Dsp *>(ctx);
        assert(offset + bytes <= sizeof(d.memory) && bytes && offset % 4 == 0);
        assert((offset >= dmaBytes / 2) == (direction == Direction::Capture));
        d.syncs.push_back(unsigned(forDevice));
    }

    size_t offset(const Bytes &packet) const
    {
        return size_t((word(packet, 24) | uint64_t(word(packet, 28)) << 32) - dspAddress);
    }

    Bytes completePacket(const Bytes &tx, unsigned frames = periodFrames, unsigned skip = 0, unsigned status = 0)
    {
        const uint32_t lo = word(tx, 24), hi = word(tx, 28), handle = word(tx, 32);
        if (word(tx, 20) == 0x0400100a)
            return reply(tx, 0x05001004, {lo, hi, handle, status});
        assert(word(tx, 20) == 0x0400100b);
        return reply(tx, 0x05001005, {status, lo, hi, handle, frames * captureChannels * 4, skip});
    }

    bool complete(const Bytes &bytes)
    {
        return driver.complete({bytes.data(), bytes.size()});
    }

    void run()
    {
        assert(driver.open() && driver.prepare() && driver.start());
    }
};

struct Codec {
    bool powered = false;
    bool amps[2]{};
    bool failEnable = false;
    bool failBias = false;
    uint8_t biasMask = 0;
    unsigned enumerations = 0;
    OutputRoute current = OutputRoute::Off;

    DodgeSoundWireAwinic27 driver{{this, power, enumerate, route, amp, bias}, 1};

    static bool power(void *ctx, bool enabled)
    {
        static_cast<Codec *>(ctx)->powered = enabled;
        return true;
    }

    static bool enumerate(void *ctx, SoundWireMaster master, uint64_t slaveId, uint8_t &device)
    {
        auto &c = *static_cast<Codec *>(ctx);
        assert(c.powered);
        assert(slaveId == (master == SoundWireMaster::Rx ? 0x0e01170224 : 0x0e01170223));
        ++c.enumerations;
        device = 1;
        return true;
    }

    static bool route(void *ctx, uint8_t devNum, OutputRoute route)
    {
        auto &c = *static_cast<Codec *>(ctx);
        assert(c.powered && devNum == 1 && !c.amps[0] && !c.amps[1]);
        c.current = route;
        return true;
    }

    static bool amp(void *ctx, uint8_t address, bool enabled)
    {
        auto &c = *static_cast<Codec *>(ctx);
        assert(c.powered && (address == 0x34 || address == 0x35));
        if (c.failEnable && address == 0x35 && enabled)
            return false;
        c.amps[address - 0x34] = enabled;
        return true;
    }

    static bool bias(void *ctx, uint8_t mask)
    {
        auto &c = *static_cast<Codec *>(ctx);
        assert(c.powered);
        if (c.failBias && mask == 0x05)
            return false;
        c.biasMask = mask;
        return true;
    }

    void calibrate(uint32_t rightTrim = unityGain)
    {
        assert(driver.calibrate(0, {unityGain, unityGain, 60000, 90000, 100}));
        assert(driver.calibrate(1, {rightTrim, unityGain, 60000, 90000, 200}));
    }

    void telemetry(uint64_t now = 0)
    {
        assert(driver.setTelemetry(0, {25000, 40, true, now}));
        assert(driver.setTelemetry(1, {25000, 40, true, now}));
    }
};

struct Usb {
    bool active = false;
    bool available = true;
    unsigned batch = periodFrames;
    unsigned counter = 0;
    std::vector<int32_t> played;
    UsbAudioIo io{this, start, stop, write, read};

    static bool start(void *ctx, PcmFormat output, PcmFormat input)
    {
        auto &u = *static_cast<Usb *>(ctx);
        assert(!u.active && output.channels == 2 && input.channels == 4 && input.rate == 48000);
        u.active = u.available;
        return u.active;
    }

    static void stop(void *ctx)
    {
        auto &u = *static_cast<Usb *>(ctx);
        assert(u.active);
        u.active = false;
    }

    static unsigned write(void *ctx, const int32_t *pcm, unsigned frames)
    {
        auto &u = *static_cast<Usb *>(ctx);
        assert(u.active);
        frames = std::min(frames, u.batch);
        u.played.insert(u.played.end(), pcm, pcm + frames * playbackChannels);
        return frames;
    }

    static unsigned read(void *ctx, int32_t *pcm, unsigned frames)
    {
        auto &u = *static_cast<Usb *>(ctx);
        assert(u.active);
        frames = std::min(frames, u.batch);
        for (unsigned f = 0; f < frames; ++f) {
            for (unsigned c = 0; c < captureChannels; ++c)
                pcm[f * captureChannels + c] = int32_t(4 * u.counter + c);
            ++u.counter;
        }
        return frames;
    }
};

void graphLifecycle()
{
    Dsp dsp;
    assert(!dsp.driver.start() && !dsp.driver.prepare());
    dsp.run();
    assert(dsp.driver.state() == GraphState::Running && dsp.boots == 1);
    assert(dsp.commands.size() == 20);
    const std::array<uint32_t, 4> order{0x4010, 0x4011, 0x4020, 0x4021};
    for (unsigned i = 0; i < order.size(); ++i) {
        assert(word(dsp.commands[16 + i], 20) == 0x01001002);
        assert(word(dsp.commands[16 + i], 44) == 0x08001005);
        assert(word(dsp.commands[16 + i], 60) == order[i]);
    }
    assert(dsp.driver.stop() && !dsp.driver.stop());
    assert(dsp.driver.start());
    dsp.driver.close();
    assert(dsp.driver.state() == GraphState::Closed && dsp.resets == 1);
    assert(word(dsp.commands.back(), 20) == 0x0100100d && word(dsp.commands.back(), 24) == fixtureHandle);
    dsp.driver.close();
    assert(dsp.resets == 1);
}

void failedControlAndRestart()
{
    Dsp dsp;
    dsp.wrongToken = true;
    assert(!dsp.driver.open() && dsp.resets == 1 && !dsp.driver.needsRecovery());
    dsp.wrongToken = false;
    assert(dsp.driver.open());
    dsp.failOpcode = 0x01001001;
    assert(!dsp.driver.prepare() && dsp.driver.needsRecovery() && dsp.resets == 2);
    dsp.failOpcode = 0;
    assert(dsp.driver.recover() && dsp.driver.start());
    assert(dsp.driver.requestCapture());
    const auto stale = dsp.completePacket(dsp.pending.back());
    dsp.driver.subsystemRestart();
    dsp.ready = false;
    assert(!dsp.driver.recover() && dsp.driver.needsRecovery());
    dsp.ready = true;
    assert(dsp.driver.recover() && dsp.driver.state() == GraphState::Running);
    assert(dsp.driver.requestCapture());
    assert(!dsp.complete(stale) && dsp.complete(dsp.completePacket(dsp.pending.back(), 1)));
    dsp.driver.close();
}

void playbackDmaAndTimeout()
{
    Dsp dsp;
    dsp.run();
    int32_t samples[]{123456, -654321};
    dsp.blockPost = true;
    assert(!dsp.driver.submitPlayback(samples, 1));
    dsp.blockPost = false;
    for (unsigned i = 0; i < dmaSlots; ++i) {
        assert(dsp.driver.submitPlayback(samples, 1));
        assert(dsp.offset(dsp.pending.back()) == i * dmaSlotBytes);
        assert(dsp.memory[i * dmaSlotBytes / 4 + 1] == samples[1]);
    }
    assert(!dsp.driver.playbackAvailable() && !dsp.driver.submitPlayback(samples, 1));
    assert(dsp.complete(dsp.completePacket(dsp.pending[1])) && !dsp.driver.playbackAvailable());
    assert(dsp.complete(dsp.completePacket(dsp.pending[0])) && dsp.driver.playbackAvailable());
    assert(dsp.driver.submitPlayback(samples, 1) && dsp.offset(dsp.pending.back()) == 0);
    assert(!dsp.complete(dsp.completePacket(dsp.pending[0])));
    assert(dsp.driver.checkDmaTimeout(1));
    assert(dsp.driver.checkDmaTimeout(100000000));
    assert(!dsp.driver.checkDmaTimeout(100000001) && dsp.driver.needsRecovery());
    assert(dsp.driver.recover());
    dsp.driver.close();
}

void captureDmaAndValidation()
{
    Dsp dsp;
    dsp.run();
    assert(dsp.driver.requestCapture() && dsp.driver.requestCapture());
    const auto first = dsp.pending[0];
    const auto second = dsp.pending[1];
    assert(word(first, 36) == periodFrames * captureChannels * 4);
    const auto offset = dsp.offset(first) / 4;
    for (unsigned i = 0; i < 12; ++i)
        dsp.memory[offset + i] = int32_t(i + 100);
    int32_t pcm[8]{};
    assert(dsp.complete(dsp.completePacket(second, 0)));
    assert(dsp.driver.readCapture(pcm, 1) == 0);
    assert(dsp.complete(dsp.completePacket(first, 2, 16)));
    assert(dsp.syncs.back() == 0);
    assert(dsp.driver.readCapture(pcm, 1) == 1 && pcm[0] == 104 && pcm[3] == 107);
    assert(dsp.driver.readCapture(pcm, 2) == 1 && pcm[0] == 108 && pcm[3] == 111);
    assert(dsp.driver.requestCapture());
    auto malformed = dsp.completePacket(dsp.pending.back(), periodFrames, 16);
    auto wrongDomain = malformed;
    wrongDomain[4] = 2;
    assert(!dsp.complete(wrongDomain) && dsp.driver.state() == GraphState::Running);
    assert(!dsp.complete(malformed) && dsp.driver.needsRecovery());
    dsp.driver.close();
}

void stereoLimiterAndRamp()
{
    Codec c;
    c.calibrate(unityGain / 2);
    c.failEnable = true;
    assert(!c.driver.start() && !c.powered && !c.amps[0]);
    c.failEnable = false;
    assert(c.driver.start() && c.enumerations == 4 && c.amps[0] && c.amps[1]);
    c.telemetry();
    std::array<int32_t, gainRampFrames * 2> in{}, out{};
    in.fill(1048576);
    c.driver.render(in.data(), out.data(), gainRampFrames);
    assert(out[0] > 0 && out[0] < 5000);
    assert(out[out.size() - 2] == 1048576 && out.back() == 524288);
    assert(c.driver.setTelemetry(0, {75000, 200, true, 1}));
    c.driver.render(in.data(), out.data(), 1);
    assert(out[0] == 262144 && out[1] == 524288);
    assert(c.driver.setTelemetry(1, {90000, 80, true, 1}));
    c.driver.render(in.data(), out.data(), 1);
    assert(out[1] == 0);
    c.driver.setMuted(true);
    c.driver.render(in.data(), out.data(), gainRampFrames);
    assert(out[0] > 0 && out[out.size() - 2] == 0 && c.driver.quiet());
    c.driver.setMuted(false);
    assert(c.driver.setOutput(OutputRoute::Earpiece) && c.driver.serviceOutput());
    assert(c.current == OutputRoute::Earpiece && !c.amps[0] && c.amps[1]);
    c.telemetry(2);
    c.driver.render(in.data(), out.data(), gainRampFrames);
    assert(out[out.size() - 2] == 0 && out.back() == 524288);
    c.driver.expireTelemetry(250000003);
    c.driver.render(in.data(), out.data(), 1);
    assert(!out[1]);
    c.driver.shutdown();
    assert(!c.powered && !c.amps[1] && !c.biasMask);
}

void microphoneMatrix()
{
    Codec c;
    c.calibrate();
    assert(c.driver.start() && c.biasMask == 0x0f);
    MicrophoneMatrix raw{0x05, {unityGain * 2, 0, unityGain, 0}, {}, {}, CaptureRoute::Raw};
    c.failBias = true;
    assert(!c.driver.setCapture(raw) && c.biasMask == 0x0f);
    c.failBias = false;
    assert(c.driver.setCapture(raw) && c.biasMask == 0x05);
    int32_t frame[]{pcm24Max, 20, -300, 40};
    c.driver.capture(frame, 1);
    assert(frame[0] == pcm24Max && frame[1] == 0 && frame[2] == -300 && frame[3] == 0);
    MicrophoneMatrix beam{0x0f, {unityGain, unityGain, unityGain, unityGain},
                         {16384, 16384, 16384, 16384}, {0, 1, 0, 1}, CaptureRoute::VoiceBeam};
    assert(c.driver.setCapture(beam));
    int32_t two[]{100, 200, 300, 400, -100, 900, 100, 900};
    c.driver.capture(two, 2);
    const int32_t expected[]{100, 0, 0, 0, 150, 0, 0, 0};
    assert(std::equal(two, two + 8, expected));
    beam.delayFrames[3] = 16;
    assert(!c.driver.setCapture(beam));
    c.driver.shutdown();
}

void halUsbRingsAndControls()
{
    Usb usb;
    DodgeCoreAudioHal27 hal(AudioMode::QemuSilent, nullptr, nullptr, usb.io);
    assert(hal.setUsbAttached(true) && hal.startIO(10) && hal.startIO(20) && hal.usbActive());
    assert(hal.setSampleRate(48000) && !hal.setSampleRate(44100) && !hal.setVolume(unityGain + 1));
    bool inPlace = false;
    assert(hal.willDoIOOperation(IOOperation::ReadInput, inPlace) && inPlace);
    assert(!hal.willDoIOOperation(IOOperation(9), inPlace) && !inPlace);
    const auto f = hal.format(Direction::Capture);
    assert(f.bits == 24 && f.bytesPerFrame == 16);
    std::array<int32_t, 1200 * playbackChannels> output{};
    std::array<int32_t, 960 * captureChannels> input{};
    output.fill(1000000);
    assert(hal.doIOOperation(IOOperation::WriteMix, output.data(), 1200) == IOResult::Ok);
    assert(hal.stats().playbackDropped == 240 && hal.service(20));
    assert(usb.played.size() == 1920 && usb.played[0] > 0 && usb.played.back() == 1000000);
    assert(hal.doIOOperation(IOOperation::ReadInput, input.data(), 600) == IOResult::Ok);
    assert(input[0] == 0 && input[1] == 1 && input[2399] == 2399);
    assert(hal.setVolume(unityGain / 2));
    assert(hal.doIOOperation(IOOperation::WriteMix, output.data(), 700) == IOResult::Ok);
    usb.batch = 100;
    assert(hal.service(30) && hal.service(40) && hal.service(50));
    assert(usb.played.back() == 500000);
    assert(hal.doIOOperation(IOOperation::ReadInput, input.data(), 960) == IOResult::Ok);
    assert(input[0] >= 2400 && hal.stats().captureDropped > 0);
    AudioTimestamp time{};
    assert(hal.getZeroTimeStamp(1000000010, time));
    assert(time.hostNanoseconds == 1000000010 && time.sampleFrame == 48000 && time.seed == 1);
    assert(hal.stopIO() && hal.usbActive() && hal.stopIO() && !usb.active);
    assert(hal.doIOOperation(IOOperation::ReadInput, input.data(), 2) == IOResult::NotRunning);
}

void halDeviceRecoveryAndHandoff()
{
    Dsp dsp;
    Codec codec;
    Usb usb;
    codec.calibrate();
    DodgeCoreAudioHal27 hal(AudioMode::Device, &dsp.driver, &codec.driver, usb.io);
    assert(hal.startIO(100));
    codec.telemetry(100);
    std::array<int32_t, periodFrames * playbackChannels> output{};
    output.fill(1000000);
    assert(hal.doIOOperation(IOOperation::WriteMix, output.data(), periodFrames) == IOResult::Ok);
    assert(hal.service(200) && dsp.pending.size() == 5 && codec.amps[0]);
    const auto playbackReply = dsp.completePacket(dsp.pending[0]);
    assert(dsp.complete(playbackReply));
    const auto captureRequest = dsp.pending[1];
    const auto firstSample = dsp.offset(captureRequest) / sizeof(int32_t);
    dsp.memory[firstSample] = 123;
    dsp.memory[firstSample + 1] = 0x00fffffe; // -2 in a 24-bit container with zero padding.
    dsp.memory[firstSample + 3] = 456;
    assert(dsp.complete(dsp.completePacket(captureRequest, 1)) && hal.service(201));
    int32_t captured[]{0, 0, 0, 0};
    assert(hal.doIOOperation(IOOperation::ReadInput, captured, 1) == IOResult::Ok &&
           captured[0] == 123 && captured[1] == -2 && captured[3] == 456);
    dsp.blockPost = true;
    assert(hal.setUsbAttached(true) && hal.service(298) && hal.service(299) &&
           !hal.usbActive() && !codec.driver.quiet());
    dsp.blockPost = false;
    assert(hal.service(300) && !hal.usbActive());
    assert(dsp.complete(dsp.completePacket(dsp.pending.back())));
    usb.available = false;
    assert(!hal.service(301) && !hal.usbActive() && codec.amps[0]);
    usb.available = true;
    assert(hal.setUsbAttached(true) && hal.service(302) && hal.usbActive() && !codec.powered);
    assert(hal.setUsbAttached(false) && hal.service(303) && !hal.usbActive() && codec.powered);
    const auto stale = dsp.completePacket(dsp.pending.front());
    hal.subsystemRestart();
    dsp.ready = false;
    assert(!hal.service(400) && !codec.powered);
    int32_t input[]{1, 2, 3, 4};
    assert(hal.doIOOperation(IOOperation::ReadInput, input, 1) == IOResult::Ok && input[3] == 0);
    dsp.ready = true;
    assert(hal.service(500) && codec.powered && !dsp.complete(stale));
    assert(hal.stopIO() && !dsp.online);
}

void qemuSilentSink()
{
    DodgeCoreAudioHal27 missing(AudioMode::Device, nullptr, nullptr);
    assert(!missing.startIO(0));
    DodgeCoreAudioHal27 qemu(AudioMode::QemuSilent, nullptr, nullptr);
    assert(!qemu.setUsbAttached(true) && qemu.startIO(1) && qemu.service(2));
    int32_t buffer[]{1, 2, 3, 4};
    assert(qemu.doIOOperation(IOOperation::WriteMix, buffer, 2) == IOResult::Ok && buffer[3] == 4);
    assert(qemu.doIOOperation(IOOperation::ReadInput, buffer, 1) == IOResult::Ok);
    for (const auto sample : buffer)
        assert(sample == 0);
    assert(qemu.stats().playbackDropped == 0 && qemu.stats().silentCapture == 1);
    assert(qemu.doIOOperation(IOOperation::ReadInput, nullptr, 1) == IOResult::Invalid);
    assert(qemu.doIOOperation(IOOperation::ReadInput, nullptr, 0) == IOResult::Ok);
    assert(qemu.stopIO());
}

} // namespace

int main()
{
    constexpr struct { const char *name; void (*run)(); } cases[] = {
        {"AudioReach graph lifecycle and ordering", graphLifecycle},
        {"AudioReach rejected control and SSR replay", failedControlAndRestart},
        {"Playback DMA wraparound, completion ordering and watchdog", playbackDmaAndTimeout},
        {"Capture DMA partial reads and malformed completions", captureDmaAndValidation},
        {"SoundWire enumeration and dual Awinic stereo limiter and ramp", stereoLimiterAndRamp},
        {"Four DMIC bias, gain and delay-and-sum matrix", microphoneMatrix},
        {"HAL IOProc formats, controls, timestamps and USB ring wraparound", halUsbRingsAndControls},
        {"HAL live USB handoff, rollback and built-in SSR", halDeviceRecoveryAndHandoff},
        {"QEMU no-hardware silent sink and capture", qemuSilentSink},
    };
    unsigned passed = 0;
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
        ++passed;
    }
    std::printf("RESULT %u/%zu\n", passed, sizeof(cases) / sizeof(*cases));
}
