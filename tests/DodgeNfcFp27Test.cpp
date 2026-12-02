// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeSn220Nfc27.h"
#include "DodgeUltrasonicFp27.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <deque>
#include <initializer_list>
#include <utility>
#include <vector>

using namespace dodge::nfcfp27;

struct geni_spi { unsigned phase{}, recovered{}; int fault{}; bool recoveryFails{}; };

namespace {

using Bytes = std::vector<uint8_t>;
using Packets = std::vector<Bytes>;

Bytes nci(uint8_t header, uint8_t opcode, Bytes payload) {
    assert(payload.size() <= 255);
    Bytes bytes{header, opcode, static_cast<uint8_t>(payload.size())};
    bytes.insert(bytes.end(), payload.begin(), payload.end());
    return bytes;
}

Bytes ok(uint8_t opcode) { return nci(0x41, opcode, {0}); }

struct NfcModel {
    struct Expectation { Bytes tx; Packets rx; };
    std::deque<Expectation> expected;
    std::deque<Bytes> pending;
    std::vector<unsigned> events;
    bool vbat{}, ven{}, failPayloadRead{};
    int failedGpio{-1};
    size_t cursor{};

    static unsigned gpioEvent(uint16_t gpio, bool high) { return gpio * 2 + high; }

    void expect(Bytes tx, Packets rx = {}) { expected.push_back({std::move(tx), std::move(rx)}); }

    void planInit(uint8_t version = 0x21) {
        expect(nci(0x20, 0, {1}), {nci(0x40, 0, {0}), nci(0x60, 0, {2, 1, version, 4, 2, 7, 9})});
        if ((version >> 4) == 2) {
            expect(nci(0x20, 1, {0, 0}),
                   {nci(0x40, 1, {0, 0, 0, 0, 0, 1, 0, 0, 255, 0, 0, 0, 0, 2, 1, 0, 2, 0})});
        }
    }

    void planDiscovery() {
        expect(nci(0x21, 0, {3, 2, 1, 1, 3, 1, 1, 4, 1, 2}), {ok(0)});
        expect(nci(0x21, 3, {3, 0, 1, 1, 1, 2, 1}), {ok(3)});
    }

    static Bytes activation(uint8_t protocol, uint8_t tech, uint8_t packetSize = 255,
                            uint8_t credits = 0xff, uint8_t id = 7) {
        const Bytes techParams[] = {
            {0x04, 0x00, 4, 0x11, 0x22, 0x33, 0x44, 1, 0x20},
            {11, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11},
            {1, 16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
        };
        const auto &parameters = techParams[tech];
        Bytes payload{id, static_cast<uint8_t>(protocol == 4 ? 2 : 1), protocol, tech,
                      packetSize, credits, static_cast<uint8_t>(parameters.size())};
        payload.insert(payload.end(), parameters.begin(), parameters.end());
        payload.insert(payload.end(), {tech, 0, 0, 0});
        return nci(0x61, 5, std::move(payload));
    }

    void polling(Sn220Nfc &controller) {
        planInit();
        assert(controller.powerOn() == Result::Ok);
        planDiscovery();
        assert(controller.startPolling(PollA | PollB | PollF) == Result::Ok);
        assert(expected.empty() && pending.empty());
    }

    void activate(Sn220Nfc &controller, uint8_t tech, uint8_t protocol, uint8_t packetSize = 255,
                  uint8_t credits = 0xff) {
        pending.push_back(activation(protocol, tech, packetSize, credits));
        Tag tag{};
        assert(controller.poll(tag) == Result::Ok);
        assert(tag.discoveryId == 7 && static_cast<uint8_t>(tag.technology) == tech &&
               static_cast<uint8_t>(tag.protocol) == protocol);
    }

    void apdu(Bytes cmd, Bytes response = {}, uint16_t sw = 0x9000) {
        response.push_back(static_cast<uint8_t>(sw >> 8));
        response.push_back(static_cast<uint8_t>(sw));
        expect(nci(0, 0, std::move(cmd)), {nci(0, 0, std::move(response))});
    }

    void selectNdef(bool writable) {
        apdu({0, 0xa4, 4, 0, 7, 0xd2, 0x76, 0, 0, 0x85, 1, 1, 0});
        apdu({0, 0xa4, 0, 0x0c, 2, 0xe1, 3});
        apdu({0, 0xb0, 0, 0, 7}, {0, 15, 0x20, 0, 8, 0, 4});
        apdu({0, 0xb0, 0, 7, 8}, {4, 6, 0xe1, 9, 0, 31, 0, static_cast<uint8_t>(writable ? 0 : 0xff)});
        apdu({0, 0xa4, 0, 0x0c, 2, 0xe1, 9});
    }

    NfcIo io(bool present = true, uint16_t download = 155) {
        return {this, present, download,
                [](void *ctx, uint16_t pin, bool high) {
                    auto &m = *static_cast<NfcModel *>(ctx);
                    m.events.push_back(gpioEvent(pin, high));
                    if (pin == m.failedGpio) return Result::Io;
                    if (pin == VenGpio) {
                        assert(!high || m.vbat);
                        m.ven = high;
                        if (!high) {
                            m.cursor = 0;
                            m.pending.clear();
                        }
                    }
                    if (pin == VbatGpio) m.vbat = high;
                    return Result::Ok;
                },
                [](void *ctx, uint16_t pin, uint32_t ms) {
                    auto &m = *static_cast<NfcModel *>(ctx);
                    assert(m.ven && m.vbat && pin == NfcIrqGpio && ms == 100);
                    m.events.push_back(1000);
                    return m.pending.empty() ? Result::Timeout : Result::Ok;
                },
                [](void *ctx, uint32_t ms) {
                    assert(ms == 20);
                    static_cast<NfcModel *>(ctx)->events.push_back(2000);
                },
                [](void *ctx, uint8_t address, const uint8_t *tx, size_t size) {
                    auto &m = *static_cast<NfcModel *>(ctx);
                    assert(m.ven && m.vbat && address == NfcAddress && !m.expected.empty());
                    m.events.push_back(3000);
                    assert(m.expected.front().tx == Bytes(tx, tx + size));
                    for (auto &packet : m.expected.front().rx) m.pending.push_back(std::move(packet));
                    m.expected.pop_front();
                    return Result::Ok;
                },
                [](void *ctx, uint8_t address, uint8_t *rx, size_t size) {
                    auto &m = *static_cast<NfcModel *>(ctx);
                    assert(m.ven && m.vbat && address == NfcAddress && !m.pending.empty());
                    m.events.push_back(4000);
                    const auto &packet = m.pending.front();
                    if (m.failPayloadRead && m.cursor) return Result::Timeout;
                    assert(size == (m.cursor ? packet.size() - 3 : 3));
                    std::copy_n(packet.data() + m.cursor, size, rx);
                    m.cursor += size;
                    if (m.cursor == packet.size()) {
                        m.pending.pop_front();
                        m.cursor = 0;
                    }
                    return Result::Ok;
                }};
    }
};

void nciBoot() {
    using M = NfcModel;
    NfcModel m;
    Sn220Nfc nfc(m.io());
    m.planInit();
    assert(nfc.powerOn() == Result::Ok);
    const std::vector<unsigned> first{
        M::gpioEvent(VenGpio, false), M::gpioEvent(155, false), M::gpioEvent(VbatGpio, true),
        2000, M::gpioEvent(VenGpio, true), 2000, 3000, 1000, 4000, 4000
    };
    assert(std::equal(first.begin(), first.end(), m.events.begin()));
    assert(m.expected.empty() && m.pending.empty() && nfc.state() == NfcState::Ready);
    assert(nfc.powerOn() == Result::Busy);
    m.events.clear();
    assert(nfc.powerOff() == Result::Ok);
    assert(m.events == (std::vector<unsigned>{M::gpioEvent(VenGpio, false), 2000,
                                             M::gpioEvent(155, false), M::gpioEvent(VbatGpio, false)}));
    assert(!m.vbat && !m.ven);
    NfcModel alternate;
    Sn220Nfc withoutDownload(alternate.io(true, NoDownloadGpio));
    alternate.planInit(0x20);
    assert(withoutDownload.powerOn() == Result::Ok && withoutDownload.powerOff() == Result::Ok);
    assert(std::find(alternate.events.begin(), alternate.events.end(),
                     M::gpioEvent(NoDownloadGpio, false)) == alternate.events.end());
    Sn220Nfc badPin(alternate.io(true, VenGpio));
    assert(badPin.powerOn() == Result::Invalid);
}

void discoveryAndSelect() {
    NfcModel m;
    Sn220Nfc nfc(m.io());
    m.polling(nfc);
    Tag tag{};
    assert(nfc.poll(tag) == Result::Timeout && nfc.state() == NfcState::Polling);
    m.pending.push_back(nci(0x61, 3, {7, 4, 1, 1, 0, 2}));
    m.pending.push_back(nci(0x61, 3, {8, 3, 2, 0, 0}));
    m.expect(nci(0x21, 4, {7, 4, 2}), {ok(4), m.activation(4, 1)});
    assert(nfc.poll(tag) == Result::Ok && tag.technology == Technology::B && tag.protocol == Protocol::IsoDep);
    assert(tag.technologySize == 12 && tag.technologyParameters[1] == 1);
    m.expect(nci(0x21, 6, {0}), {ok(6), nci(0x61, 6, {0, 0})});
    assert(nfc.stopPolling() == Result::Ok && nfc.state() == NfcState::Ready);
    m.planDiscovery();
    assert(nfc.startPolling(PollA | PollB | PollF) == Result::Ok);
    m.activate(nfc, 2, 3);
    const uint8_t payload[] = {0x04, 0x06, 0xaa};
    uint8_t out[8]{};
    size_t actual;
    m.expect(nci(0, 0, {0x04, 0x06, 0xaa}), {nci(0, 0, {0x04, 0x07, 0xbb, 0})});
    assert(nfc.transceive(payload, sizeof(payload), out, sizeof(out), actual) == Result::Ok);
    assert(actual == 3 && out[2] == 0xbb);
    assert(nfc.readNdef(out, sizeof(out), actual) == Result::Unsupported);
    assert(nfc.powerOff() == Result::Ok);
    assert(m.expected.empty());
}

void segmentedIsoDep() {
    NfcModel m;
    Sn220Nfc nfc(m.io());
    m.polling(nfc);
    m.activate(nfc, 0, 4, 3, 1);
    const uint8_t command[] = {0, 0xa4, 4, 0, 0};
    uint8_t response[8]{};
    size_t actual = 99;
    m.expect(nci(0x10, 0, {0, 0xa4, 4}), {nci(0x60, 6, {1, 0, 1})});
    m.expect(nci(0, 0, {0, 0}), {nci(0x10, 0, {0x12, 0x34}), nci(0, 1, {0x90, 0})});
    assert(nfc.transceive(command, sizeof(command), response, sizeof(response), actual) == Result::Ok);
    assert(actual == 4 && response[0] == 0x12 && response[2] == 0x90);
    m.expect(nci(0, 0, {0}), {nci(0, 1, {0x90, 0})});
    response[0] = 0xaa;
    assert(nfc.transceive(command, 1, response, 1, actual) == Result::NoSpace);
    assert(actual == 0 && response[0] == 0xaa);
    m.expect(nci(0, 0, {0}), {nci(0x61, 6, {3, 1})});
    assert(nfc.transceive(command, 1, response, sizeof(response), actual) == Result::TagLost);
    assert(nfc.state() == NfcState::Polling);
    assert(nfc.powerOff() == Result::Ok);
}

void ndefReadWrite() {
    NfcModel m;
    Sn220Nfc nfc(m.io());
    m.polling(nfc);
    m.activate(nfc, 0, 4);
    const uint8_t ndef[] = {0xd1, 1, 7, 'T', 2, 'e', 'n', 't', 'e', 's', 't'};
    uint8_t read[32]{};
    size_t count = 99;
    m.selectNdef(true);
    m.apdu({0, 0xb0, 0, 0, 2}, {0, sizeof(ndef)});
    m.apdu({0, 0xb0, 0, 2, 8}, Bytes(ndef, ndef + 8));
    m.apdu({0, 0xb0, 0, 10, 3}, Bytes(ndef + 8, ndef + sizeof(ndef)));
    assert(nfc.readNdef(read, sizeof(read), count) == Result::Ok && count == sizeof(ndef));
    assert(std::equal(ndef, ndef + sizeof(ndef), read));
    m.selectNdef(true);
    m.apdu({0, 0xd6, 0, 0, 2, 0, 0});
    m.apdu({0, 0xd6, 0, 2, 4, 0xd1, 1, 7, 'T'});
    m.apdu({0, 0xd6, 0, 6, 4, 2, 'e', 'n', 't'});
    m.apdu({0, 0xd6, 0, 10, 3, 'e', 's', 't'});
    m.apdu({0, 0xd6, 0, 0, 2, 0, sizeof(ndef)});
    assert(nfc.writeNdef(ndef, sizeof(ndef)) == Result::Ok);
    m.selectNdef(false);
    assert(nfc.writeNdef(ndef, sizeof(ndef)) == Result::Rejected);
    m.selectNdef(true);
    m.apdu({0, 0xd6, 0, 0, 2, 0, 0});
    m.apdu({0, 0xd6, 0, 2, 4, 0xd1, 1, 7, 'T'}, {}, 0x6982);
    assert(nfc.writeNdef(ndef, sizeof(ndef)) == Result::Rejected);
    m.selectNdef(true);
    m.apdu({0, 0xb0, 0, 0, 2}, {0, 255});
    assert(nfc.readNdef(read, sizeof(read), count) == Result::Protocol && count == 0);
    assert(m.expected.empty() && nfc.powerOff() == Result::Ok);
}

void nciRecovery() {
    NfcModel m;
    Sn220Nfc nfc(m.io());
    m.planInit(0x11);
    assert(nfc.powerOn() == Result::Unsupported && nfc.state() == NfcState::Off);
    m.polling(nfc);
    m.pending.push_back(nci(0x61, 5, {7, 2, 4, 0, 3, 0xff, 200, 0, 0, 0, 0}));
    Tag tag{};
    assert(nfc.poll(tag) == Result::Protocol);
    assert(nfc.state() == NfcState::Off && !m.ven && !m.vbat);
    m.polling(nfc);
    m.failPayloadRead = true;
    m.pending.push_back(m.activation(4, 0));
    assert(nfc.poll(tag) == Result::Io && nfc.state() == NfcState::Off);
    m.failPayloadRead = false;
    m.polling(nfc);
    m.activate(nfc, 0, 4, 32, 0);
    uint8_t byte = 0;
    size_t count = 0;
    assert(nfc.transceive(&byte, 1, &byte, 1, count) == Result::Timeout && nfc.state() == NfcState::Off);
    m.polling(nfc);
    m.failedGpio = VenGpio;
    assert(nfc.powerOff() == Result::Fault && nfc.state() == NfcState::Fault);
    assert(nfc.powerOn() == Result::Busy);
    m.failedGpio = -1;
    assert(nfc.powerOff() == Result::Ok && nfc.state() == NfcState::Off);
}

struct CoreNfcModel {
    std::vector<Tag> tags;
    std::vector<Result> invalidations;
    CoreNfcEvents events() {
        return {this, [](void *ctx, const Tag &tag) { static_cast<CoreNfcModel *>(ctx)->tags.push_back(tag); },
                [](void *ctx, Result why) { static_cast<CoreNfcModel *>(ctx)->invalidations.push_back(why); }};
    }
};

void coreNfc() {
    NfcModel m;
    CoreNfcModel events;
    Sn220Nfc controller(m.io());
    CoreNfcBridge bridge(controller, events.events()), other(controller, {});
    m.planInit();
    m.planDiscovery();
    assert(bridge.begin(PollA | PollB | PollF) == Result::Ok);
    assert(other.begin(PollA) == Result::Busy);
    assert(bridge.poll() == Result::Timeout && events.invalidations.empty());
    m.pending.push_back(m.activation(4, 0));
    assert(bridge.poll() == Result::Ok && events.tags.size() == 1 && events.tags[0].discoveryId == 7);
    m.expect(nci(0, 0, {0xff}), {nci(0x61, 6, {0, 1})});
    uint8_t byte = 0xff;
    size_t count;
    assert(bridge.transceive(&byte, 1, &byte, 1, count) == Result::TagLost);
    assert(events.invalidations == (std::vector<Result>{Result::TagLost}));
    assert(bridge.poll() == Result::Unavailable && bridge.end() == Result::Ok);
    assert(controller.state() == NfcState::Off && m.expected.empty());
}

constexpr FpProfile FpTestProfile{
    {{{1}, 1}, 2, {0x80, 0x40}, {0xff, 0xf0}},
    {{{2}, 1}, 1, {0}, {0xff}},
    {{{3}, 1}, 1, {0xaa}, {0xff}},
    {{4}, 1}, 16, 1200, 3000, 60
};

struct FpModel {
    std::vector<unsigned> events;
    uint64_t clock{100};
    bool active{}, powered{}, resetAsserted{}, masked{};
    bool wrongId{}, failRailOff{}, failRead{}, keepIrq{};

    FingerprintIo io(bool present = true) {
        return {this, present,
                [](void *ctx, bool on, uint32_t uv, uint32_t ua) {
                    auto &m = *static_cast<FpModel *>(ctx);
                    assert(uv == 3008000 && ua == 150000 && m.resetAsserted && m.masked);
                    m.events.push_back(on ? 110 : 111);
                    if (!on && m.failRailOff) return Result::Io;
                    m.powered = on;
                    if (!on) m.active = false;
                    return Result::Ok;
                },
                [](void *ctx, uint16_t pin, bool asserted) {
                    assert(pin == 78);
                    auto &m = *static_cast<FpModel *>(ctx);
                    m.events.push_back(asserted ? 120 : 121);
                    m.resetAsserted = asserted;
                    return Result::Ok;
                },
                [](void *ctx, uint16_t pin, bool masked) {
                    assert(pin == 99);
                    auto &m = *static_cast<FpModel *>(ctx);
                    m.events.push_back(masked ? 130 : 131);
                    m.masked = masked;
                    return Result::Ok;
                },
                [](void *ctx, uint16_t pin, bool &active) {
                    assert(pin == 99);
                    active = static_cast<FpModel *>(ctx)->active;
                    return Result::Ok;
                },
                [](void *ctx, const uint8_t *tx, size_t txSize, uint8_t *rx, size_t rxSize) {
                    auto &m = *static_cast<FpModel *>(ctx);
                    assert(m.powered && !m.resetAsserted && txSize == 1);
                    m.events.push_back(200 + tx[0]);
                    switch (tx[0]) {
                    case 1:
                        assert(rxSize == 2 && m.masked);
                        rx[0] = m.wrongId ? 1 : 0x80;
                        rx[1] = 0x4f;
                        break;
                    case 2:
                        assert(rxSize == 1 && m.masked);
                        rx[0] = 0;
                        break;
                    case 3:
                        assert(rxSize == 1 && !m.masked);
                        rx[0] = 0xaa;
                        break;
                    case 4:
                        assert(rxSize == FpTestProfile.frameBytes && m.masked && m.active);
                        for (size_t i = 0; i < rxSize; ++i) rx[i] = static_cast<uint8_t>(i + 1);
                        m.active = m.keepIrq;
                        if (m.failRead) return Result::Io;
                        break;
                    default:
                        assert(false);
                    }
                    return Result::Ok;
                },
                [](void *ctx, uint32_t us) { static_cast<FpModel *>(ctx)->events.push_back(us); },
                [](void *ctx) { return static_cast<FpModel *>(ctx)->clock; }};
    }
};

void geniExchange() {
    geni_spi model{};
    GeniSpiLink link{
        &model,
        [](geni_spi *spi, const uint8_t *tx, uint8_t *rx, size_t size, int keepCs) {
            if (spi->phase++ == 0) {
                assert(tx && !rx && size == 1 && tx[0] == 0x13 && keepCs == 1);
                return 0;
            }
            assert(!tx && rx && size == 2 && !keepCs);
            rx[0] = 0x81;
            rx[1] = 0x82;
            return spi->fault;
        },
        [](geni_spi *spi) {
            ++spi->recovered;
            return spi->recoveryFails ? Result::Io : Result::Ok;
        }
    };
    const uint8_t tx = 0x13;
    uint8_t reply[2]{};
    assert(link.exchange(nullptr, 1, reply, sizeof(reply)) == Result::Invalid);
    assert(link.exchange(&tx, 1, reply, sizeof(reply)) == Result::Ok);
    assert(reply[0] == 0x81 && reply[1] == 0x82 && !model.recovered);
    model.phase = 0;
    model.fault = -110;
    assert(link.exchange(&tx, 1, reply, sizeof(reply)) == Result::Timeout && model.recovered == 1);
    model.phase = 0;
    model.recoveryFails = true;
    assert(link.exchange(&tx, 1, reply, sizeof(reply)) == Result::Fault && model.recovered == 2);
}

void fingerprintCapture() {
    FpModel m;
    uint8_t scratch[16]{}, out[16]{};
    size_t n = 0;
    UltrasonicFp fp(m.io(), FpTestProfile, scratch, sizeof(scratch));
    assert(fp.powerOn() == Result::Ok && fp.state() == FpState::Idle);
    assert(m.events == (std::vector<unsigned>{130, 120, 110, 1200, 121, 3000, 201}));
    assert(fp.beginCapture() == Result::Busy);
    assert(fp.calibrate() == Result::Ok && fp.beginCapture() == Result::Ok);
    assert(fp.beginCapture() == Result::Busy && fp.onIrq() == Result::Busy);
    m.active = true;
    assert(fp.onIrq() == Result::Ok && fp.state() == FpState::FrameReady && m.masked);
    assert(fp.takeCapture(out, 15, n) == Result::NoSpace && n == 0);
    assert(fp.takeCapture(scratch, sizeof(scratch), n) == Result::Invalid);
    assert(fp.takeCapture(out, sizeof(out), n) == Result::Ok && n == 16);
    for (size_t i = 0; i < sizeof(scratch); ++i) assert(!scratch[i] && out[i] == i + 1);
    assert(fp.takeCapture(out, sizeof(out), n) == Result::Unavailable && n == 0);
    assert(fp.beginCapture() == Result::Ok);
    m.active = true;
    assert(fp.onIrq() == Result::Ok && fp.discardCapture() == Result::Ok);
    assert(std::all_of(std::begin(scratch), std::end(scratch), [](auto byte) { return byte == 0; }));
    m.events.clear();
    assert(fp.powerOff() == Result::Ok && fp.state() == FpState::Off && !m.powered);
    assert(m.events == (std::vector<unsigned>{130, 120, 111}));
}

void fingerprintRecovery() {
    FpModel m;
    uint8_t scratch[16]{};
    UltrasonicFp fp(m.io(), FpTestProfile, scratch, sizeof(scratch));
    m.wrongId = true;
    assert(fp.powerOn() == Result::Protocol && !m.powered);
    m.wrongId = false;
    assert(fp.powerOn() == Result::Ok && fp.calibrate() == Result::Ok);
    m.active = true;
    assert(fp.beginCapture() == Result::Protocol && fp.state() == FpState::Off);
    assert(fp.powerOn() == Result::Ok && fp.calibrate() == Result::Ok && fp.beginCapture() == Result::Ok);
    m.clock += 59;
    assert(fp.service() == Result::Ok);
    ++m.clock;
    assert(fp.service() == Result::Timeout && fp.state() == FpState::Off);
    assert(fp.powerOn() == Result::Ok && fp.calibrate() == Result::Ok && fp.beginCapture() == Result::Ok);
    m.active = m.failRead = m.failRailOff = true;
    assert(fp.onIrq() == Result::Fault && fp.state() == FpState::Fault);
    assert(std::all_of(std::begin(scratch), std::end(scratch), [](auto byte) { return byte == 0; }));
    m.failRailOff = false;
    assert(fp.powerOff() == Result::Ok && !m.powered);
    FpProfile unknown{};
    UltrasonicFp absentProfile(m.io(), unknown, scratch, sizeof(scratch));
    assert(absentProfile.powerOn() == Result::Unsupported);
}

void trustBoundary() {
    constexpr BiometricUse useCases[] = {BiometricUse::TouchId, BiometricUse::FaceId, BiometricUse::DeviceUnlock,
                                          BiometricUse::ApplePay, BiometricUse::BiometricKit,
                                          static_cast<BiometricUse>(255)};
    FpModel m;
    uint8_t scratch[16]{}, captured[16]{};
    size_t n = 0;
    UltrasonicFp fp(m.io(), FpTestProfile, scratch, sizeof(scratch));
    assert(fp.powerOn() == Result::Ok && fp.calibrate() == Result::Ok && fp.beginCapture() == Result::Ok);
    m.active = true;
    assert(fp.onIrq() == Result::Ok && fp.takeCapture(captured, sizeof(captured), n) == Result::Ok);
    const uint8_t forged[] = {'S', 'E', 'P', 'O', 'K', 1, 0xaa, 0x55};
    for (auto use : useCases) {
        assert(authorizeAppleBiometric(use, nullptr, 0) == Result::Denied);
        assert(authorizeAppleBiometric(use, nullptr, SIZE_MAX) == Result::Denied);
        assert(authorizeAppleBiometric(use, forged, sizeof(forged)) == Result::Denied);
        assert(authorizeAppleBiometric(use, captured, n) == Result::Denied);
    }
    assert(fp.powerOff() == Result::Ok);
}

void noHardware() {
    NfcModel nfcModel;
    FpModel fpModel;
    CoreNfcModel events;
    Sn220Nfc nfc(nfcModel.io(false));
    CoreNfcBridge bridge(nfc, events.events());
    UltrasonicFp fp(fpModel.io(false), FpTestProfile, nullptr, 0);
    assert(bridge.begin(PollA) == Result::Unavailable);
    assert(bridge.poll() == Result::Unavailable && bridge.end() == Result::Ok);
    assert(fp.powerOn() == Result::Unavailable && fp.calibrate() == Result::Unavailable);
    assert(fp.beginCapture() == Result::Unavailable && fp.onIrq() == Result::Unavailable);
    assert(fp.powerOff() == Result::Ok);
    assert(nfcModel.events.empty() && fpModel.events.empty());
    assert(events.invalidations == (std::vector<Result>{Result::Unavailable}) && events.tags.empty());
}

} // namespace

int main() {
    const std::pair<const char *, void (*)()> cases[] = {
        {"SN220T VEN/VBAT/DWL_REQ sequence, IRQ reads and NCI 2.x initialization", nciBoot},
        {"Type A/B/F RF discovery, selection and Type F frame exchange", discoveryAndSelect},
        {"ISO-DEP data fragmentation, credits, overflow and tag removal", segmentedIsoDep},
        {"Type 4 NDEF read/write chunks, access checks and interrupted write", ndefReadWrite},
        {"NCI version, malformed packet, I2C/IRQ failure and power recovery", nciRecovery},
        {"Core NFC session event delivery and invalidation", coreNfc},
        {"GENI SPI command/read chip-select ownership and timeout recovery", geniExchange},
        {"ultrasonic fingerprint calibration, SPI/IRQ capture and zeroization", fingerprintCapture},
        {"fingerprint identity, stale IRQ, timeout, partial SPI and rail faults", fingerprintRecovery},
        {"SEP/BiometricKit and Apple Pay reject capture and forged claims", trustBoundary},
        {"QEMU without NFC or fingerprint hardware", noHardware},
    };
    for (const auto &[name, run] : cases) {
        run();
        std::printf("PASS %s\n", name);
    }
    std::printf("RESULT %zu/%zu\n", std::size(cases), std::size(cases));
}
