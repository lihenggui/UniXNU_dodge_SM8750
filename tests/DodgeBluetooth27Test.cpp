// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBtUserspaceBridge27.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>
#include <vector>

using namespace dodge::bt;

namespace {
struct Mock {
    std::mutex mutex;
    std::array<bool, 6> votes{};
    unsigned enables = 0, disables = 0, off = 0, failedRail = 6;
    bool clock = false, enabled = false, armed = false, holdingRx = false, resetDone = false;
    bool failWrite = false, failRate = false, failDisable = false;
    bool rejectFirmware = false, wrongAddress = false, wrongIdentity = false;
    bool skipSpeedReport = false, progressReport = false;
    unsigned rate = 0;
    uint64_t now = 0;
    uint8_t speedCode = 0;
    std::vector<unsigned> configured;
    std::vector<std::vector<uint8_t>> writes;
    std::deque<uint8_t> incoming;
    std::vector<uint8_t> patchDownloaded, nvmDownloaded;
    const std::array<uint8_t, 6> address{2, 4, 6, 8, 10, 12};
    static Mock &get(void *ptr) { return *static_cast<Mock *>(ptr); }

    static void lock(void *ptr) { get(ptr).mutex.lock(); }
    static void unlock(void *ptr) { get(ptr).mutex.unlock(); }
    static bool vote(void *ptr, Rail rail, bool enabled) {
        auto &m = get(ptr);
        const auto index = static_cast<unsigned>(rail);
        if ((enabled && index == m.failedRail) || (!enabled && m.failDisable))
            return false;
        assert(m.votes[index] != enabled);
        m.votes[index] = enabled;
        enabled ? ++m.enables : ++m.disables;
        return true;
    }

    static bool bt(void *ptr, unsigned pin, bool on) {
        assert(pin == peachEnablePmicPin);
        auto &m = get(ptr);
        if (on)
            assert(m.rate == 115200 && m.clock);
        m.enabled = on;
        if (!on) {
            m.incoming.clear();
            m.resetDone = false;
            m.patchDownloaded.clear();
            m.nvmDownloaded.clear();
        }
        return true;
    }
    static bool rf(void *ptr, bool on) { get(ptr).clock = on; return true; }
    static bool uart(void *ptr, const GeniUart &port, unsigned speed, bool flow) {
        auto &m = get(ptr);
        assert(port.base == 0x898000 && port.cts == 24 && port.rts == 25);
        assert(port.tx == 26 && port.rx == 27 && port.wakeByte == 0xfd && flow);
        if (speed == 115200) {
            assert(!m.enabled);
        } else {
            assert(m.enabled && m.holdingRx && m.rate == 115200 &&
                   (m.speedCode == 0x11 || m.speedCode == 0x0f));
            if (m.failRate)
                return false;
            if (!m.skipSpeedReport)
                m.complete(0xfc48, {1});
        }
        m.rate = speed;
        m.configured.push_back(speed);
        return true;
    }
    static bool hold(void *ptr, bool on) {
        auto &m = get(ptr);
        assert(on != m.holdingRx);
        m.holdingRx = on;
        return true;
    }
    static bool uartOff(void *ptr) {
        auto &m = get(ptr);
        assert(!m.enabled);
        ++m.off;
        m.rate = 0;
        m.holdingRx = false;
        return true;
    }
    static bool wake(void *ptr, unsigned pin, bool armed) {
        assert(pin == 27);
        get(ptr).armed = armed;
        return true;
    }
    static void delay(void *ptr, unsigned ms) { get(ptr).now += ms; }
    static uint64_t time(void *ptr) { return get(ptr).now; }

    void complete(uint16_t opcode, const std::vector<uint8_t> &payload) {
        const uint8_t prefix[]{4, 0x0e, uint8_t(3 + payload.size()), 1,
                               uint8_t(opcode), uint8_t(opcode >> 8)};
        incoming.insert(incoming.end(), std::begin(prefix), std::end(prefix));
        incoming.insert(incoming.end(), payload.begin(), payload.end());
    }
    static Status write(void *ptr, const uint8_t *p, size_t n) {
        auto &m = get(ptr);
        assert(m.enabled && n);
        if (m.failWrite)
            return Status::Io;
        m.writes.emplace_back(p, p + n);
        if (p[0] != 1) {
            if (m.resetDone && p[0] == 0xfd)
                m.incoming.push_back(0xfc);
            return Status::Ok;
        }
        assert(n >= 4 && n == 4u + p[3]);
        const uint16_t opcode = p[1] | uint16_t(p[2]) << 8;
        if (opcode == 0xfc48) {
            assert(n == 5 && m.rate == 115200 && m.holdingRx);
            m.speedCode = p[4];
        } else if (opcode == 0xfc00 && p[4] == 0x19) {
            assert(m.rate == 115200);
            m.complete(opcode, {0, 0x19, 12, 0x21, 0, 0, 0, 0, 0, 0, 2, 0, 2, 0x21,
                                uint8_t(m.wrongIdentity ? 0x41 : 0x40)});
        } else if (opcode == 0xfc00 && p[4] == 0x1e) {
            assert(n >= 7 && n == 6u + p[5] && p[5] <= 243 && m.rate > 115200);
            auto &target = m.patchDownloaded.size() < 260 ? m.patchDownloaded : m.nvmDownloaded;
            target.insert(target.end(), p + 6, p + n);
            if (&target == &m.patchDownloaded && target.size() == 243 && m.progressReport)
                m.complete(opcode, {1, 0x1e});
            if (&target == &m.nvmDownloaded || target.size() == 260)
                m.complete(opcode, {uint8_t(m.rejectFirmware), 0x1e});
        } else if (opcode == 0x0c03) {
            m.resetDone = true;
            m.complete(opcode, {0});
        } else if (opcode == 0x1009) {
            assert(m.resetDone);
            m.resetDone = false;
            std::vector<uint8_t> reply{0};
            reply.insert(reply.end(), m.address.begin(), m.address.end());
            if (m.wrongAddress)
                reply[1] ^= 1;
            m.complete(opcode, reply);
        }
        return Status::Ok;
    }
    static Status read(void *ptr, uint64_t deadline, uint8_t &byte) {
        auto &m = get(ptr);
        if (m.incoming.empty()) {
            m.now = deadline;
            return Status::Timeout;
        }
        byte = m.incoming.front();
        m.incoming.pop_front();
        return Status::Ok;
    }
    RailOps railOps() { return {this, lock, unlock, vote}; }
    BoardOps boardOps(bool present = true) {
        return {this, present, bt, rf, uart, hold, uartOff, wake, delay, write, read, time};
    }
};

struct Fixture {
    Mock mock;
    SharedRails rails{mock.railOps()};
    Board board{rails, mock.boardOps()};
    Hci hci{board};
    std::array<uint8_t, 260> patch{};
    std::vector<uint8_t> nvm{2, 0, 0, 0};

    Fixture() {
        patch[0] = 1;
        patch[2] = 1; // 256 bytes after the outer header.
        patch[5] = 1;
        patch[8] = 232;
        patch[12] = 1;
        patch[14] = 3; // ACK the final rampatch segment.
        patch[16] = 0x21;
        patch[19] = 2;
        patch[20] = 7;
        addTag(2, 6);
        addTag(17, 3);
        addTag(93, 195); // Place the IBS tag across the 243-byte segment boundary.
        addTag(27, 2);
        nvm[1] = uint8_t(nvm.size() - 4);
        nvm[2] = uint8_t((nvm.size() - 4) >> 8);
    }

    void addTag(uint8_t type, uint8_t size) {
        const auto old = nvm.size();
        nvm.resize(old + 12 + size);
        nvm[old] = type;
        nvm[old + 2] = size;
    }
    Firmware firmware() const {
        Firmware result{{patch.data(), patch.size()}, {nvm.data(), nvm.size()}, 0x40210200, {}};
        std::copy(mock.address.begin(), mock.address.end(), result.address);
        return result;
    }
    void start(Rate rate = Rate::M3_2) { assert(hci.start(firmware(), rate) == Status::Ok); }
};

void sharedRails() {
    Fixture f;
    assert(f.rails.acquire(Radio::Wifi) == Status::Ok);
    assert(f.rails.acquire(Radio::Wifi) == Status::Ok);
    f.start();
    assert(f.mock.enables == 6);
    assert(f.hci.stop() == Status::Ok && f.mock.disables == 0 && f.mock.off == 1);
    assert(f.rails.release(Radio::Wifi) == Status::Ok && f.mock.disables == 0);
    assert(f.rails.release(Radio::Wifi) == Status::Ok && f.mock.disables == 6);
    assert(f.rails.release(Radio::Wifi) == Status::Invalid);
    auto vote = [&f](Radio radio) {
        for (unsigned i = 0; i < 100; ++i) {
            assert(f.rails.acquire(radio) == Status::Ok);
            std::this_thread::yield();
            assert(f.rails.release(radio) == Status::Ok);
        }
    };
    std::thread wifi(vote, Radio::Wifi), bt(vote, Radio::Bluetooth);
    wifi.join();
    bt.join();
    assert(f.mock.enables == f.mock.disables);
}

void failedRail() {
    Fixture f;
    f.mock.failedRail = 3;
    assert(f.rails.acquire(Radio::Wifi) == Status::Io);
    assert(f.mock.enables == 3 && f.mock.disables == 3);
    f.mock.failedRail = 6;
    assert(f.rails.acquire(Radio::Wifi) == Status::Ok);
    f.mock.failDisable = true;
    assert(f.rails.release(Radio::Wifi) == Status::Io);
    assert(f.mock.enables == 9 && f.mock.disables == 3);
    f.mock.failDisable = false;
    assert(f.rails.acquire(Radio::Bluetooth) == Status::Ok);
    assert(f.mock.enables == 9 && f.rails.release(Radio::Bluetooth) == Status::Ok);
    assert(f.mock.disables == 9);
    f.start();
    f.mock.failDisable = true;
    assert(f.hci.stop() == Status::Io && f.mock.disables == 9);
    f.mock.failDisable = false;
    assert(f.hci.stop() == Status::Ok && f.mock.disables == 15);
}

void firmwareAndRates() {
    for (const auto rate : {Rate::M3_2, Rate::M4}) {
        Fixture f;
        const auto original = f.nvm;
        f.mock.skipSpeedReport = rate == Rate::M4;
        f.mock.progressReport = true;
        f.start(rate);
        assert((f.mock.configured == std::vector<unsigned>{115200, unsigned(rate)}));
        assert(f.mock.speedCode == (rate == Rate::M3_2 ? 0x11 : 0x0f));
        assert(std::equal(f.patch.begin(), f.patch.end(), f.mock.patchDownloaded.begin()));
        assert(f.mock.nvmDownloaded.size() == f.nvm.size() && original == f.nvm);
        const auto &edited = f.mock.nvmDownloaded;
        assert(std::equal(f.mock.address.begin(), f.mock.address.end(), edited.begin() + 16));
        assert(edited[35] == f.mock.speedCode && edited.back() == 1);
        assert(f.hci.stop() == Status::Ok);
    }
}

void firmwareErrors() {
    Fixture f;
    auto fw = f.firmware();
    fw.nvm.size--;
    assert(f.hci.start(fw, Rate::M4) == Status::Invalid && f.mock.writes.empty());
    std::fill(std::begin(fw.address), std::end(fw.address), 0xff);
    fw.nvm.size++;
    assert(f.hci.start(fw, Rate::M4) == Status::Invalid);
    f.mock.wrongIdentity = true;
    assert(f.hci.start(f.firmware(), Rate::M4) == Status::Protocol);
    f.mock.wrongIdentity = false;
    f.mock.rejectFirmware = true;
    assert(f.hci.recover(f.firmware(), Rate::M4) == Status::Timeout);
    f.mock.rejectFirmware = false;
    f.mock.wrongAddress = true;
    assert(f.hci.recover(f.firmware(), Rate::M4) == Status::Protocol);
    f.mock.wrongAddress = false;
    assert(f.hci.recover(f.firmware(), Rate::M4) == Status::Ok);
    assert(f.hci.stop() == Status::Ok);
}

void framingAndBackpressure() {
    Fixture f;
    f.start();
    const std::vector<std::vector<uint8_t>> packets{
        {2, 0x01, 0x20, 3, 0, 0xfc, 0xfd, 0xfe},
        {3, 1, 0, 2, 0xbb, 0xcc}, {4, 0x3e, 2, 0x02, 0x01},
        {5, 1, 0, 2, 0x40, 0xff, 0xfe}, {4, 0x0e, 0}};
    size_t used = 0;
    for (unsigned i = 0; i < 4; ++i) {
        const auto &packet = packets[i];
        for (const auto &byte : packet)
            assert(f.hci.ingest({&byte, 1}, used) == Status::Ok && used == 1);
    }
    const auto &last = packets.back();
    assert(f.hci.ingest({last.data(), last.size()}, used) == Status::Busy && used == 0);
    Packet packet;
    for (const auto &expected : packets) {
        assert(f.hci.receive(packet) == Status::Ok && packet.size == expected.size());
        assert(std::equal(expected.begin(), expected.end(), packet.data));
        assert(packet.leEvent() == (expected[0] == 4 && expected[1] == 0x3e));
        if (&expected == &packets.front())
            assert(f.hci.ingest({last.data(), last.size()}, used) == Status::Ok && used == last.size());
    }
    assert(f.hci.receive(packet) == Status::Busy);
    for (unsigned index : {0u, 1u, 3u, 0u}) {
        auto &frame = packets[index];
        assert(f.hci.submit({frame.data(), frame.size()}) == Status::Ok);
    }
    assert(f.hci.submit({packets[0].data(), packets[0].size()}) == Status::Busy);
    assert(f.hci.submit({packets[0].data(), 5}) == Status::Invalid);
    assert(f.hci.pump() == Status::Ok);
    assert(f.mock.writes.back() == packets[0]);
    assert(f.hci.stop() == Status::Ok);
}

void ibsAndRecovery() {
    Fixture f;
    f.start();
    assert(f.hci.sleep() == Status::Ok && f.mock.writes.back() == std::vector<uint8_t>{0xfe});
    const uint8_t acl[]{2, 1, 0, 0, 0}, peer[]{0xfe, 0xfd, 0xfc};
    assert(f.hci.submit({acl, sizeof(acl)}) == Status::Ok);
    assert(f.hci.pump() == Status::Busy && f.mock.writes.back() == std::vector<uint8_t>{0xfd});
    assert(f.hci.sleep() == Status::Busy);
    size_t used = 0;
    assert(f.hci.ingest({peer, 1}, used) == Status::Ok && f.mock.armed);
    assert(f.hci.ingest({peer + 1, 2}, used) == Status::Ok && !f.mock.armed);
    assert(f.mock.writes.back() == std::vector<uint8_t>{0xfc});
    assert(f.hci.pump() == Status::Ok && f.mock.writes.back().size() == sizeof(acl));
    assert(f.hci.sleep() == Status::Ok && f.hci.submit({acl, sizeof(acl)}) == Status::Ok);
    for (unsigned i = 0; i < 3; ++i) {
        assert(f.hci.pump() == Status::Busy);
        f.mock.now += 100;
    }
    assert(f.hci.pump() == Status::Timeout && !f.hci.ready());
    assert(f.hci.start(f.firmware(), Rate::M4) == Status::Busy);
    assert(f.rails.acquire(Radio::Wifi) == Status::Ok);
    f.mock.failRate = true;
    assert(f.hci.recover(f.firmware(), Rate::M4) == Status::Io);
    f.mock.failRate = false;
    assert(f.hci.recover(f.firmware(), Rate::M4) == Status::Ok && f.mock.disables == 0);
    const uint8_t bogus[]{2, 0, 0, 0xff, 0xff};
    assert(f.hci.ingest({bogus, sizeof(bogus)}, used) == Status::Protocol);
    assert(f.hci.recover(f.firmware(), Rate::M3_2) == Status::Ok);
    assert(f.hci.ingest({acl, 3}, used) == Status::Ok && f.hci.uartError() == Status::Io);
    assert(f.hci.recover(f.firmware(), Rate::M3_2) == Status::Ok);
    f.mock.failWrite = true;
    assert(f.hci.submit({acl, sizeof(acl)}) == Status::Ok && f.hci.pump() == Status::Io);
    assert(f.hci.stop() == Status::Ok && f.mock.disables == 0);
    assert(f.rails.release(Radio::Wifi) == Status::Ok && f.mock.disables == 6);
}

void audioBridge() {
    Fixture f;
    f.start();
    UserspaceBridge bridge(&f.hci);
    ControlReply reply{};
    ControlRequest request{ipcVersion, Operation::Query, sizeof(request), 0, {}};
    assert(bridge.control(request, reply) == Status::Ok && reply.state == BridgeState::Ready);
    request.operation = Operation::OpenAudio;
    const AudioMetadata configs[]{
        {48000, 128, AudioProfile::A2dp, AudioCodec::Sbc, 2, 16, 0},
        {16000, 120, AudioProfile::Hfp, AudioCodec::Msbc, 1, 16, 0},
        {24000, 240, AudioProfile::LeAudio, AudioCodec::Lc3, 1, 16, 0}};
    for (const auto &config : configs) {
        request.audio = config;
        assert(bridge.control(request, reply) == Status::Ok && reply.session);
        const auto id = reply.session;
        assert(bridge.control(request, reply) == Status::Busy);
        const auto stride = config.channels * 2u;
        std::vector<uint8_t> pcm(8192, 0), read(8192, 0);
        for (size_t i = 0; i < pcm.size(); ++i)
            pcm[i] = i % 251;
        size_t frames = 0;
        assert(bridge.writePcm(id, AudioDirection::Playback, {pcm.data(), pcm.size()}, frames) ==
               Status::Ok && frames == pcm.size() / stride);
        assert(bridge.writePcm(id, AudioDirection::Playback, {pcm.data(), stride}, frames) == Status::Busy);
        assert(bridge.readPcm(id, AudioDirection::Playback, read.data(), stride, frames) == Status::Ok);
        assert(bridge.writePcm(id, AudioDirection::Playback, {pcm.data(), stride}, frames) == Status::Ok);
        assert(bridge.readPcm(id, AudioDirection::Playback, read.data(), read.size(), frames) == Status::Ok);
        assert(std::equal(pcm.begin() + stride, pcm.end(), read.begin()));
        assert(std::equal(pcm.begin(), pcm.begin() + stride, read.end() - stride));
        assert(bridge.writePcm(id, AudioDirection::Capture, {pcm.data(), stride}, frames) ==
               (config.profile == AudioProfile::A2dp ? Status::Invalid : Status::Ok));
        request.operation = Operation::CloseAudio;
        request.session = id;
        assert(bridge.control(request, reply) == Status::Ok && !reply.session);
        assert(bridge.readPcm(id, AudioDirection::Playback, read.data(), read.size(), frames) == Status::Invalid);
        request.operation = Operation::OpenAudio;
        request.session = 0;
    }
    assert(bridge.control(request, reply) == Status::Ok);
    const auto previous = reply.session;
    assert(f.hci.recover(f.firmware(), Rate::M4) == Status::Ok);
    size_t frames = 0;
    const uint8_t pcm[]{0, 0};
    assert(bridge.writePcm(previous, AudioDirection::Playback, {pcm, sizeof(pcm)}, frames) ==
           Status::Invalid);
    const uint8_t packet[]{3, 1, 0, 0};
    assert(bridge.sendHci({packet, sizeof(packet)}) == Status::Ok);
    assert(f.hci.pump() == Status::Ok);
    assert(f.hci.stop() == Status::Ok);
}

void absentHardware() {
    Fixture f;
    Board absent(f.rails, f.mock.boardOps(false));
    Hci hci(absent);
    UserspaceBridge bridge(&hci);
    ControlReply reply{};
    ControlRequest request{ipcVersion, Operation::Query, sizeof(request), 0, {}};
    assert(hci.start(f.firmware(), Rate::M4) == Status::Unavailable);
    assert(bridge.control(request, reply) == Status::Ok && reply.state == BridgeState::Unavailable);
    request.operation = Operation::OpenAudio;
    assert(bridge.control(request, reply) == Status::Unavailable);
    request.version = 0;
    assert(bridge.control(request, reply) == Status::Invalid);
    assert(bridge.sendHci({}) == Status::Unavailable);
    assert(f.mock.enables == 0 && f.mock.writes.empty());
}
} // namespace

int main() {
    const struct { const char *name; void (*run)(); } cases[]{
        {"shared_wifi_bt_rails_and_concurrent_clients", sharedRails},
        {"regulator_rollback_and_retry", failedRail},
        {"geni_rates_flow_control_tlv_and_bd_addr", firmwareAndRates},
        {"firmware_validation_and_reply_errors", firmwareErrors},
        {"h4_acl_sco_le_iso_and_queue_backpressure", framingAndBackpressure},
        {"ibs_and_uart_recovery_with_wifi_active", ibsAndRecovery},
        {"btaudiohal_ipc_profiles_and_pcm_ring", audioBridge},
        {"qemu_no_bluetooth_fallback", absentHardware},
    };
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
    std::printf("RESULT %zu/%zu\n", std::size(cases), std::size(cases));
}
