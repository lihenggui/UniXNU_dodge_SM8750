// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

using namespace std::chrono_literals;
template <class Check> static void eventually(Check check) {
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (!check()) {
        assert(std::chrono::steady_clock::now() < deadline);
        std::this_thread::sleep_for(2ms);
    }
}

#if defined(DODGE_TEST_AUDIO) || defined(DODGE_TEST_BLUETOOTH)
#include "../userspace/DodgeAudioHal27/DodgeAudioPlugIn.h"

namespace {
struct TestAudio {
    std::atomic<bool> present{false}, connected{false}, muted{false}, usb{false};
    std::atomic<unsigned> opens{0}, closes{0}, outputFrames{0}, gain{0}, changes{0};
    dodge::hal::Format format{};
};
TestAudio transport;

bool audioOpen(void *, dodge::hal::Format format) {
    if (!transport.present)
        return false;
    transport.format = format;
    transport.connected = true;
    ++transport.opens;
    return true;
}
void audioClose(void *) {
    transport.connected = false;
    ++transport.closes;
}
bool audioExchange(void *, dodge::hal::Controls controls, const void *pcm, unsigned frames,
                   void *capture, unsigned capacity, unsigned &received) {
    if (!transport.present)
        return false;
    transport.gain = controls.volumeQ16;
    transport.muted = controls.mute;
    transport.usb = controls.usb;
    assert(pcm && capture && capacity <= dodge::hal::chunkFrames);
    transport.outputFrames += frames;
    received = capacity ? 1 : 0;
    if (received) {
        const int32_t sample = 54321;
        const int16_t btSample = -2345;
        auto *data = static_cast<uint8_t *>(capture);
        const auto width = transport.format.sampleBytes();
        for (unsigned i = 0; i < transport.format.input; ++i)
            std::memcpy(data + i * width, width == 4 ? static_cast<const void *>(&sample) : &btSample, width);
    }
    return true;
}
OSStatus changed(AudioServerPlugInHostRef, AudioObjectID, UInt32 count, const AudioObjectPropertyAddress *addresses) {
    assert(count && addresses);
    ++transport.changes;
    return 0;
}
AudioServerPlugInHostInterface callbacks{changed, nullptr, nullptr, nullptr, nullptr};

AudioObjectPropertyAddress address(UInt32 selector, UInt32 scope = kAudioObjectPropertyScopeGlobal) {
    return {selector, scope, 0};
}
template <class T>
T property(AudioServerPlugInDriverRef ref, AudioObjectID id, UInt32 selector, UInt32 scope = kAudioObjectPropertyScopeGlobal) {
    auto a = address(selector, scope);
    UInt32 bytes = 0, written = 0;
    assert((*ref)->HasProperty(ref, id, 0, &a));
    assert(!(*ref)->GetPropertyDataSize(ref, id, 0, &a, 0, nullptr, &bytes) && bytes == sizeof(T));
    T result{};
    assert(!(*ref)->GetPropertyData(ref, id, 0, &a, 0, nullptr, bytes, &written, &result));
    assert(written == sizeof(T));
    return result;
}

template <typename PCM>
void checkAudio(AudioServerPlugInDriverRef ref, AudioObjectID id, unsigned rate, unsigned bits,
                unsigned playback, unsigned capture) {
    const auto &v = **ref;
    assert(property<Float64>(ref, id, kAudioDevicePropertyNominalSampleRate) == rate);
    const auto out = property<AudioStreamBasicDescription>(ref, id + 1, kAudioStreamPropertyPhysicalFormat);
    assert(out.mSampleRate == rate && out.mBitsPerChannel == bits && out.mChannelsPerFrame == playback);
    assert(out.mBytesPerFrame == sizeof(PCM) * playback);
    assert(property<AudioObjectID>(ref, id, kAudioDevicePropertyStreams, kAudioObjectPropertyScopeOutput) == id + 1);
    if (capture) {
        const auto in = property<AudioStreamBasicDescription>(ref, id + 2, kAudioStreamPropertyPhysicalFormat);
        assert(in.mChannelsPerFrame == capture && in.mBytesPerFrame == capture * sizeof(PCM));
    } else {
        auto a = address(kAudioStreamPropertyPhysicalFormat);
        assert(!v.HasProperty(ref, id + 2, 0, &a));
    }
    auto volume = address(kAudioLevelControlPropertyScalarValue);
    auto mute = address(kAudioBooleanControlPropertyValue);
    Boolean writable = false;
    assert(!v.IsPropertySettable(ref, id + 3, 0, &volume, &writable) && writable);
    Float32 value = 0.375f;
    assert(!v.SetPropertyData(ref, id + 3, 0, &volume, 0, nullptr, sizeof(value), &value));
    assert(property<Float32>(ref, id + 3, volume.mSelector) == value);
    value = NAN;
    assert(v.SetPropertyData(ref, id + 3, 0, &volume, 0, nullptr, sizeof(value), &value) != 0);
    UInt32 one = 1;
    assert(v.SetPropertyData(ref, id + 4, 0, &mute, 0, nullptr, sizeof(one) - 1, &one) != 0);
    assert(!v.SetPropertyData(ref, id + 4, 0, &mute, 0, nullptr, sizeof(one), &one));
    assert(property<UInt32>(ref, id + 4, mute.mSelector) == 1);

    auto route = address(dodge::hal::usbRoute);
    if (bits == 24) {
        const CFBooleanRef usb = kCFBooleanTrue;
        assert(!v.SetPropertyData(ref, id, 0, &route, 0, nullptr, sizeof(usb), &usb));
        assert(property<CFBooleanRef>(ref, id, route.mSelector) == kCFBooleanTrue);
    } else {
        assert(!v.HasProperty(ref, id, 0, &route));
    }
    UInt32 wrongBytes = 13, output = 0x11223344;
    assert(v.GetPropertyData(ref, id + 4, 0, &mute, 0, nullptr, 1, &wrongBytes, &output) != 0);
    assert(wrongBytes == 0 && output == 0x11223344);
    std::puts("PASS CoreAudio format, ownership, controls and size validation");

    const auto ioRead = kAudioServerPlugInIOOperationReadInput;
    const auto ioWrite = kAudioServerPlugInIOOperationWriteMix;
    const auto ioConvert = kAudioServerPlugInIOOperationConvertMix;
    Boolean will = false, inPlace = false;
    assert(!v.WillDoIOOperation(ref, id, 11, ioRead, &will, &inPlace) && will == !!capture && inPlace);
    assert(!v.WillDoIOOperation(ref, id, 11, ioConvert, &will, &inPlace) && will && !inPlace);
    PCM input[8], mixed[4]{};
    Float32 canonical[4] = {1.1f, -1.1f, NAN, 0.5f};
    constexpr UInt32 testFrames = 2;
    assert(v.DoIOOperation(ref, id, id + 1, 11, ioWrite, testFrames, nullptr, mixed, nullptr) != 0);
    unsigned previousOpens = transport.opens;
    assert(v.StopIO(ref, id, 11) != 0);
    assert(!v.StartIO(ref, id, 11) && !v.StartIO(ref, id, 12));
    assert(!v.BeginIOOperation(ref, id, 11, ioConvert, testFrames, nullptr));
    assert(!v.DoIOOperation(ref, id, id + 1, 11, ioConvert, testFrames, nullptr, canonical, mixed));
    assert(!v.EndIOOperation(ref, id, 11, ioConvert, testFrames, nullptr));
    const int32_t scale = 1 << (bits - 1);
    assert(mixed[0] == scale - 1);
    if (playback == 2)
        assert(mixed[1] == -scale && mixed[2] == 0 && mixed[3] == scale / 2);
    if (capture) {
        input[0] = 12;
        assert(!v.DoIOOperation(ref, id, id + 2, 11, ioRead, testFrames, nullptr, input, nullptr));
        for (unsigned i = 0; i < testFrames * capture; ++i)
            assert(!input[i]);
    }
    assert(transport.opens == previousOpens);
    Float64 sample = -1;
    UInt64 ticks = 0, seed = 0;
    eventually([&] { return !v.GetZeroTimeStamp(ref, id, 11, &sample, &ticks, &seed); });
    assert(sample >= 0 && ticks && seed);
    std::puts("PASS CoreAudio StartIO, conversion, timestamps and silent fallback");

    transport.present = true;
    eventually([&] { return transport.connected && transport.muted && transport.gain == 24576; });
    assert(transport.opens == previousOpens + 1);
    const unsigned sent = transport.outputFrames;
    eventually([&] {
        assert(!v.DoIOOperation(ref, id, id + 1, 11, ioWrite, testFrames, nullptr, mixed, nullptr));
        return transport.outputFrames > sent;
    });
    if (capture) {
        eventually([&] {
            assert(!v.DoIOOperation(ref, id, id + 2, 11, ioRead, testFrames, nullptr, input, nullptr));
            return input[0] != 0;
        });
        assert(input[0] == (bits == 24 ? 54321 : -2345));
    }
    if (bits == 24) {
        assert(transport.usb);
        const CFBooleanRef internal = kCFBooleanFalse;
        assert(!v.SetPropertyData(ref, id, 0, &route, 0, nullptr, sizeof(internal), &internal));
        eventually([&] { return !transport.usb; });
    }
    transport.present = false;
    eventually([&] { return !transport.connected; });
    if (capture) {
        assert(!v.DoIOOperation(ref, id, id + 2, 11, ioRead, testFrames, nullptr, input, nullptr));
        // A callback racing link-loss may consume the previous captured period.
        eventually([&] {
            assert(!v.DoIOOperation(ref, id, id + 2, 11, ioRead, testFrames, nullptr, input, nullptr));
            return input[0] == 0;
        });
    }
    assert(!v.StopIO(ref, id, 11));
    assert(property<UInt32>(ref, id, kAudioDevicePropertyDeviceIsRunning) == 1);
    assert(!v.StopIO(ref, id, 12));
    assert(property<UInt32>(ref, id, kAudioDevicePropertyDeviceIsRunning) == 0);
    std::puts("PASS CoreAudio hardware reconnect, PCM exchange and StopIO");
}
} // namespace

dodge::hal::AudioLink dodge::hal::audioLink(unsigned) {
    return {nullptr, audioOpen, audioClose, audioExchange};
}

static void audioTests() {
#ifdef DODGE_TEST_AUDIO
    auto factory = DodgeAudioPlugInFactory;
#else
    auto factory = DodgeBTAudioPlugInFactory;
#endif
    assert(!factory(nullptr, IUnknownUUID));
    auto ref = static_cast<AudioServerPlugInDriverRef>(factory(nullptr, kAudioServerPlugInTypeUUID));
    assert(ref && (*ref)->AddRef(ref) == 2);
    LPVOID queried = nullptr;
    assert((*ref)->QueryInterface(ref, CFUUIDGetUUIDBytes(kAudioServerPlugInDriverInterfaceUUID), &queried) == S_OK);
    assert(queried == ref && (*ref)->Release(ref) == 2);
    assert((*ref)->QueryInterface(ref, {}, &queried) == E_NOINTERFACE && !queried);
    assert(!(*ref)->Initialize(ref, &callbacks) && !(*ref)->Initialize(ref, &callbacks));
    std::puts("PASS AudioServerPlugIn factory, IUnknown and Initialize");

#ifdef DODGE_TEST_AUDIO
    assert(property<AudioObjectID>(ref, kAudioObjectPlugInObject, kAudioPlugInPropertyDeviceList) == 2);
    checkAudio<int32_t>(ref, 2, 48000, 24, 2, 4);
#else
    const auto ids = property<std::array<AudioObjectID, 3>>(ref, kAudioObjectPlugInObject, kAudioPlugInPropertyDeviceList);
    assert((ids == std::array<AudioObjectID, 3>{2, 7, 12}));
    checkAudio<int16_t>(ref, 7, 16000, 16, 1, 1);
    assert(property<AudioStreamBasicDescription>(ref, 3, kAudioStreamPropertyPhysicalFormat).mChannelsPerFrame == 2);
    assert(property<AudioStreamBasicDescription>(ref, 14, kAudioStreamPropertyPhysicalFormat).mSampleRate == 48000);
    std::puts("PASS A2DP, HFP and LE Audio CoreAudio object enumeration");
#endif
    assert(transport.changes >= 4);
    assert((*ref)->Release(ref) == 1 && (*ref)->Release(ref) == 0 && (*ref)->Release(ref) == 0);
}
#endif

#ifdef DODGE_TEST_WIFI
#include "../userspace/DodgeWifiUserspace27/DodgeWifi27.h"
extern "C" {
#include "nw_control_client.h"
int dodge_wifi_supervisor(int argc, char **argv);
}
#include <cerrno>
#include <csignal>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void wifiWire() {
    int sockets[2];
    assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sockets));
    auto client = nw_control_client_from_fd(sockets[0], 12);
    assert(client && nw_control_client_session(client) == 12);
    std::thread server([&] {
        auto fd = sockets[1];
        uint8_t bytes[512];
        nw_control_view view{};
        nw_control_builder builder{};
        const unsigned operations[] = {NW_CONTROL_INFO, NW_CONTROL_SCAN, NW_CONTROL_AUTHENTICATE,
                                       NW_CONTROL_ASSOCIATE, NW_CONTROL_DEAUTHENTICATE};
        for (unsigned operation : operations) {
            const auto size = recv(fd, bytes, sizeof(bytes), 0);
            assert(size >= NW_CONTROL_HEADER_SIZE && !nw_control_decode(bytes, size, &view));
            assert(view.header.kind == NW_CONTROL_REQUEST && view.header.operation == operation &&
                   view.header.session == 12 && view.header.generation == (operation == NW_CONTROL_INFO ? 0 : 9));
            uint32_t sequence = view.header.sequence;
            if (operation == NW_CONTROL_SCAN) {
                assert(!nw_control_begin(&builder, bytes, sizeof(bytes), NW_CONTROL_EVENT,
                                         NW_CONTROL_SCAN_DONE, 0, 9, 9, NW_CONTROL_OK));
                assert(send(fd, bytes, builder.length, 0) == (ssize_t)builder.length);
                assert(!nw_control_begin(&builder, bytes, sizeof(bytes), NW_CONTROL_EVENT,
                                         NW_CONTROL_SCAN_DONE, 0, 12, 9, NW_CONTROL_OK));
                assert(send(fd, bytes, builder.length, 0) == (ssize_t)builder.length);
            }
            assert(!nw_control_begin(&builder, bytes, sizeof(bytes), NW_CONTROL_REPLY, operation,
                                     sequence, 12, 9, NW_CONTROL_OK));
            assert(send(fd, bytes, builder.length, 0) == (ssize_t)builder.length);
        }
        const uint8_t malformed = 0;
        assert(send(fd, &malformed, 1, 0) == 1);
        close(fd);
    });
    for (unsigned operation : {NW_CONTROL_INFO, NW_CONTROL_SCAN, NW_CONTROL_AUTHENTICATE,
                               NW_CONTROL_ASSOCIATE, NW_CONTROL_DEAUTHENTICATE}) {
        uint8_t bytes[128];
        nw_control_builder request{};
        nw_control_view reply{};
        assert(!nw_control_client_begin(client, &request, bytes, sizeof(bytes), operation));
        if (operation == NW_CONTROL_ASSOCIATE) {
            assert(!nw_control_put_u32(&request, NW_CONTROL_ATTR_WPA_VERSIONS, 4));
            assert(nw_control_put_u32(&request, NW_CONTROL_ATTR_WPA_VERSIONS, 2) == NW_CONTROL_CODEC_DUPLICATE);
        }
        assert(nw_control_client_exchange(client, &request, &reply, 1500) == NW_CONTROL_OK);
        for (auto octet : bytes)
            assert(!octet);
        assert(reply.header.generation == 9);
        nw_control_client_generation(client, reply.header.generation);
    }
    nw_control_view event{};
    nw_control_packet *ready = nullptr;
    assert(nw_control_client_event(client, &ready, &event) == 1);
    assert(event.header.session == 12 && event.header.operation == NW_CONTROL_SCAN_DONE);
    nw_control_packet_free(ready);
    server.join();
    assert(nw_control_client_event(client, &ready, &event) == -1 && nw_control_client_failed(client));
    nw_control_client_close(client);
    std::puts("PASS nw_control scan and association RPCs, session isolation, queued events and malformed framing");
}

static void wifiPolicy() {
    struct PolicyTest { unsigned version; bool legacy; DodgeWifiPolicy policy; };
    const PolicyTest cases[] = {{0, false, DodgeWifiTransition}, {1, false, DodgeWifiDenied},
                               {1, true, DodgeWifiTkip}, {2, false, DodgeWifiWpa2},
                               {4, false, DodgeWifiSae}, {8, true, DodgeWifiDenied}};
    for (const auto &item : cases) {
        uint8_t bytes[256];
        nw_control_builder b{};
        nw_control_view event{};
        assert(!nw_control_begin(&b, bytes, sizeof(bytes), NW_CONTROL_EVENT, NW_CONTROL_JOIN_REQUEST,
                                 0, 12, 9, NW_CONTROL_OK));
        assert(!nw_control_put(&b, NW_CONTROL_ATTR_PASSWORD, "mock-passphrase", 15));
        if (item.version)
            assert(!nw_control_put_u32(&b, NW_CONTROL_ATTR_WPA_VERSIONS, item.version));
        assert(!nw_control_decode(bytes, b.length, &event));
        assert(dodge_wifi_policy(&event, item.legacy, false) == item.policy);
        nw_control_clear(bytes, sizeof(bytes));
    }
    constexpr unsigned tkip = 0x000fac02, ccmp = 0x000fac04, sae = 0x000fac08;
    assert(dodge_wifi_association(1, tkip, tkip, tkip, false, 2412, true));
    assert(!dodge_wifi_association(1, tkip, tkip, tkip, false, 2412, false));
    assert(dodge_wifi_association(2, ccmp, ccmp, tkip, false, 5180, false));
    assert(!dodge_wifi_association(2, ccmp, tkip, tkip, false, 5180, true));
    assert(!dodge_wifi_association(2, ccmp, ccmp, tkip, true, 5955, false));
    assert(dodge_wifi_association(4, ccmp, ccmp, sae, true, 5955, false));
    assert(!dodge_wifi_association(4, ccmp, ccmp, sae, false, 5955, false));
    std::puts("PASS WPA2-CCMP, SAE mandatory PMF and explicit WPA1-TKIP policy");
}

static void wifiAwdl() {
    DodgeAwdl table{};
    uint8_t frame[24 + 16 + 3 + 33 + 3 + 22]{};
    frame[0] = 0xd0;
    frame[10] = 0x02;
    const uint8_t identity[] = {127, 0, 0x17, 0xf2, 8, 0x10, 3};
    std::memcpy(frame + 24, identity, sizeof(identity));
    frame[40] = 4;
    frame[41] = 33;
    auto *sync = frame + 43;
    sync[1] = 16;
    sync[5] = 16;
    sync[27] = 4;
    frame[76] = 18;
    frame[77] = 22;
    auto *seq = frame + 79;
    seq[0] = 15;
    seq[3] = 3;
    seq[4] = seq[5] = 255;
    std::memset(seq + 6, 6, 16);
    seq[7] = 44;
    constexpr uint64_t now = 1000000;
    assert(!dodge_awdl_receive(&table, frame, sizeof(frame) - 1, now));
    assert(dodge_awdl_receive(&table, frame, sizeof(frame), now));
    assert(!dodge_awdl_receive(&table, frame, sizeof(frame), now));
    uint16_t frequency = 0;
    uint64_t until = 0;
    assert(dodge_awdl_slot(&table, frame + 10, now, &frequency, &until));
    assert(frequency == 2437 && until == now + 16384);
    assert(dodge_awdl_slot(&table, frame + 10, until, &frequency, &until));
    assert(frequency == 5220 && until == now + 16384 + 65536);
    assert(!dodge_awdl_slot(&table, frame + 10, now + 3000000, &frequency, &until));
    std::puts("PASS AWDL synchronization, slot transition, truncated TLV rejection and peer expiry");
}

static volatile std::sig_atomic_t signalFd = -1;
static void workerTerm(int) {
    const char status = 'T';
    const auto ignored = write(signalFd, &status, 1);
    (void)ignored;
    _exit(0);
}
extern "C" int dodge_wpa_main(int, char *[]) {
    const auto fd = std::getenv("DODGE_TEST_SIGNAL_FD");
    assert(fd);
    signalFd = std::atoi(fd);
    struct sigaction action{};
    action.sa_handler = workerTerm;
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGTERM, &action, nullptr));
    const char ready = 'R';
    assert(write(signalFd, &ready, 1) == 1);
    for (;;)
        pause();
}
static void wifiSupervisor(const char *path) {
    assert(dodge_wifi_retry(0, 0) == 250 && dodge_wifi_retry(250, 1000) == 500 &&
           dodge_wifi_retry(8000, 100) == 8000 && dodge_wifi_retry(8000, 30000) == 250);
    int signals[2];
    assert(!pipe(signals));
    auto child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(signals[0]);
        char fd[16];
        std::snprintf(fd, sizeof(fd), "%d", signals[1]);
        assert(!setenv("DODGE_TEST_SIGNAL_FD", fd, 1));
        char *args[] = {const_cast<char *>(path), nullptr};
        _exit(dodge_wifi_supervisor(1, args));
    }
    close(signals[1]);
    auto readWithDeadline = [&] {
        pollfd p{signals[0], POLLIN, 0};
        assert(poll(&p, 1, 2500) == 1);
        char status = 0;
        assert(read(signals[0], &status, 1) == 1);
        return status;
    };
    assert(readWithDeadline() == 'R');
    assert(!kill(child, SIGTERM));
    assert(readWithDeadline() == 'T');
    int status = 0;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
    close(signals[0]);
    std::puts("PASS bounded reconnect backoff and SIGTERM worker shutdown and reap");
}
#endif

#ifdef DODGE_TEST_BLUETOOTH
#include "../userspace/DodgeBluetoothUserspace27/DodgeBtDaemon27.h"
#include <vector>

namespace {
using namespace dodge::bt;
using namespace dodge::bt::user;
struct Controller {
    bool ready = true;
    uint32_t generation = 1, session = 0, nextSession = 10;
    std::vector<uint8_t> playback, capture, command;
};
Status btControl(void *ctx, const ControlRequest &cmd, ControlReply &reply, uint32_t &generation) {
    auto &s = *static_cast<Controller *>(ctx);
    assert(cmd.version == ipcVersion && cmd.size == sizeof(cmd));
    generation = s.generation;
    reply = {ipcVersion, 0, sizeof(reply), s.ready ? BridgeState::Ready : BridgeState::Unavailable, 0, 0};
    if (cmd.operation == Operation::OpenAudio) {
        assert(!s.session && cmd.audio.channels <= 2 && cmd.audio.bitsPerSample == 16);
        reply.session = s.session = s.nextSession++;
        reply.capacityFrames = 8192 / (cmd.audio.channels * 2);
    } else if (cmd.operation == Operation::CloseAudio) {
        assert(cmd.session == s.session);
        s.session = 0;
        s.playback.clear();
        s.capture.clear();
    }
    return Status::Ok;
}
Status btSend(void *ctx, Bytes frame) {
    auto &s = *static_cast<Controller *>(ctx);
    assert(frame.size >= 4 && frame.size == 4u + frame.data[3] && frame.data[0] == 1);
    s.command.assign(frame.data, frame.data + frame.size);
    return Status::Ok;
}
Status btReceive(void *, Packet &) { return Status::Busy; }
Status btWrite(void *ctx, uint32_t session, AudioDirection direction, Bytes bytes) {
    auto &s = *static_cast<Controller *>(ctx);
    assert(session == s.session);
    auto &buffer = direction == AudioDirection::Playback ? s.playback : s.capture;
    if (bytes.size > 8192 - buffer.size())
        return Status::Busy;
    buffer.insert(buffer.end(), bytes.data, bytes.data + bytes.size);
    return Status::Ok;
}
Status btRead(void *ctx, uint32_t session, AudioDirection direction, uint8_t *data, size_t &size) {
    auto &s = *static_cast<Controller *>(ctx);
    assert(session == s.session);
    auto &buffer = direction == AudioDirection::Playback ? s.playback : s.capture;
    if (buffer.empty())
        return Status::Busy;
    size = std::min(size, buffer.size());
    std::memcpy(data, buffer.data(), size);
    buffer.erase(buffer.begin(), buffer.begin() + size);
    return Status::Ok;
}
void btReset(void *ctx) {
    auto &s = *static_cast<Controller *>(ctx);
    s.session = 0;
    s.playback.clear();
    s.capture.clear();
}
void btTests() {
    Controller s;
    Daemon daemon({&s, btControl, btSend, btReceive, btWrite, btRead, btReset});
    uint8_t out[maxPcm];
    size_t written = 0;
    Command command{};
    const auto request = [&](uint64_t client, bool owner, Action action, Bytes bytes = {}) {
        command.action = action;
        written = sizeof(out);
        return daemon.request(client, owner, command, bytes, out, written);
    };
    assert(!request(1, true, Action::Query).ready);
    daemon.poll(100);
    assert(request(1, true, Action::Query).ready && s.command[1] == 0x56);
    assert(request(2, false, Action::Discover).status == Status::Invalid);
    assert(request(1, true, Action::Discover).status == Status::Ok && s.command[1] == 1);
    uint8_t inquiry[] = {4, 0x22, 15, 1, 23, 1, 4, 5, 6, 7, 1, 0, 0, 0, 0, 0, 0, 210};
    assert(!daemon.event({inquiry, sizeof(inquiry) - 1}, 101));
    assert(daemon.event({inquiry, sizeof(inquiry)}, 101));
    assert(request(1, true, Action::Peer).peer.rssi == -46);
    command.address = request(1, true, Action::Peer).peer.address;
    uint8_t complete[] = {4, 1, 1, 0};
    assert(daemon.event({complete, sizeof(complete)}, 102));
    assert(request(1, true, Action::Pair).status == Status::Ok && s.command[1] == 5);
    uint8_t connected[] = {4, 3, 11, 0, 9, 0, 23, 1, 4, 5, 6, 7, 1, 0};
    assert(daemon.event({connected, sizeof(connected)}, 104) && s.command[1] == 0x11);
    uint8_t confirm[] = {4, 0x33, 10, 23, 1, 4, 5, 6, 7, 0x40, 0xe2, 1, 0};
    assert(daemon.event({confirm, sizeof(confirm)}, 105));
    auto peer = request(1, true, Action::Peer).peer;
    assert(peer.pairing == Pairing::Confirmation && peer.passkey == 123456);
    command.value = 1;
    assert(request(2, false, Action::Confirm).status == Status::Invalid);
    assert(request(1, true, Action::Confirm).status == Status::Ok && s.command[1] == 0x2c);
    uint8_t authenticated[] = {4, 6, 3, 0, 9, 0};
    assert(daemon.event({authenticated, sizeof(authenticated)}, 106));
    command.value = 0;
    assert(request(1, true, Action::Peer).peer.pairing == Pairing::Paired);
    std::puts("PASS Bluetooth H4 discovery, peer tracking and owner-approved numeric comparison");

    command.value = 1;
    assert(request(1, true, Action::Discover).status == Status::Ok && s.command[1] == 0x0b);
    uint8_t scanReady[] = {4, 0x0e, 4, 1, 0x0b, 0x20, 0};
    assert(daemon.event({scanReady, sizeof(scanReady)}, 108) && s.command[1] == 0x0c && s.command[4] == 1);
    uint8_t adv[] = {4, 0x3e, 12, 2, 1, 0, 1, 42, 2, 3, 4, 5, 6, 0, 200};
    assert(daemon.event({adv, sizeof(adv)}, 110));
    assert(request(1, true, Action::Peer).peer.le);
    daemon.poll(10500);
    assert(s.command[1] == 0x0c && s.command[4] == 0);
    std::puts("PASS LE discovery commands, advertising reports and scan expiry");

    for (unsigned profile = 1; profile <= 3; ++profile) {
        command = {};
        assert(audioMetadata(profile, command.audio));
        const auto opened = request(2, false, Action::Open);
        assert(opened.status == Status::Ok && opened.session && opened.capacityFrames > 512);
        const auto media = request(1, true, Action::Query);
        assert(media.session == opened.session && media.audio.profile == command.audio.profile);
        assert(request(3, false, Action::Open).status == Status::Busy);
        command.session = opened.session;
        command.value = 12;
        uint8_t pcm[12] = {1, 2, 3, 4};
        assert(request(3, false, Action::Playback, {pcm, sizeof(pcm)}).status == Status::Invalid);
        assert(request(2, false, Action::Playback, {pcm, sizeof(pcm) - 1}).status == Status::Invalid);
        assert(request(2, false, Action::Playback, {pcm, sizeof(pcm)}).status == Status::Ok);
        assert(request(1, true, Action::TakePlayback).status == Status::Ok && written == sizeof(pcm));
        assert(!std::memcmp(pcm, out, written));
        assert(request(1, true, Action::TakePlayback).status == Status::Busy && !written);
        if (profile == 1) {
            assert(request(1, true, Action::FeedCapture, {pcm, sizeof(pcm)}).status == Status::Invalid);
        } else {
            assert(request(1, true, Action::FeedCapture, {pcm, sizeof(pcm)}).status == Status::Ok);
            assert(request(2, false, Action::Capture).status == Status::Ok && written == sizeof(pcm));
            assert(!std::memcmp(pcm, out, written));
        }
        daemon.disconnect(2);
        assert(!s.session && request(2, false, Action::Capture).status == Status::Invalid);
    }
    std::puts("PASS A2DP, HFP and LE Audio session ownership, aligned PCM and ring directionality");

    command = {};
    assert(audioMetadata(3, command.audio));
    auto session = request(2, false, Action::Open).session;
    btReset(&s); // Simulated kernel subsystem restart invalidates its own sessions.
    ++s.generation;
    daemon.poll(11000);
    command.session = session;
    assert(request(2, false, Action::Capture).status == Status::Invalid);
    command.session = 0;
    assert(request(2, false, Action::Open).session != session);
    daemon.shutdown();
    assert(!s.session && !request(1, true, Action::Query).ready);
    std::puts("PASS Bluetooth controller generation rollover, reconnect and shutdown");
}
} // namespace
#endif

int main(int argc, char **argv) {
#ifdef DODGE_TEST_WIFI
    if (argc == 2 && !std::strcmp(argv[1], "--supplicant-worker"))
        return dodge_wifi_supervisor(argc, argv);
    wifiWire();
    wifiPolicy();
    wifiAwdl();
    wifiSupervisor(argv[0]);
#else
    (void)argc;
    (void)argv;
    audioTests();
#ifdef DODGE_TEST_BLUETOOTH
    btTests();
#endif
#endif
}
