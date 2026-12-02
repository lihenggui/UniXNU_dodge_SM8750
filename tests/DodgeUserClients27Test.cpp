// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "../drivers/DodgeBoardGlue27/DodgeUserClients27.h"
#include "../userspace/DodgeAudioHal27/DodgeAudioWire27.h"
#include "../userspace/DodgeBluetoothUserspace27/DodgeBtDaemon27.h"
#include "../userspace/DodgeWifiUserspace27/DodgeWifi27.h"
#include "NativeAdrenoABI.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>

using namespace dodge;
using namespace dodge::ipc27;

namespace {

void expect(Connection &connection, Service service, uint32_t selector, Request request, Status status) {
    ipc27::Reply reply;
    reply.size = 1;
    reply.scalarCount = 1;
    reply.scalar = UINT64_MAX;
    assert(connection.dispatch(service, selector, request, reply) == status);
    assert(reply.size == 0 && reply.scalarCount == 0 && reply.scalar == 0);
    for (auto byte : reply.bytes) assert(!byte);
}

void audio() {
    using namespace hal::wire;
    Connection client;
    assert(client.start());
    uint64_t start[] = {version, 48000, 24, 2, 4};
    uint64_t controls[] = {65536, 1};
    const uint64_t usb = 1;
    std::array<uint8_t, 1921> playback{};
    expect(client, Service::Audio, Start, {start, 5, nullptr, 0, 0, 0}, Status::NotReady);
    expect(client, Service::Audio, Stop, {}, Status::NotReady);
    expect(client, Service::Audio, SetPlaybackControls, {controls, 2, nullptr, 0, 0, 0}, Status::NotReady);
    expect(client, Service::Audio, SetUsbRoute, {&usb, 1, nullptr, 0, 0, 0}, Status::NotReady);
    expect(client, Service::Audio, WriteMix, {nullptr, 0, playback.data(), 1920, 0, 0}, Status::NotReady);
    expect(client, Service::Audio, ReadInput, {nullptr, 0, nullptr, 0, 0, 3840}, Status::NotReady);
    for (auto count : {0u, 4u, 6u}) {
        expect(client, Service::Audio, Start, {start, count, nullptr, 0, 0, 0}, Status::BadArgument);
    }
    expect(client, Service::Audio, Start, {nullptr, 5, nullptr, 0, 0, 0}, Status::BadArgument);
    start[2] = 16;
    expect(client, Service::Audio, Start, {start, 5, nullptr, 0, 0, 0}, Status::BadArgument);
    controls[1] = 2;
    expect(client, Service::Audio, SetPlaybackControls, {controls, 2, nullptr, 0, 0, 0}, Status::BadArgument);
    for (auto size : {0u, 7u, 1921u}) {
        expect(client, Service::Audio, WriteMix, {nullptr, 0, playback.data(), size, 0, 0}, Status::BadArgument);
    }
    for (auto size : {0u, 15u, 3841u}) {
        expect(client, Service::Audio, ReadInput, {nullptr, 0, nullptr, 0, 0, size}, Status::BadArgument);
    }
    expect(client, Service::Audio, 6, {}, Status::Unsupported);
}

void wifi() {
    Connection client;
    assert(client.start());
    const auto input = std::make_unique<std::array<uint8_t, NW_CONTROL_MAX_MESSAGE + 1>>();
    nw_control_builder builder{};
    assert(!nw_control_begin(&builder, input->data(), input->size() - 1, NW_CONTROL_REQUEST,
                             NW_CONTROL_INFO, 19, 0, 0, NW_CONTROL_OK));
    Request request{nullptr, 0, input->data(), builder.length, 0, MaxReply};
    ipc27::Reply reply;
    assert(client.dispatch(Service::Wifi, WifiExchange, request, reply) == Status::Ok);
    nw_control_view view{};
    assert(!nw_control_decode(reply.bytes, reply.size, &view));
    assert(view.header.kind == NW_CONTROL_REPLY && view.header.sequence == 19 && !view.header.generation &&
           view.header.status == NW_CONTROL_NOT_READY && view.header.operation == NW_CONTROL_INFO);
    assert(reply.scalarCount == 0);
    for (auto size : {0u, NW_CONTROL_HEADER_SIZE - 1, NW_CONTROL_MAX_MESSAGE + 1}) {
        auto invalid = request;
        invalid.inputBytes = size;
        expect(client, Service::Wifi, WifiExchange, invalid, Status::BadArgument);
        invalid = request;
        invalid.outputCapacity = size;
        expect(client, Service::Wifi, WifiExchange, invalid, Status::BadArgument);
    }
    expect(client, Service::Wifi, 1, request, Status::Unsupported);
    assert(wifiExchange(input->data(), builder.length, MaxReply, 4, reply) == Status::BadArgument);
    assert(!nw_control_begin(&builder, input->data(), input->size() - 1, NW_CONTROL_REQUEST,
                             NW_CONTROL_INFO, 31, 4, 9, NW_CONTROL_OK));
    assert(wifiExchange(input->data(), builder.length, MaxReply, 4, reply) == Status::Ok);
    assert(!nw_control_decode(reply.bytes, reply.size, &view));
    assert(view.header.session == 4 && view.header.sequence == 31 && view.header.status == NW_CONTROL_NOT_READY);
    (*input)[0] = 0;
    assert(wifiExchange(input->data(), builder.length, MaxReply, 4, reply) == Status::BadArgument);
}

void bluetooth() {
    using namespace bt::user;
    Connection client;
    assert(client.start());
    bt::ControlRequest command{bt::ipcVersion, bt::Operation::Query, sizeof(command), 0, {}};
    const Request control{nullptr, 0, &command, sizeof(command), 1, sizeof(bt::ControlReply)};
    ipc27::Reply reply;
    assert(client.dispatch(Service::Bluetooth, BridgeControl, control, reply) == Status::Ok);
    assert(reply.size == sizeof(bt::ControlReply) && reply.scalarCount == 1 && !reply.scalar);
    bt::ControlReply status{};
    std::memcpy(&status, reply.bytes, sizeof(status));
    assert(status.version == bt::ipcVersion && status.size == sizeof(status) && !status.reserved &&
           status.state == bt::BridgeState::Unavailable && !status.session && !status.capacityFrames);
    for (auto operation : {bt::Operation::OpenAudio, bt::Operation::CloseAudio}) {
        command.operation = operation;
        expect(client, Service::Bluetooth, BridgeControl, control, Status::NotReady);
    }
    command.operation = static_cast<bt::Operation>(99);
    expect(client, Service::Bluetooth, BridgeControl, control, Status::BadArgument);
    command.operation = bt::Operation::Query;
    for (int delta : {-1, 1}) {
        auto malformed = control;
        malformed.inputBytes += delta;
        expect(client, Service::Bluetooth, BridgeControl, malformed, Status::BadArgument);
        malformed = control;
        malformed.outputCapacity += delta;
        expect(client, Service::Bluetooth, BridgeControl, malformed, Status::BadArgument);
    }
    expect(client, Service::Bluetooth, 5, {}, Status::Unsupported);
    const auto hci = std::make_unique<std::array<uint8_t, bt::maxH4Frame + 1>>();
    const uint64_t route[] = {1, static_cast<uint8_t>(bt::AudioDirection::Playback)};
    expect(client, Service::Bluetooth, HciSend, {nullptr, 0, hci->data(), bt::maxH4Frame, 0, 0}, Status::NotReady);
    expect(client, Service::Bluetooth, HciReceive, {nullptr, 0, nullptr, 0, 0, bt::maxH4Frame}, Status::NotReady);
    expect(client, Service::Bluetooth, PcmWrite, {route, 2, hci->data(), maxPcm, 0, 0}, Status::NotReady);
    expect(client, Service::Bluetooth, PcmRead, {route, 2, nullptr, 0, 0, maxPcm}, Status::NotReady);
    for (auto size : {size_t{2}, bt::maxH4Frame + 1}) {
        expect(client, Service::Bluetooth, HciSend, {nullptr, 0, hci->data(), size, 0, 0}, Status::BadArgument);
        expect(client, Service::Bluetooth, HciReceive, {nullptr, 0, nullptr, 0, 0, size}, Status::BadArgument);
    }
    for (auto size : {size_t{1}, maxPcm + 1}) {
        expect(client, Service::Bluetooth, PcmWrite, {route, 2, hci->data(), size, 0, 0}, Status::BadArgument);
        expect(client, Service::Bluetooth, PcmRead, {route, 2, nullptr, 0, 0, size}, Status::BadArgument);
    }
}

void gpu() {
    Connection client;
    assert(client.start());
    auto manifest = std::make_unique<NativeAdrenoAbiSubmitManifest>();
    const NativeAdrenoAbiSurfaceGenQuery surface{2};
    const Request submit{nullptr, 0, manifest.get(), sizeof(*manifest), 0, sizeof(NativeAdrenoAbiSubmitReply)};
    const Request generation{nullptr, 0, &surface, sizeof(surface), 0, sizeof(NativeAdrenoAbiSurfaceGenReply)};
    for (bool tagged : {false, true}) {
        manifest->manifest_flags = NativeAdrenoManifestFlagHasManifest;
        if (tagged) manifest->manifest_flags |= NativeAdrenoManifestFlagHasCpuTags;
        manifest->access_count = tagged ? 40 : 60;
        expect(client, Service::Gpu, NativeAdrenoMethodSubmitManifest, submit, Status::NotReady);
        ++manifest->access_count;
        expect(client, Service::Gpu, NativeAdrenoMethodSubmitManifest, submit, Status::BadArgument);
    }
    expect(client, Service::Gpu, NativeAdrenoMethodGetSurfaceGen, generation, Status::NotReady);
    expect(client, Service::Gpu, NativeAdrenoMethodQuery, {nullptr, 0, nullptr, 0, 0, 24}, Status::NotReady);
    expect(client, Service::Gpu, NativeAdrenoMethodGetDeviceInfo, {nullptr, 0, nullptr, 0, 0, 64}, Status::NotReady);
    expect(client, Service::Gpu, NativeAdrenoMethodGetDeviceInfo, {nullptr, 0, nullptr, 0, 0, 63}, Status::BadArgument);
    for (int delta : {-1, 1}) {
        auto invalid = submit;
        invalid.inputBytes += delta;
        expect(client, Service::Gpu, NativeAdrenoMethodSubmitManifest, invalid, Status::BadArgument);
        invalid = generation;
        invalid.outputCapacity += delta;
        expect(client, Service::Gpu, NativeAdrenoMethodGetSurfaceGen, invalid, Status::BadArgument);
    }
    expect(client, Service::Gpu, 0xffffffff, {}, Status::Unsupported);
}

void lifecycleAndSecurity() {
    assert(openStatus(Service::Security, 0, true) == Status::Unsupported);
    assert(openStatus(Service::NfcFp, 0, true) == Status::NotPrivileged);
    assert(openStatus(Service::Audio, 1, true) == Status::Unsupported);
    assert(openStatus(Service::Bluetooth, 0, false) == Status::NotPrivileged);
    assert(openStatus(Service::Wifi, 0, false) == Status::NotPrivileged);
    assert(openStatus(Service::Bluetooth, 0, true) == Status::Ok);
    assert(openStatus(Service::Wifi, 0, true) == Status::Ok);
    assert(openStatus(Service::Audio, 0, false) == Status::Ok);
    assert(openStatus(Service::Gpu, 0, false) == Status::Ok);
    for (unsigned trial = 0; trial < 128; ++trial) {
        auto client = std::make_unique<Connection>();
        expect(*client, Service::Audio, hal::wire::Stop, {}, Status::NotOpen);
        assert(client->start() && !client->start());
        expect(*client, Service::Security, 0, {}, Status::Unsupported);
        expect(*client, Service::NfcFp, 0, {}, Status::NotPrivileged);
        assert(client->close() && !client->close());
        expect(*client, Service::Audio, hal::wire::Stop, {}, Status::NotOpen);
    }
}

} // namespace

int main() {
    audio();
    wifi();
    bluetooth();
    gpu();
    lifecycleAndSecurity();
    std::puts("PASS 5 Dodge user-client suites");
}
