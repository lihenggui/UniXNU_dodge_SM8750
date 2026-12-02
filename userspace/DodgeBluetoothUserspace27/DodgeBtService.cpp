// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBtDaemon27.h"
#include "../DodgeAudioHal27/IOServiceLink.h"
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <dispatch/dispatch.h>
#include <pwd.h>
#include <time.h>
#include "DodgeBtXpc.h"

namespace {
using namespace dodge::bt;
using namespace dodge::bt::user;

Status status(kern_return_t result) {
    switch (result) {
    case kIOReturnSuccess: return Status::Ok;
    case kIOReturnBusy:
    case kIOReturnNoSpace: return Status::Busy;
    case kIOReturnBadArgument: return Status::Invalid;
    case kIOReturnTimeout: return Status::Timeout;
    case kIOReturnNoDevice:
    case kIOReturnNotOpen:
    case kIOReturnNotReady: return Status::Unavailable;
    default: return Status::Io;
    }
}

Status control(void *ctx, const ControlRequest &request, ControlReply &reply, uint32_t &generation) {
    auto &link = *static_cast<dodge::IOServiceLink *>(ctx);
    if (!link.open(kernelService))
        return Status::Unavailable;
    uint64_t value = 0;
    uint32_t count = 1;
    size_t bytes = sizeof(reply);
    const auto result = status(link.call(BridgeControl, nullptr, 0, &request, sizeof(request),
                                         &reply, &bytes, &value, &count));
    if (result == Status::Unavailable || result == Status::Io)
        link.close();
    if (result != Status::Ok)
        return result;
    if (bytes != sizeof(reply) || count != 1 || value > UINT32_MAX) {
        link.close();
        return Status::Protocol;
    }
    generation = value;
    return Status::Ok;
}
Status send(void *ctx, Bytes frame) {
    return status(static_cast<dodge::IOServiceLink *>(ctx)->call(HciSend, nullptr, 0, frame.data, frame.size));
}
Status receive(void *ctx, Packet &packet) {
    packet.size = sizeof(packet.data);
    return status(static_cast<dodge::IOServiceLink *>(ctx)->call(HciReceive, nullptr, 0, nullptr, 0,
                                                                 packet.data, &packet.size));
}
Status write(void *ctx, uint32_t session, AudioDirection direction, Bytes pcm) {
    const uint64_t keys[] = {session, uint8_t(direction)};
    return status(static_cast<dodge::IOServiceLink *>(ctx)->call(PcmWrite, keys, 2, pcm.data, pcm.size));
}
Status read(void *ctx, uint32_t session, AudioDirection direction, uint8_t *pcm, size_t &bytes) {
    const uint64_t keys[] = {session, uint8_t(direction)};
    return status(static_cast<dodge::IOServiceLink *>(ctx)->call(PcmRead, keys, 2, nullptr, 0, pcm, &bytes));
}
void reset(void *ctx) { static_cast<dodge::IOServiceLink *>(ctx)->close(); }

uint64_t nowMs() {
    timespec time{};
    clock_gettime(CLOCK_MONOTONIC, &time);
    return uint64_t(time.tv_sec) * 1000 + time.tv_nsec / 1000000;
}

struct Service {
    dodge::IOServiceLink kernel;
    Daemon daemon{{&kernel, control, send, receive, write, read, reset}};
    uint64_t nextPeer = 0;
    uid_t audioUID = uid_t(-1);
    bool stopping = false;
};
Service service;

void acceptPeer(xpc_connection_t connection) {
    uint64_t client = ++service.nextPeer;
    xpc_connection_set_target_queue(connection, dispatch_get_main_queue());
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_ERROR) {
            service.daemon.disconnect(client);
            return;
        }
        if (service.stopping || xpc_get_type(event) != XPC_TYPE_DICTIONARY)
            return;
        const uid_t uid = xpc_connection_get_euid(connection);
        if (uid != 0 && (service.audioUID == uid_t(-1) || uid != service.audioUID)) {
            xpc_connection_cancel(connection);
            return;
        }
        xpc_object_t response = xpc_dictionary_create_reply(event);
        if (!response)
            return;
        Reply reply{};
        uint8_t out[maxPcm]{};
        size_t outputBytes = sizeof(out), commandBytes = 0, payloadBytes = 0;
        const auto *command = xpc_dictionary_get_data(event, "command", &commandBytes);
        const auto *payload = static_cast<const uint8_t *>(xpc_dictionary_get_data(event, "pcm", &payloadBytes));
        if (command && commandBytes == sizeof(Command)) {
            Command decoded;
            std::memcpy(&decoded, command, sizeof(decoded));
            reply = service.daemon.request(client, uid == 0, decoded, {payload, payloadBytes}, out, outputBytes);
        } else {
            outputBytes = 0;
        }
        xpc_dictionary_set_data(response, "reply", &reply, sizeof(reply));
        if (outputBytes)
            xpc_dictionary_set_data(response, "pcm", out, outputBytes);
        xpc_connection_send_message(connection, response);
        xpc_release(response);
    });
    xpc_connection_resume(connection);
}
} // namespace

int main() {
    if (const auto *account = getpwnam("_coreaudiod"))
        service.audioUID = account->pw_uid;
    auto queue = dispatch_get_main_queue();
    xpc_connection_t listener = dodgeMachService(machService, queue, XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!listener)
        return 1;
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, queue);
    dispatch_source_t term = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL, SIGTERM, 0, queue);
    if (!timer || !term)
        return 1;
    // Install the source before accepting connections. The serial queue owns every bridge operation.
    signal(SIGTERM, SIG_IGN);
    xpc_connection_set_event_handler(listener, ^(xpc_object_t event) {
        if (!service.stopping && xpc_get_type(event) == XPC_TYPE_CONNECTION) {
            acceptPeer(static_cast<xpc_connection_t>(event));
        } else if (event == XPC_ERROR_CONNECTION_INVALID && !service.stopping) {
            service.daemon.shutdown();
            std::exit(1);
        }
    });
    dispatch_source_set_timer(timer, DISPATCH_TIME_NOW, 10 * NSEC_PER_MSEC, 2 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(timer, ^{ service.daemon.poll(nowMs()); });
    dispatch_source_set_event_handler(term, ^{
        service.stopping = true;
        xpc_connection_cancel(listener);
        dispatch_source_cancel(timer);
        service.daemon.shutdown();
        std::exit(0);
    });
    dispatch_resume(term);
    dispatch_resume(timer);
    xpc_connection_resume(listener);
    dispatch_main();
}
