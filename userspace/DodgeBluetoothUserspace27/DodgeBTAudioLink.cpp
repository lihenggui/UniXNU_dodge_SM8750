// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "../DodgeAudioHal27/DodgeAudioPlugIn.h"
#include "DodgeBtDaemon27.h"
#include <cstring>
#include <dispatch/dispatch.h>
#include <memory>
#include "DodgeBtXpc.h"

namespace dodge::hal {
namespace {
using namespace bt;
using namespace bt::user;

struct Wait {
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    xpc_object_t response = nullptr;
    ~Wait() {
        if (response)
            xpc_release(response);
        if (done)
            dispatch_release(done);
    }
};

struct Link {
    xpc_connection_t connection = nullptr;
    uint32_t session = 0, generation = 0;
    Format format{};

    void disconnect() {
        if (connection) {
            xpc_connection_cancel(connection);
            xpc_release(connection);
            connection = nullptr;
        }
        session = generation = 0;
    }

    bool rpc(const Command &command, Reply &reply, Bytes pcm = {}, void *out = nullptr, size_t *bytes = nullptr) {
        if (!connection)
            return false;
        xpc_object_t request = xpc_dictionary_create(nullptr, nullptr, 0);
        if (!request)
            return false;
        xpc_dictionary_set_data(request, "command", &command, sizeof(command));
        if (pcm.size)
            xpc_dictionary_set_data(request, "pcm", pcm.data, pcm.size);
        auto wait = std::make_shared<Wait>();
        if (!wait->done) {
            xpc_release(request);
            return false;
        }
        xpc_connection_send_message_with_reply(connection, request, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0),
            ^(xpc_object_t response) {
                if (xpc_get_type(response) == XPC_TYPE_DICTIONARY)
                    wait->response = xpc_retain(response);
                dispatch_semaphore_signal(wait->done);
            });
        xpc_release(request);
        if (dispatch_semaphore_wait(wait->done, dispatch_time(DISPATCH_TIME_NOW, 200 * NSEC_PER_MSEC)) ||
            !wait->response)
            return false;
        size_t actual = 0;
        const auto *header = xpc_dictionary_get_data(wait->response, "reply", &actual);
        if (!header || actual != sizeof(reply))
            return false;
        std::memcpy(&reply, header, actual);
        if (bytes) {
            size_t count = 0;
            const auto *payload = xpc_dictionary_get_data(wait->response, "pcm", &count);
            if (count > *bytes || (count && !payload))
                return false;
            if (count)
                std::memcpy(out, payload, count);
            *bytes = count;
        }
        return reply.version == protocolVersion && reply.ready <= 1;
    }
};
Link links[3];

bool open(void *ctx, Format format) {
    auto &link = *static_cast<Link *>(ctx);
    Command command{};
    command.action = Action::Open;
    if (!audioMetadata(format.profile, command.audio) || command.audio.sampleRate != format.rate ||
        command.audio.channels != format.output || command.audio.bitsPerSample != format.bits)
        return false;
    link.connection = dodgeMachService(machService, nullptr, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);
    if (!link.connection)
        return false;
    xpc_connection_set_event_handler(link.connection, ^(xpc_object_t) {});
    xpc_connection_resume(link.connection);
    Reply reply{};
    if (!link.rpc(command, reply) || reply.status != Status::Ok || !reply.ready || !reply.generation ||
        !reply.session || reply.capacityFrames < command.audio.framesPerPacket) {
        link.disconnect();
        return false;
    }
    link.session = reply.session;
    link.generation = reply.generation;
    link.format = format;
    return true;
}

void close(void *ctx) {
    auto &link = *static_cast<Link *>(ctx);
    Command command{};
    command.action = Action::Close;
    command.session = link.session;
    Reply reply{};
    link.rpc(command, reply);
    link.disconnect();
}

bool usable(const Reply &reply, Link &link) {
    return (reply.status == Status::Ok || reply.status == Status::Busy) &&
           reply.ready && reply.session == link.session && reply.generation == link.generation;
}
bool exchange(void *ctx, Controls controls, const void *playback, unsigned frames,
              void *capture, unsigned capacity, unsigned &received) {
    auto &link = *static_cast<Link *>(ctx);
    Command command{};
    command.session = link.session;
    Reply reply{};
    received = 0;
    if (frames) {
        command.action = Action::Playback;
        int16_t pcm[maxPcm / sizeof(int16_t)];
        const size_t count = frames * link.format.output;
        if (count > sizeof(pcm) / sizeof(pcm[0]))
            return false;
        const auto *bytes = static_cast<const uint8_t *>(playback);
        for (size_t i = 0; i < count; ++i) {
            int16_t sample;
            std::memcpy(&sample, bytes + i * sizeof(sample), sizeof(sample));
            pcm[i] = controls.mute ? 0 : static_cast<int16_t>(int64_t(sample) * controls.volumeQ16 / 65536);
        }
        if (!link.rpc(command, reply, {reinterpret_cast<const uint8_t *>(pcm), count * sizeof(int16_t)}) ||
            !usable(reply, link))
            return false;
    }
    if (capacity) {
        command.action = Action::Capture;
        const unsigned stride = link.format.input * sizeof(int16_t);
        size_t bytes = capacity * stride;
        command.value = bytes;
        if (!link.rpc(command, reply, {}, capture, &bytes) || !usable(reply, link) || bytes % stride)
            return false;
        if (reply.status == Status::Ok)
            received = bytes / stride;
    }
    return true;
}
} // namespace

AudioLink audioLink(unsigned profile) {
    return profile >= 1 && profile <= 3 ? AudioLink{&links[profile - 1], open, close, exchange} : AudioLink{};
}
}
