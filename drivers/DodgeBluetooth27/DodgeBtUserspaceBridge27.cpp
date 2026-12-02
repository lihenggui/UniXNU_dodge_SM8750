// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBtUserspaceBridge27.h"

namespace dodge::bt {
namespace {
bool valid(const AudioMetadata &audio) {
    if (audio.reserved || audio.bitsPerSample != 16 || !audio.framesPerPacket ||
        audio.framesPerPacket > 1024 || !audio.channels || audio.channels > 2)
        return false;

    const unsigned rate = audio.sampleRate;
    switch (audio.profile) {
    case AudioProfile::A2dp:
        return (audio.codec == AudioCodec::Sbc || audio.codec == AudioCodec::Aac) &&
               (rate == 16000 || rate == 32000 || rate == 44100 || rate == 48000);
    case AudioProfile::Hfp:
        return audio.channels == 1 &&
               ((audio.codec == AudioCodec::Cvsd && rate == 8000) ||
                (audio.codec == AudioCodec::Msbc && rate == 16000) ||
                (audio.codec == AudioCodec::Lc3 && rate == 32000));
    case AudioProfile::LeAudio:
        return audio.codec == AudioCodec::Lc3 &&
               (rate == 8000 || rate == 16000 || rate == 24000 || rate == 32000 ||
                rate == 44100 || rate == 48000);
    }
    return false;
}
} // namespace

void UserspaceBridge::disconnect() {
    session_ = 0;
    playback_.head = playback_.used = capture_.head = capture_.used = 0;
}

bool UserspaceBridge::available() {
    if (hci_ && hci_->ready()) {
        if (generation_ != hci_->generation()) {
            generation_ = hci_->generation();
            disconnect();
        }
        return true;
    }
    disconnect();
    return false;
}

Status UserspaceBridge::control(const ControlRequest &request, ControlReply &reply) {
    const bool ready = available();
    reply = {ipcVersion, 0, sizeof(reply),
             ready ? BridgeState::Ready : BridgeState::Unavailable, session_, 0};
    if (request.version != ipcVersion || request.size != sizeof(request))
        return Status::Invalid;
    if (request.operation == Operation::Query)
        return Status::Ok;
    if (!ready)
        return Status::Unavailable;
    switch (request.operation) {
    case Operation::OpenAudio:
        if (request.session || !valid(request.audio))
            return Status::Invalid;
        if (session_)
            return Status::Busy;
        metadata_ = request.audio;
        session_ = nextSession_++;
        if (!nextSession_)
            nextSession_ = 1;
        reply.session = session_;
        reply.capacityFrames = capacity / (metadata_.channels * 2);
        return Status::Ok;
    case Operation::CloseAudio:
        if (!session_ || request.session != session_)
            return Status::Invalid;
        disconnect();
        reply.session = 0;
        return Status::Ok;
    case Operation::Query:
        break;
    }
    return Status::Invalid;
}

Status UserspaceBridge::sendHci(Bytes frame) {
    return available() ? hci_->submit(frame) : Status::Unavailable;
}

Status UserspaceBridge::receiveHci(Packet &frame) {
    return available() ? hci_->receive(frame) : Status::Unavailable;
}

Status UserspaceBridge::audioRing(uint32_t session, AudioDirection direction, Ring *&ring,
                                 size_t &stride) {
    if (!available())
        return Status::Unavailable;
    if (!session_ || session != session_)
        return Status::Invalid;
    stride = metadata_.channels * 2;
    if (direction == AudioDirection::Playback)
        ring = &playback_;
    else if (direction == AudioDirection::Capture && metadata_.profile != AudioProfile::A2dp)
        ring = &capture_;
    else
        return Status::Invalid;
    return Status::Ok;
}

Status UserspaceBridge::writePcm(uint32_t session, AudioDirection direction, Bytes pcm,
                                size_t &frames) {
    frames = 0;
    Ring *ring = nullptr;
    size_t stride = 0;
    const Status status = audioRing(session, direction, ring, stride);
    if (status != Status::Ok)
        return status;
    if (!pcm.data || !pcm.size || pcm.size % stride)
        return Status::Invalid;
    if (pcm.size > capacity - ring->used)
        return Status::Busy;
    size_t tail = (ring->head + ring->used) % capacity;
    for (size_t i = 0; i < pcm.size; ++i) {
        ring->data[tail] = pcm.data[i];
        tail = (tail + 1) % capacity;
    }
    ring->used += pcm.size;
    frames = pcm.size / stride;
    return Status::Ok;
}

Status UserspaceBridge::readPcm(uint32_t session, AudioDirection direction, uint8_t *pcm,
                               size_t room, size_t &frames) {
    frames = 0;
    Ring *ring = nullptr;
    size_t stride = 0;
    const Status status = audioRing(session, direction, ring, stride);
    if (status != Status::Ok)
        return status;
    if (!pcm || room < stride)
        return Status::Invalid;
    if (!ring->used)
        return Status::Busy;
    room -= room % stride;
    const size_t size = room < ring->used ? room : ring->used;
    for (size_t i = 0; i < size; ++i) {
        pcm[i] = ring->data[ring->head];
        ring->head = (ring->head + 1) % capacity;
    }
    ring->used -= size;
    frames = size / stride;
    return Status::Ok;
}

} // namespace dodge::bt
