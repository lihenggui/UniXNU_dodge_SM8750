// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "DodgeBtHciQca27.h"

namespace dodge::bt {

inline constexpr uint16_t ipcVersion = 1;
enum class AudioProfile : uint8_t { A2dp = 1, Hfp, LeAudio };
enum class AudioCodec : uint8_t { Sbc = 1, Aac, Cvsd, Msbc, Lc3 };
enum class AudioDirection : uint8_t { Playback = 1, Capture };
enum class Operation : uint16_t { Query = 1, OpenAudio, CloseAudio };
enum class BridgeState : uint32_t { Unavailable, Ready };

struct AudioMetadata {
    uint32_t sampleRate;
    uint16_t framesPerPacket;
    AudioProfile profile;
    AudioCodec codec;
    uint8_t channels;
    uint8_t bitsPerSample; // Signed little-endian PCM in the handoff.
    uint16_t reserved;
};
struct ControlRequest {
    uint16_t version;
    Operation operation;
    uint32_t size;
    uint32_t session;
    AudioMetadata audio;
};
struct ControlReply {
    uint16_t version;
    uint16_t reserved;
    uint32_t size;
    BridgeState state;
    uint32_t session;
    uint32_t capacityFrames;
};
static_assert(sizeof(AudioMetadata) == 12 && sizeof(ControlRequest) == 24 &&
              sizeof(ControlReply) == 20);

// Versioned daemon-side ABI for an authenticated IPC adapter. The owning
// executor serializes the daemon and BTAudioHAL calls. Playback is produced by
// the HAL and consumed by the daemon; capture flows in the opposite direction.
class UserspaceBridge {
public:
    explicit UserspaceBridge(Hci *hci) : hci_(hci) {}
    Status control(const ControlRequest &, ControlReply &);
    Status sendHci(Bytes frame);
    Status receiveHci(Packet &frame);
    Status writePcm(uint32_t session, AudioDirection, Bytes pcm, size_t &frames);
    Status readPcm(uint32_t session, AudioDirection, uint8_t *pcm, size_t capacity,
                   size_t &frames);
    void disconnect();

private:
    static constexpr size_t capacity = 8192;
    struct Ring {
        uint8_t data[capacity]{};
        size_t head = 0, used = 0;
    };
    Status audioRing(uint32_t session, AudioDirection, Ring *&, size_t &stride);
    bool available();

    Hci *hci_;
    AudioMetadata metadata_{};
    Ring playback_, capture_;
    uint32_t session_ = 0, nextSession_ = 1, generation_ = 0;
};

} // namespace dodge::bt
