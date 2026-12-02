// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::audio {

constexpr unsigned sampleRate = 48000;
constexpr unsigned sampleBits = 24;
constexpr unsigned playbackChannels = 2;
constexpr unsigned captureChannels = 4;
constexpr unsigned periodFrames = 240;
constexpr unsigned dmaSlotBytes = 4096;
constexpr unsigned dmaSlots = 4;
constexpr unsigned dmaBytes = 2 * dmaSlots * dmaSlotBytes;

enum class Direction : uint8_t { Playback, Capture };
enum class GraphState : uint8_t { Closed, Open, Prepared, Running };

struct Payload {
    const uint8_t *data = nullptr;
    size_t size = 0;
};

struct GraphDescription {
    uint32_t subgraph;
    Payload open;
    Payload configure;
};

struct StreamDescription {
    GraphDescription device;
    GraphDescription stream;
    uint32_t endpoint;
    uint32_t clientPort;
    Payload endpointConfig;
};

struct AudioReachTopology {
    StreamDescription playback;
    StreamDescription capture;
};

struct DmaRegion {
    int32_t *cpu;
    uint64_t dspAddress;
    size_t size;
};

struct AdspTransport {
    void *context;
    // Boot PIL/PAS, vote LPASS resources and connect the GPR GLINK channel.
    bool (*boot)(void *);
    // Synchronously revoke DSP access to the DMA arena, including after failed boot.
    void (*quiesce)(void *);
    bool (*exchange)(void *, Payload, uint8_t *, size_t, size_t &replyBytes);
    // Copies the packet before returning. Completions arrive on the owner workloop.
    bool (*post)(void *, Payload);
    // Cache maintenance for the given byte range and transfer direction.
    void (*sync)(void *, size_t offset, size_t bytes, Direction, bool forDevice);
};

// A single owner workloop serializes lifecycle, DMA completion and PCM access.
class DodgeAdspAudioReach27 {
public:
    DodgeAdspAudioReach27(AdspTransport, DmaRegion, const AudioReachTopology &);
    DodgeAdspAudioReach27(const DodgeAdspAudioReach27 &) = delete;
    DodgeAdspAudioReach27 &operator=(const DodgeAdspAudioReach27 &) = delete;

    bool open();
    bool prepare();
    bool start();
    bool stop();
    void close();

    void subsystemRestart();
    bool recover();
    bool needsRecovery() const { return state_ != requested_; }
    GraphState state() const { return state_; }

    bool submitPlayback(const int32_t *pcm, unsigned frames);
    bool playbackAvailable() const;
    bool playbackDrained() const { return !queues_[0].used; }
    bool requestCapture();
    unsigned readCapture(int32_t *pcm, unsigned frames);
    bool complete(Payload);
    bool checkDmaTimeout(uint64_t hostNanoseconds);

private:
    struct Slot {
        uint32_t token;
        unsigned frames;
        unsigned consumed;
        unsigned offset;
        bool done;
    };
    struct Queue {
        Slot slots[dmaSlots];
        unsigned head;
        unsigned used;
        uint32_t watchedToken;
        uint64_t watchedSince;
    };

    bool advance(GraphState);
    bool powerAndOpen();
    bool graphCommand(uint32_t opcode, uint32_t subgraph);
    bool command(uint32_t opcode, Payload = {}, uint32_t port = 1,
                 uint32_t client = 3, uint32_t *value = nullptr);
    bool queue(Direction, const int32_t *, unsigned);
    uint32_t nextToken();
    void reset();
    static void retire(Queue &);

    AdspTransport transport_;
    DmaRegion dma_;
    AudioReachTopology topology_;
    Queue queues_[2]{};
    GraphState state_ = GraphState::Closed;
    GraphState requested_ = GraphState::Closed;
    uint32_t token_ = 0;
    uint32_t mapping_ = 0;
    bool powered_ = false;
};

} // namespace dodge::audio
