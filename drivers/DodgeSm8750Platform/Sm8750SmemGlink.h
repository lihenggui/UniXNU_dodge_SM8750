#pragma once

#include "Sm8750Io.h"

namespace dodge::sm8750 {

struct SmemItem { uint32_t offset, bytes; };
struct SocInfo {
    uint32_t format, socId, revision;
    char buildId[33];
    uint32_t hardwarePlatform, platformVersion, platformSubtype;
};

// Base points to the full SMEM region, including its final TOC page.
class Smem {
public:
    static constexpr uint16_t Apps = 0, Global = 0xfffe;
    Smem(volatile void *memory, uint32_t bytes)
        : base_(static_cast<volatile uint8_t *>(memory)), bytes_(bytes) {}
    Status item(uint16_t host, uint16_t remote, uint16_t id, SmemItem &out) const;
    Status socInfo(SocInfo &out) const;

    volatile uint8_t *base() const { return base_; }

private:
    volatile uint8_t *base_;
    uint32_t bytes_;
};

enum class GlinkEdge { rpm, adsp, mss };

struct GlinkPipe {
    volatile uint32_t *tail;
    volatile uint32_t *head;
    volatile uint8_t *data;
    uint32_t bytes;
};

struct GlinkPipes { GlinkPipe tx, rx; };

// Resolves existing firmware or boot-owner allocations. RX data may appear
// later, in which case rx carries the descriptor indices and no data.
Status smemGlinkPipes(const Smem &smem, GlinkEdge edge, GlinkPipes &out);
// Legacy RPM GLINK uses a separate message-RAM TOC. Supply its mapped region.
Status rpmGlinkPipes(volatile void *messageRam, uint32_t size, GlinkPipes &out);

class Glink {
public:
    using Doorbell = void (*)(void *);
    using Receive = void (*)(void *, const uint8_t *, uint32_t);

    // Attach to the supplied indices without resetting them. Reset owned
    // indices separately at a firmware epoch boundary, before binding.
    Status bind(GlinkEdge edge, GlinkPipes pipes, Doorbell kick, void *context);
    Status attachReceive(GlinkPipe rx);
    // Callbacks run synchronously on the polling owner. The receive buffer
    // remains owned by the caller through channel close or transport teardown.
    Status channel(const char *name, bool initiate, uint8_t *buffer, uint32_t capacity,
                   Receive receive, void *context, uint16_t &localId);
    Status close(uint16_t localId);
    Status send(uint16_t localId, const void *data, uint32_t length);
    Status poll(unsigned budget, unsigned &consumed);

private:
    static constexpr unsigned ChannelCount = 8, MaxIntents = 48, NameBytes = 32;
    struct Intent { uint32_t id, size; bool busy; };
    struct Channel {
        char name[NameBytes];
        uint8_t *buffer;
        uint32_t capacity, filled, remaining, requested;
        Receive receive;
        void *context;
        Intent intents[MaxIntents];
        uint16_t local, remote;
        bool initiate, openSent, openAck, remoteAck, closing, closeSent;
        bool advertised, doneDue, grantDue;
        bool up() const { return openAck && remoteAck && !closing; }
    };

    Status transmit(uint16_t cmd, uint16_t id, uint32_t value,
                    const uint8_t *data = nullptr, uint32_t bytes = 0,
                    bool dataHeader = false);
    Status progress(Channel &channel);
    Status receiveOne();
    Channel *findLocal(uint16_t id);
    Channel *findRemote(uint16_t id);
    Channel *findName(const char *name);

    TryLock lock_;
    GlinkPipes pipes_{};
    GlinkEdge edge_ = GlinkEdge::rpm;
    Doorbell kick_ = nullptr;
    void *context_ = nullptr;
    Channel channels_[ChannelCount]{};
    uint16_t nextId_ = 1;
    uint32_t features_ = 0;
    uint32_t notifiedTail_ = UINT32_MAX;
    bool versionSent_ = false, agreed_ = false, failed_ = false;
};

} // namespace dodge::sm8750
