// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "../../drivers/DodgeBluetooth27/DodgeBtUserspaceBridge27.h"

namespace dodge::bt::user {
constexpr char machService[] = "org.unixnu.dodge.btd";
constexpr char kernelService[] = "DodgeBluetooth27";
constexpr uint32_t protocolVersion = 1;
constexpr size_t maxPcm = 1024;
// Type-0 IOKit connection to the serialized DodgeBluetooth27 UserspaceBridge.
// BridgeControl: ControlRequest in, ControlReply and Hci::generation() out.
// HciSend/HciReceive: one H4 frame. Empty receive returns kIOReturnBusy.
// PcmWrite/PcmRead: [session, AudioDirection] and native PCM bytes.
// Call UserspaceBridge::disconnect() when the owning connection closes.
enum Selector : uint32_t { BridgeControl, HciSend, HciReceive, PcmWrite, PcmRead };

// The launchd Mach service accepts one Command as DATA under "command".
// Replies carry a Reply under "reply"; ring transfers use DATA under "pcm".
// The root media client obtains the active session and format through Query,
// then consumes TakePlayback and supplies FeedCapture for that profile.
enum class Action : uint16_t { Query = 1, Discover, Peer, Pair, Confirm, Open, Close,
                               Playback, Capture, TakePlayback, FeedCapture };
enum class Pairing : uint8_t { Idle, Connecting, Authenticating, Confirmation, Paired, Failed };
struct Address { uint8_t bytes[6]; };
struct Command {
    uint16_t version = protocolVersion;
    Action action{};
    uint32_t session = 0;
    uint32_t value = 0; // Discovery kind, peer index, comparison decision, or PCM capacity in bytes.
    AudioMetadata audio{};
    Address address{};
    uint16_t reserved = 0;
};
struct Peer {
    Address address{};
    uint16_t handle = 0xffff;
    uint32_t passkey = 0;
    int8_t rssi = 127;
    uint8_t addressType = 0;
    uint8_t le = 0;
    Pairing pairing = Pairing::Idle;
};
struct Reply {
    uint32_t version = protocolVersion;
    Status status = Status::Invalid;
    uint32_t generation = 0, session = 0, capacityFrames = 0, peerCount = 0;
    uint8_t ready = 0, reserved[3]{};
    Peer peer{};
    AudioMetadata audio{};
};
static_assert(sizeof(Command) == 32 && sizeof(Peer) == 16 && sizeof(Reply) == 56);

struct Ops {
    void *context;
    Status (*control)(void *, const ControlRequest &, ControlReply &, uint32_t &generation);
    Status (*send)(void *, Bytes);
    Status (*receive)(void *, Packet &);
    Status (*write)(void *, uint32_t, AudioDirection, Bytes);
    Status (*read)(void *, uint32_t, AudioDirection, uint8_t *, size_t &);
    void (*reset)(void *);
};

class Daemon {
public:
    explicit Daemon(Ops ops) : ops_(ops) {}
    Reply request(uint64_t client, bool owner, const Command &, Bytes payload, uint8_t *out, size_t &size);
    void poll(uint64_t nowMs);
    void disconnect(uint64_t client);
    void shutdown();
    bool event(Bytes, uint64_t nowMs);
private:
    Status submit(uint16_t opcode, const uint8_t *params, size_t size);
    Status discover(bool le);
    Status pair(Address);
    Status confirm(Address, bool accept);
    void forgetLink();
    void closeAudio();
    Peer *find(Address, bool le, uint8_t type, bool create);
    Peer *byHandle(uint16_t);
    void failPair();
    Status authenticate(Peer &);

    Ops ops_;
    Peer peers_[32]{};
    Packet packet_;
    uint32_t generation_ = 0, session_ = 0, capacity_ = 0;
    uint64_t audioOwner_ = 0, now_ = 0, pollAt_ = 0, discoveryUntil_ = 0, pairingUntil_ = 0;
    uint32_t stride_ = 0;
    AudioMetadata audio_{};
    unsigned peerCount_ = 0;
    bool ready_ = false, discovering_ = false, leScan_ = false, confirmed_ = false;
    Peer *pending_ = nullptr;
};

bool audioMetadata(unsigned profile, AudioMetadata &);
}
