// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBtDaemon27.h"
#include <cstring>

namespace dodge::bt::user {
namespace {
constexpr uint16_t inquiry = 0x0401, inquiryCancel = 0x0402, createConnection = 0x0405;
constexpr uint16_t authenticationRequested = 0x0411, confirmYes = 0x042c, confirmNo = 0x042d;
constexpr uint16_t ioCapabilityReply = 0x042b, ioCapabilityReject = 0x0434;
constexpr uint16_t linkKeyNegative = 0x040c, pinNegative = 0x040e;
constexpr uint16_t leParameters = 0x200b, leEnable = 0x200c, pairingMode = 0x0c56;
constexpr uint16_t createCancel = 0x0408;
constexpr uint64_t pairingMs = 30000;

uint16_t le16(const uint8_t *p) { return p[0] | uint16_t(p[1]) << 8; }
uint32_t le32(const uint8_t *p) { return le16(p) | uint32_t(le16(p + 2)) << 16; }
bool same(Address a, Address b) { return !std::memcmp(a.bytes, b.bytes, 6); }
Address address(const uint8_t *p) {
    Address a;
    std::memcpy(a.bytes, p, sizeof(a.bytes));
    return a;
}

bool profileValid(AudioMetadata audio) {
    if (audio.reserved || audio.bitsPerSample != 16 || !audio.framesPerPacket ||
        audio.framesPerPacket > 1024 || !audio.channels || audio.channels > 2)
        return false;
    switch (audio.profile) {
    case AudioProfile::A2dp:
        return (audio.codec == AudioCodec::Sbc || audio.codec == AudioCodec::Aac) &&
               (audio.sampleRate == 16000 || audio.sampleRate == 32000 ||
                audio.sampleRate == 44100 || audio.sampleRate == 48000);
    case AudioProfile::Hfp:
        return audio.channels == 1 && ((audio.sampleRate == 8000 && audio.codec == AudioCodec::Cvsd) ||
               (audio.sampleRate == 16000 && audio.codec == AudioCodec::Msbc) ||
               (audio.sampleRate == 32000 && audio.codec == AudioCodec::Lc3));
    case AudioProfile::LeAudio:
        return audio.codec == AudioCodec::Lc3 && (audio.sampleRate == 8000 || audio.sampleRate == 16000 ||
               audio.sampleRate == 24000 || audio.sampleRate == 32000 || audio.sampleRate == 44100 ||
               audio.sampleRate == 48000);
    }
    return false;
}
}

bool audioMetadata(unsigned profile, AudioMetadata &out) {
    switch (profile) {
    case 1: out = {48000, 240, AudioProfile::A2dp, AudioCodec::Sbc, 2, 16, 0}; return true;
    case 2: out = {16000, 120, AudioProfile::Hfp, AudioCodec::Msbc, 1, 16, 0}; return true;
    case 3: out = {48000, 240, AudioProfile::LeAudio, AudioCodec::Lc3, 2, 16, 0}; return true;
    default: return false;
    }
}
Status Daemon::submit(uint16_t opcode, const uint8_t *params, size_t size) {
    uint8_t frame[4 + 255] = {1, uint8_t(opcode), uint8_t(opcode >> 8), uint8_t(size)};
    if (size)
        std::memcpy(frame + 4, params, size);
    return ops_.send(ops_.context, {frame, size + 4});
}
Peer *Daemon::find(Address a, bool le, uint8_t type, bool create) {
    if (same(a, {}))
        return nullptr;
    for (unsigned i = 0; i < peerCount_; ++i) {
        if (peers_[i].le == le && peers_[i].addressType == type && same(peers_[i].address, a))
            return &peers_[i];
    }
    if (!create || peerCount_ == sizeof(peers_) / sizeof(peers_[0]))
        return nullptr;
    auto &peer = peers_[peerCount_++];
    peer = {};
    peer.address = a;
    peer.le = le;
    peer.addressType = type;
    return &peer;
}
Peer *Daemon::byHandle(uint16_t handle) {
    for (unsigned i = 0; i < peerCount_; ++i)
        if (peers_[i].handle == handle)
            return &peers_[i];
    return nullptr;
}
Status Daemon::discover(bool le) {
    if (discovering_ || pending_)
        return Status::Busy;
    constexpr uint8_t classic[] = {0x33, 0x8b, 0x9e, 8, 0};
    constexpr uint8_t lowEnergy[] = {0, 0x10, 0, 0x10, 0, 0, 0};
    const auto status = le ? submit(leParameters, lowEnergy, sizeof(lowEnergy)) :
                             submit(inquiry, classic, sizeof(classic));
    if (status == Status::Ok) {
        leScan_ = le;
        discovering_ = true;
        discoveryUntil_ = now_ + (le ? 10000 : 12000);
        unsigned remaining = 0;
        for (unsigned i = 0; i < peerCount_; ++i) {
            const auto &peer = peers_[i];
            if (peer.le != le || peer.handle != 0xffff || peer.pairing == Pairing::Paired)
                peers_[remaining++] = peer;
        }
        peerCount_ = remaining;
    }
    return status;
}
Status Daemon::authenticate(Peer &peer) {
    const uint8_t handle[] = {uint8_t(peer.handle), uint8_t(peer.handle >> 8)};
    const auto status = submit(authenticationRequested, handle, sizeof(handle));
    if (status == Status::Ok)
        peer.pairing = Pairing::Authenticating;
    return status;
}
Status Daemon::pair(Address a) {
    if (pending_ || discovering_)
        return Status::Busy;
    // The daemon handles controller-side Classic SSP. LE SMP belongs to the host profile stack.
    auto *peer = find(a, false, 0, false);
    if (!peer)
        return Status::Invalid;
    Status status;
    if (peer->handle != 0xffff) {
        status = authenticate(*peer);
    } else {
        uint8_t params[13] = {};
        std::memcpy(params, a.bytes, sizeof(a.bytes));
        params[6] = 0x18;
        params[7] = 0xcc;
        params[8] = 1;
        params[12] = 1;
        status = submit(createConnection, params, sizeof(params));
        if (status == Status::Ok)
            peer->pairing = Pairing::Connecting;
    }
    if (status == Status::Ok) {
        pending_ = peer;
        confirmed_ = false;
        pairingUntil_ = now_ + pairingMs;
    }
    return status;
}
Status Daemon::confirm(Address a, bool accept) {
    if (!pending_ || pending_->pairing != Pairing::Confirmation || !same(pending_->address, a))
        return Status::Invalid;
    const auto status = submit(accept ? confirmYes : confirmNo, a.bytes, sizeof(a.bytes));
    if (status == Status::Ok) {
        if (accept) {
            confirmed_ = true;
            pending_->pairing = Pairing::Authenticating;
            pending_->passkey = 0;
        } else {
            failPair();
        }
    }
    return status;
}
void Daemon::failPair() {
    if (pending_) {
        pending_->pairing = Pairing::Failed;
        pending_->passkey = 0;
        pending_ = nullptr;
    }
}

bool Daemon::event(Bytes bytes, uint64_t now) {
    if (!bytes.data || bytes.size < 3 || bytes.data[0] != uint8_t(H4::Event) ||
        bytes.data[2] != bytes.size - 3)
        return false;
    const auto *p = bytes.data + 3;
    const size_t n = bytes.size - 3;
    switch (bytes.data[1]) {
    case 0x01: // Inquiry Complete
        if (n != 1) return false;
        if (!leScan_) discovering_ = false;
        return true;
    case 0x02:
    case 0x22:
    case 0x2f: { // Inquiry results
        const bool extended = bytes.data[1] == 0x2f;
        const unsigned stride = extended ? 254 : 14;
        if (!n || (extended && p[0] != 1) || n != 1u + p[0] * stride)
            return false;
        if (!discovering_ || leScan_) return true;
        for (unsigned i = 0; i < p[0]; ++i) {
            const auto *item = p + 1 + i * stride;
            if (auto *peer = find(address(item), false, 0, true))
                peer->rssi = bytes.data[1] == 0x02 ? 127 : int8_t(item[13]);
        }
        return true;
    }
    case 0x3e: { // LE legacy advertising reports.
        if (n < 2 || p[0] != 0x02)
            return false;
        size_t cursor = 2;
        for (unsigned i = 0; i < p[1]; ++i) {
            if (n - cursor < 10 || p[cursor + 1] > 1 || p[cursor + 8] > 31 ||
                size_t(p[cursor + 8]) + 10 > n - cursor)
                return false;
            cursor += p[cursor + 8] + 10;
        }
        if (cursor != n) return false;
        if (!discovering_ || !leScan_) return true;
        for (cursor = 2; cursor < n; cursor += p[cursor + 8] + 10)
            if (auto *peer = find(address(p + cursor + 2), true, p[cursor + 1], true))
                peer->rssi = int8_t(p[cursor + 9 + p[cursor + 8]]);
        return true;
    }
    case 0x03: { // Classic connection complete
        if (n != 11) return false;
        auto *peer = find(address(p + 3), false, 0, !p[0]);
        if (peer && !p[0] && p[9] == 1)
            peer->handle = le16(p + 1);
        if (peer && peer == pending_ && peer->pairing == Pairing::Connecting &&
            (p[0] || p[9] != 1 || authenticate(*peer) != Status::Ok))
            failPair();
        return true;
    }
    case 0x05: // Disconnection complete
        if (n != 4) return false;
        if (auto *peer = byHandle(le16(p + 1)); peer && !p[0]) {
            peer->handle = 0xffff;
            if (peer == pending_)
                failPair();
        }
        return true;
    case 0x06: // Authentication Complete
        if (n != 3) return false;
        if (pending_ && pending_->handle == le16(p + 1)) {
            if (p[0] || pending_->pairing != Pairing::Authenticating || !confirmed_)
                failPair();
            else {
                pending_->pairing = Pairing::Paired;
                pending_ = nullptr;
            }
        }
        return true;
    case 0x16: // PIN Code Request
    case 0x17: // Link Key Request
        if (n != 6) return false;
        submit(bytes.data[1] == 0x16 ? pinNegative : linkKeyNegative, p, n);
        return true;
    case 0x31: { // IO Capability Request
        if (n != 6) return false;
        uint8_t fields[9] = {};
        std::memcpy(fields, p, 6);
        if (pending_ && same(pending_->address, address(p))) {
            fields[6] = 1; // DisplayYesNo, no OOB, general bonding with MITM.
            fields[8] = 5;
            if (submit(ioCapabilityReply, fields, sizeof(fields)) != Status::Ok)
                failPair();
        } else {
            fields[6] = 0x18;
            submit(ioCapabilityReject, fields, 7);
        }
        return true;
    }
    case 0x33: // User Confirmation Request
        if (n != 10 || le32(p + 6) > 999999) return false;
        if (pending_ && pending_->pairing == Pairing::Authenticating && same(pending_->address, address(p))) {
            pending_->pairing = Pairing::Confirmation;
            pending_->passkey = le32(p + 6);
            pairingUntil_ = now + pairingMs;
        } else {
            submit(confirmNo, p, 6);
        }
        return true;
    case 0x36: // Simple Pairing Complete
        if (n != 7) return false;
        if (p[0] && pending_ && same(pending_->address, address(p + 1)))
            failPair();
        return true;
    case 0x0e: { // Command Complete
        if (n < 4) return false;
        const uint16_t opcode = le16(p + 1);
        if (discovering_ && leScan_ && opcode == leParameters) {
            const uint8_t enable[] = {1, 1};
            if (p[3] || submit(leEnable, enable, sizeof(enable)) != Status::Ok)
                discovering_ = false;
        } else if (discovering_ && leScan_ && opcode == leEnable && p[3]) {
            discovering_ = false;
        }
        return true;
    }
    case 0x0f: { // Command Status
        if (n != 4) return false;
        const uint16_t opcode = le16(p + 2);
        if (p[0] && opcode == inquiry)
            discovering_ = false;
        if (p[0] && (opcode == createConnection || opcode == authenticationRequested))
            failPair();
        return true;
    }
    default:
        return true;
    }
}

void Daemon::forgetLink() {
    ready_ = false;
    session_ = capacity_ = stride_ = 0;
    audio_ = {};
    audioOwner_ = 0;
    pending_ = nullptr;
    peerCount_ = 0;
    discovering_ = leScan_ = false;
}
void Daemon::closeAudio() {
    if (!session_)
        return;
    const ControlRequest close{ipcVersion, Operation::CloseAudio, sizeof(ControlRequest), session_, {}};
    ControlReply reply{};
    uint32_t generation = 0;
    if (ops_.control(ops_.context, close, reply, generation) != Status::Ok || generation != generation_) {
        ops_.reset(ops_.context);
        forgetLink();
    }
    session_ = capacity_ = stride_ = 0;
    audio_ = {};
    audioOwner_ = 0;
}
void Daemon::disconnect(uint64_t client) {
    if (client && client == audioOwner_)
        closeAudio();
}
void Daemon::shutdown() {
    if (discovering_) {
        const uint8_t disable[] = {0, 0};
        if (leScan_) submit(leEnable, disable, sizeof(disable));
        else submit(inquiryCancel, nullptr, 0);
    }
    if (pending_ && pending_->pairing == Pairing::Confirmation)
        confirm(pending_->address, false);
    else if (pending_ && pending_->pairing == Pairing::Connecting)
        submit(createCancel, pending_->address.bytes, sizeof(Address::bytes));
    closeAudio();
    ops_.reset(ops_.context);
    forgetLink();
}
void Daemon::poll(uint64_t now) {
    now_ = now;
    if (now >= pollAt_) {
        pollAt_ = now + (ready_ ? 100 : 500);
        const ControlRequest query{ipcVersion, Operation::Query, sizeof(ControlRequest), 0, {}};
        ControlReply reply{};
        uint32_t generation = 0;
        if (ops_.control(ops_.context, query, reply, generation) != Status::Ok ||
            reply.version != ipcVersion || reply.size != sizeof(reply) || !generation ||
            reply.state != BridgeState::Ready) {
            forgetLink();
        } else if (!ready_ || generation != generation_) {
            forgetLink();
            generation_ = generation;
            ready_ = true;
            const uint8_t enable = 1;
            submit(pairingMode, &enable, 1);
        }
    }
    if (!ready_)
        return;
    for (unsigned i = 0; i < 16; ++i) {
        if (ops_.receive(ops_.context, packet_) != Status::Ok)
            break;
        if (packet_.size <= sizeof(packet_.data))
            event({packet_.data, packet_.size}, now);
    }
    if (discovering_ && now >= discoveryUntil_) {
        const uint8_t disable[] = {0, 0};
        if (leScan_) submit(leEnable, disable, sizeof(disable));
        else submit(inquiryCancel, nullptr, 0);
        discovering_ = false;
    }
    if (pending_ && now >= pairingUntil_) {
        if (pending_->pairing == Pairing::Confirmation)
            confirm(pending_->address, false);
        else if (pending_->pairing == Pairing::Connecting)
            submit(createCancel, pending_->address.bytes, sizeof(Address::bytes));
        failPair();
    }
}

Reply Daemon::request(uint64_t client, bool owner, const Command &cmd, Bytes data, uint8_t *out, size_t &size) {
    Reply reply{};
    reply.ready = ready_;
    reply.generation = generation_;
    reply.peerCount = owner ? peerCount_ : 0;
    const size_t bufferCapacity = size;
    size = 0;
    if (!client || cmd.version != protocolVersion || cmd.reserved || data.size > maxPcm ||
        (data.size && !data.data) || (data.size && cmd.action != Action::Playback && cmd.action != Action::FeedCapture))
        return reply;
    if (!ready_ && cmd.action != Action::Query) {
        reply.status = Status::Unavailable;
        return reply;
    }

    switch (cmd.action) {
    case Action::Query:
        reply.status = Status::Ok;
        if (owner) {
            reply.session = session_;
            reply.capacityFrames = capacity_;
            reply.audio = audio_;
        }
        return reply;
    case Action::Discover:
        if (owner && cmd.value <= 1)
            reply.status = discover(cmd.value != 0);
        return reply;
    case Action::Peer:
        if (owner && cmd.value < peerCount_) {
            reply.peer = peers_[cmd.value];
            reply.status = Status::Ok;
        }
        return reply;
    case Action::Pair:
        if (owner)
            reply.status = pair(cmd.address);
        return reply;
    case Action::Confirm:
        if (owner && cmd.value <= 1)
            reply.status = confirm(cmd.address, cmd.value != 0);
        return reply;
    case Action::Open: {
        if (cmd.session || !profileValid(cmd.audio))
            return reply;
        if (session_) {
            reply.status = Status::Busy;
            return reply;
        }
        const ControlRequest open{ipcVersion, Operation::OpenAudio, sizeof(ControlRequest), 0, cmd.audio};
        ControlReply result{};
        uint32_t generation = 0;
        reply.status = ops_.control(ops_.context, open, result, generation);
        if (reply.status != Status::Ok)
            return reply;
        if (result.version != ipcVersion || result.size != sizeof(result) || result.state != BridgeState::Ready ||
            !result.session || !result.capacityFrames || generation != generation_) {
            ops_.reset(ops_.context);
            forgetLink();
            reply.status = Status::Protocol;
            return reply;
        }
        session_ = reply.session = result.session;
        capacity_ = reply.capacityFrames = result.capacityFrames;
        audioOwner_ = client;
        stride_ = cmd.audio.channels * 2;
        audio_ = reply.audio = cmd.audio;
        return reply;
    }
    default: break;
    }

    const bool media = cmd.action == Action::TakePlayback || cmd.action == Action::FeedCapture;
    if (!session_ || cmd.session != session_ || (media ? !owner : client != audioOwner_))
        return reply;
    reply.session = session_;
    reply.capacityFrames = capacity_;
    if (cmd.action == Action::Close) {
        closeAudio();
        reply.status = ready_ ? Status::Ok : Status::Unavailable;
    } else if (cmd.action == Action::Playback || cmd.action == Action::FeedCapture) {
        const auto direction = media ? AudioDirection::Capture : AudioDirection::Playback;
        if (data.size && data.size % stride_ == 0 && (!media || audio_.profile != AudioProfile::A2dp))
            reply.status = ops_.write(ops_.context, session_, direction, data);
    } else if (cmd.action == Action::Capture || cmd.action == Action::TakePlayback) {
        const auto direction = media ? AudioDirection::Playback : AudioDirection::Capture;
        if (out && cmd.value && cmd.value <= maxPcm && cmd.value <= bufferCapacity &&
            cmd.value % stride_ == 0 && (media || audio_.profile != AudioProfile::A2dp)) {
            size = cmd.value;
            reply.status = ops_.read(ops_.context, session_, direction, out, size);
            if (reply.status != Status::Ok || size > cmd.value || size % stride_) {
                if (reply.status == Status::Ok)
                    reply.status = Status::Protocol;
                size = 0;
            }
        }
    }
    return reply;
}
}
