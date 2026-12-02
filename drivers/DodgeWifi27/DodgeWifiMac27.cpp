// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeWifiMac27.h"
#include "nw_control.h"

namespace dodge::wifi27 {
namespace {
constexpr uint64_t kScanTimeoutMs = 20000, kJoinTimeoutMs = 30000;

bool same(Address a, Address b) {
    for (unsigned i = 0; i < 6; ++i) if (a.bytes[i] != b.bytes[i]) return false;
    return true;
}
bool validAddress(Address address) {
    if (address.bytes[0] & 1) return false;
    for (uint8_t octet : address.bytes) if (octet) return true;
    return false;
}
bool dfs(Channel channel) {
    return channel.band == Band::GHz5 && channel.number >= 52 && channel.number <= 144;
}
bool psc(Channel channel) {
    return channel.band == Band::GHz6 && channel.number >= 5 && (channel.number - 5) % 16 == 0;
}
uint64_t addBounded(uint64_t base, uint64_t duration) {
    return base > UINT64_MAX - duration ? UINT64_MAX : base + duration;
}
} // namespace

bool operator==(Channel a, Channel b) {
    return a.number == b.number && (!a.number || a.band == b.band);
}

uint16_t frequencyMHz(Channel channel) {
    const unsigned n = channel.number;
    switch (channel.band) {
    case Band::GHz2: return n == 14 ? 2484 : n >= 1 && n <= 13 ? 2407 + 5 * n : 0;
    case Band::GHz5:
        if ((n >= 36 && n <= 64 && n % 4 == 0) || (n >= 100 && n <= 144 && n % 4 == 0) ||
            (n >= 149 && n <= 177 && n % 4 == 1)) return 5000 + 5 * n;
        return 0;
    case Band::GHz6:
        return n == 2 ? 5935 : n >= 1 && n <= 233 && n % 4 == 1 ? 5950 + 5 * n : 0;
    }
    return 0;
}

bool Station::online() const {
    return transport_ && transport_->ready() && state_ != StationState::Fault;
}

Result Station::start(const Transport *transport, const StationOps *ops, bool legacyTkip) {
    if (transport_) return Result::Busy;
    if (!transport || !transport->ready() || !ops) return Result::Unavailable;
    if (!ops->channelAllowed || !ops->scan || !ops->authenticate || !ops->associate || !ops->setPort ||
        !ops->disconnect || !ops->control) return Result::Invalid;
    transport_ = transport;
    ops_ = *ops;
    legacyTkip_ = legacyTkip;
    state_ = StationState::Idle;
    return Result::Ok;
}

Result Station::stop() {
    if (!transport_) return Result::Ok;
    const auto result = disconnect();
    if (result != Result::Ok) return result;
    transport_ = nullptr;
    state_ = StationState::Offline;
    session_ = bssCount_ = channelCount_ = 0;
    return Result::Ok;
}

bool Station::begin(uint64_t now, uint64_t &generation) {
    if (now < clock_ || generation_ == UINT64_MAX) return false;
    clock_ = now;
    generation = ++generation_;
    return true;
}

Result Station::scan(const Channel *channels, size_t count, bool active, uint64_t now, uint64_t &generation) {
    generation = 0;
    if (!online()) return Result::Unavailable;
    if (state_ != StationState::Idle) return Result::Busy;
    if (!channels || !count || count > kScanLimit) return Result::Invalid;
    for (size_t i = 0; i < count; ++i) {
        const auto channel = channels[i];
        if (!frequencyMHz(channel) || !ops_.channelAllowed(ops_.context, channel, false)) return Result::Denied;
        for (size_t j = 0; j < i; ++j) if (channels[j] == channel) return Result::Invalid;
        const bool activeChannel = active && !dfs(channel) && channel.number != 14 &&
                                   (channel.band != Band::GHz6 || psc(channel));
        channels_[i] = {channel, activeChannel && ops_.channelAllowed(ops_.context, channel, true)};
    }
    if (!begin(now, generation)) return Result::Stale;
    if (!ops_.scan(ops_.context, channels_, count, generation)) {
        generation = 0;
        return Result::Fault;
    }
    bssCount_ = 0;
    channelCount_ = count;
    deadline_ = addBounded(now, kScanTimeoutMs);
    state_ = StationState::Scanning;
    return Result::Ok;
}

Result Station::reportBss(uint64_t generation, const Bss &entry) {
    if (!online()) return Result::Unavailable;
    if (generation != generation_ || state_ != StationState::Scanning) return Result::Stale;
    if (!validAddress(entry.bssid) || entry.ssidLength > 32 || !entry.security || (entry.security & 0xf0))
        return Result::Invalid;
    size_t slot = 0;
    while (slot < channelCount_ && !(channels_[slot].channel == entry.channel)) ++slot;
    if (slot == channelCount_) return Result::Denied;
    for (slot = 0; slot < bssCount_; ++slot) {
        if (same(bss_[slot].bssid, entry.bssid) && bss_[slot].channel == entry.channel) {
            bss_[slot] = entry;
            return Result::Ok;
        }
    }
    if (bssCount_ == kScanLimit) return Result::Full;
    bss_[bssCount_++] = entry;
    return Result::Ok;
}

Result Station::scanDone(uint64_t generation, bool success) {
    if (!online()) return Result::Unavailable;
    if (generation != generation_ || state_ != StationState::Scanning) return Result::Stale;
    deadline_ = 0;
    state_ = StationState::Idle;
    if (success) return Result::Ok;
    bssCount_ = 0;
    return Result::Fault;
}

Result Station::connect(size_t index, Security security, uint64_t now, uint64_t &generation) {
    generation = 0;
    if (!online()) return Result::Unavailable;
    if (state_ != StationState::Idle) return Result::Busy;
    if (index >= bssCount_ || unsigned(security) > unsigned(Security::Wpa3Sae)) return Result::Invalid;
    const auto &bss = bss_[index];
    if (!(bss.security & securityBit(security)) || (security == Security::Wpa1Tkip && !legacyTkip_) ||
        (security == Security::Wpa3Sae && !bss.pmf) ||
        (bss.channel.band == Band::GHz6 && security != Security::Wpa3Sae) ||
        !ops_.channelAllowed(ops_.context, bss.channel, true)) return Result::Denied;
    constexpr uint32_t kRsn = 0x000fac00;
    constexpr AssociationPolicy policies[] = {
        {}, {kRsn | 2, kRsn | 2, kRsn | 2, 1, false},
        {kRsn | 4, kRsn | 4, kRsn | 2, 2, false},
        {kRsn | 4, kRsn | 4, kRsn | 8, 4, true},
    };
    if (!begin(now, generation)) return Result::Stale;
    target_ = bss;
    security_ = security;
    policy_ = policies[unsigned(security)];
    state_ = StationState::Authenticating;
    deadline_ = addBounded(now, kJoinTimeoutMs);
    if (ops_.setPort(ops_.context, false) &&
        ops_.authenticate(ops_.context, target_, security_, policy_, generation)) return Result::Ok;
    generation = 0;
    return finish(Result::Fault);
}

Result Station::authenticated(uint64_t generation, bool success) {
    if (!online()) return Result::Unavailable;
    if (generation != generation_ || state_ != StationState::Authenticating) return Result::Stale;
    if (!success) return finish(Result::Denied);
    state_ = StationState::Associating;
    if (!ops_.associate(ops_.context, target_, generation)) return finish(Result::Fault);
    return Result::Ok;
}

Result Station::associated(uint64_t generation, bool success) {
    if (!online()) return Result::Unavailable;
    if (generation != generation_ || state_ != StationState::Associating) return Result::Stale;
    if (!success) return finish(Result::Denied);
    if (security_ != Security::Open) {
        state_ = StationState::Keys;
        return Result::Ok;
    }
    if (!ops_.setPort(ops_.context, true)) return finish(Result::Fault);
    state_ = StationState::Associated;
    deadline_ = 0;
    return Result::Ok;
}

Result Station::keysInstalled(uint64_t generation, bool pairwise, bool group, bool pmf) {
    if (!online()) return Result::Unavailable;
    if (generation != generation_ || state_ != StationState::Keys) return Result::Stale;
    if (!pairwise || !group || (policy_.pmfRequired && !pmf)) return finish(Result::Denied);
    if (!ops_.setPort(ops_.context, true)) return finish(Result::Fault);
    state_ = StationState::Associated;
    deadline_ = 0;
    return Result::Ok;
}

Result Station::finish(Result result) {
    const bool closed = ops_.setPort(ops_.context, false);
    const bool stopped = ops_.disconnect(ops_.context);
    if (state_ == StationState::Scanning) bssCount_ = 0;
    deadline_ = 0;
    state_ = closed && stopped ? StationState::Idle : StationState::Fault;
    return state_ == StationState::Fault ? Result::Fault : result;
}

Result Station::disconnect() {
    if (state_ == StationState::Offline || state_ == StationState::Idle) return Result::Ok;
    return finish(Result::Ok);
}

Result Station::advance(uint64_t nowMs) {
    if (nowMs < clock_) return Result::Stale;
    clock_ = nowMs;
    if (!online()) {
        if (transport_ && !transport_->ready()) {
            bssCount_ = 0;
            session_ = 0;
            if (disconnect() != Result::Ok) return Result::Fault;
        }
        return Result::Unavailable;
    }
    if (deadline_ && nowMs >= deadline_) return finish(Result::TimedOut);
    return Result::Ok;
}

Result Station::openControl(uint64_t session, bool privileged) {
    if (!online()) return Result::Unavailable;
    if (!privileged) return Result::Denied;
    if (!session) return Result::Invalid;
    if (session_) return Result::Busy;
    session_ = session;
    return Result::Ok;
}

Result Station::closeControl(uint64_t session) {
    if (!session || session != session_) return Result::Stale;
    session_ = 0;
    return disconnect();
}

bool Station::allowsControl(unsigned operation) const {
    switch (operation) {
    case NW_CONTROL_AUTHENTICATE: return state_ == StationState::Authenticating;
    case NW_CONTROL_ASSOCIATE: return state_ == StationState::Associating;
    case NW_CONTROL_SET_KEY: case NW_CONTROL_TX_EAPOL:
        return state_ == StationState::Keys || state_ == StationState::Associated;
    case NW_CONTROL_SET_PORT: return state_ == StationState::Associated;
    case NW_CONTROL_SCAN: return state_ == StationState::Scanning;
    default: return true;
    }
}

bool Station::validJoinRequest(const nw_control_view &view) const {
    const auto matches = [&view](unsigned attribute, uint32_t expected) {
        uint32_t actual;
        return !nw_control_get_u32(&view, attribute, &actual) && actual == expected;
    };
    size_t bytes;
    const auto *bssid = static_cast<const uint8_t *>(nw_control_get(&view, NW_CONTROL_ATTR_BSSID, &bytes));
    if (!bssid || bytes != sizeof(Address::bytes) ||
        !matches(NW_CONTROL_ATTR_FREQUENCY, frequencyMHz(target_.channel))) return false;
    for (size_t i = 0; i < bytes; ++i) if (bssid[i] != target_.bssid.bytes[i]) return false;
    const auto *ssid = static_cast<const uint8_t *>(nw_control_get(&view, NW_CONTROL_ATTR_SSID, &bytes));
    if (!ssid || bytes > 32) return false;
    if (target_.ssidLength) {
        if (bytes != target_.ssidLength) return false;
        for (size_t i = 0; i < bytes; ++i) if (ssid[i] != target_.ssid[i]) return false;
    }
    if (view.header.operation == NW_CONTROL_AUTHENTICATE)
        return matches(NW_CONTROL_ATTR_AUTH_TYPE, security_ == Security::Wpa3Sae ? 4 : 0);
    return matches(NW_CONTROL_ATTR_PAIRWISE_CIPHER, policy_.pairwise) &&
           matches(NW_CONTROL_ATTR_GROUP_CIPHER, policy_.group) &&
           matches(NW_CONTROL_ATTR_AKM, policy_.akm) &&
           matches(NW_CONTROL_ATTR_WPA_VERSIONS, policy_.wpaVersions) &&
           (!policy_.pmfRequired || matches(NW_CONTROL_ATTR_MFP, 1));
}

Result Station::controlRequest(const void *request, size_t length, void *reply, size_t capacity, size_t &written) {
    written = 0;
    if (!online() || !session_) return Result::Unavailable;
    nw_control_view view{};
    if (nw_control_decode(request, length, &view) || view.header.kind != NW_CONTROL_REQUEST ||
        !view.header.sequence) return Result::Invalid;
    if (!reply || capacity < NW_CONTROL_HEADER_SIZE) return Result::Full;
    const uintptr_t in = uintptr_t(request), out = uintptr_t(reply);
    if (in <= out ? out - in < length : in - out < capacity) return Result::Invalid;
    if (view.header.session != session_) return Result::Stale;
    const auto operation = view.header.operation;
    int status = NW_CONTROL_OK;
    if (view.header.generation != generation_ && (operation != NW_CONTROL_INFO || view.header.generation))
        status = NW_CONTROL_STALE;
    else if (!allowsControl(operation))
        status = NW_CONTROL_NOT_READY;
    else if ((operation == NW_CONTROL_AUTHENTICATE || operation == NW_CONTROL_ASSOCIATE) &&
             !validJoinRequest(view))
        status = NW_CONTROL_INVALID;
    nw_control_builder builder{};
    if (nw_control_begin(&builder, reply, capacity, NW_CONTROL_REPLY, operation, view.header.sequence,
                         session_, generation_, status)) return Result::Fault;
    if (status == NW_CONTROL_OK) {
        status = ops_.control(ops_.context, view, builder);
        if (status < 0 || status >= NW_CONTROL_STATUS_MAX) status = NW_CONTROL_DRIVER_FAILED;
    }
    if (builder.bytes != reply || builder.length < NW_CONTROL_HEADER_SIZE || builder.length > capacity ||
        builder.length > NW_CONTROL_MAX_MESSAGE)
        return Result::Fault;
    nw_control_reply_state(&builder, generation_, status);
    written = builder.length;
    return Result::Ok;
}

namespace {
// The action frame and TLV layout follows the OWL implementation and the
// AWDL channel-hopping description in One Billion Apples' Secret Sauce.
uint16_t le16(const uint8_t *p) {
    return uint16_t(p[0]) | uint16_t(uint16_t(p[1]) << 8);
}

bool decodeSequence(const uint8_t *data, size_t count, unsigned padding, AwdlSequence &sequence) {
    if (count < 6 || data[0] != 15 || data[2] || data[3] != 3 || le16(data + 4) != 0xffff)
        return false;
    const unsigned encoding = data[1];
    if (encoding != 0 && encoding != 1 && encoding != 3) return false;
    const size_t step = encoding == 0 ? 1 : 2;
    const size_t bytes = 6 + step * kAwdlSequenceLength;
    if (count != bytes && count != bytes + padding) return false;
    for (size_t i = bytes; i < count; ++i) if (data[i]) return false;
    for (size_t i = 0; i < kAwdlSequenceLength; ++i) {
        const auto *raw = data + 6 + i * step;
        const uint8_t number = raw[encoding == 1 ? 1 : 0];
        if (!number || number == 255) {
            sequence.channels[i] = {};
            continue;
        }
        Band band = number <= 14 ? Band::GHz2 : Band::GHz5;
        if (encoding == 3) {
            const unsigned opClass = raw[1];
            if (opClass >= 81 && opClass <= 84) band = Band::GHz2;
            else if (opClass >= 115 && opClass <= 130) band = Band::GHz5;
            else if (opClass == 131 || opClass == 136) band = Band::GHz6;
            else return false;
        }
        sequence.channels[i] = {band, number};
        if (!frequencyMHz(sequence.channels[i])) return false;
    }
    return true;
}

bool decodeAdvertisement(const uint8_t *data, size_t count, AwdlPeer &peer) {
    constexpr uint8_t prefix[] = {127, 0x00, 0x17, 0xf2, 8, 0x10};
    if (!data || count < 16 || count > 2304 || (data[6] != 0 && data[6] != 3)) return false;
    for (unsigned i = 0; i < sizeof prefix; ++i) if (data[i] != prefix[i]) return false;
    bool hasSync = false, hasSequence = false, hasEmbedded = false;
    AwdlSequence embedded{};
    for (size_t i = 16; i < count;) {
        if (count - i < 3) return false;
        const size_t bytes = le16(data + i + 1);
        if (bytes > count - i - 3) return false;
        const auto *value = data + i + 3;
        if (data[i] == 4) {
            if (hasSync || bytes < 33) return false;
            const uint16_t nextTu = le16(value + 1);
            if (nextTu > 64 || le16(value + 5) != 16 || value[27] != 4 ||
                peer.seenUs > UINT64_MAX - uint64_t(nextTu) * 1024) return false;
            peer.nextWindowUs = peer.seenUs + uint64_t(nextTu) * 1024;
            peer.window = uint16_t((le16(value + 29) & 0xfffcu) + 4);
            if (bytes > 33) {
                if (!decodeSequence(value + 33, bytes - 33, 2, embedded)) return false;
                hasEmbedded = true;
            }
            hasSync = true;
        } else if (data[i] == 18) {
            if (hasSequence || !decodeSequence(value, bytes, 3, peer.sequence)) return false;
            hasSequence = true;
        }
        i += 3 + bytes;
    }
    if (!hasSequence && hasEmbedded) peer.sequence = embedded;
    return hasSync && (hasSequence || hasEmbedded);
}
} // namespace

Result Awdl::start(const Transport *transport, const AwdlOps *ops, const AwdlSequence &sequence, uint64_t epoch) {
    if (transport_) return Result::Busy;
    if (!transport || !transport->ready() || !ops) return Result::Unavailable;
    if (!ops->channelAllowed || !ops->dwell) return Result::Invalid;
    bool active = false;
    for (auto channel : sequence.channels) {
        if (!channel.number) continue;
        if (!frequencyMHz(channel) || !ops->channelAllowed(ops->context, channel)) return Result::Denied;
        active = true;
    }
    if (!active) return Result::Invalid;
    transport_ = transport;
    ops_ = *ops;
    local_ = sequence;
    last_ = epoch_ = epoch;
    return Result::Ok;
}

Result Awdl::stop() {
    if (!transport_) return Result::Ok;
    if (dwellChannel_.number && !ops_.dwell(ops_.context, {}, 0)) return Result::Fault;
    transport_ = nullptr;
    dwellChannel_ = {};
    dwellUntil_ = 0;
    for (bool &live : live_) live = false;
    return Result::Ok;
}

Result Awdl::receive(Address source, const uint8_t *body, size_t length, uint64_t received) {
    if (!transport_ || !transport_->ready()) return Result::Unavailable;
    if (!validAddress(source) || received < epoch_) return Result::Invalid;
    AwdlPeer candidate{source, received, 0, 0, {}};
    if (!decodeAdvertisement(body, length, candidate)) return Result::Invalid;
    size_t free = 16;
    for (size_t i = 0; i < 16; ++i) {
        if (live_[i] && same(peers_[i].address, source)) {
            if (received <= peers_[i].seenUs) return Result::Stale;
            free = i;
            break;
        }
        if (free == 16 && (!live_[i] || (received >= peers_[i].seenUs &&
            received - peers_[i].seenUs >= kAwdlPeerLifetimeUs))) free = i;
    }
    if (free == 16) return Result::Full;
    peers_[free] = candidate;
    live_[free] = true;
    return Result::Ok;
}

const AwdlPeer *Awdl::peer(Address address, uint64_t now) const {
    if (!transport_ || !transport_->ready()) return nullptr;
    for (size_t i = 0; i < 16; ++i) {
        const auto &entry = peers_[i];
        if (live_[i] && same(address, entry.address) && now >= entry.seenUs &&
            now - entry.seenUs < kAwdlPeerLifetimeUs) return &entry;
    }
    return nullptr;
}

Result Awdl::advance(uint64_t now, const Address *address, AwdlSlot &slot) {
    slot = {};
    if (!transport_) return Result::Unavailable;
    if (!transport_->ready()) return stop() == Result::Ok ? Result::Unavailable : Result::Fault;
    if (now < last_ || now == UINT64_MAX) return Result::Stale;
    last_ = now;
    const uint64_t localTime = now - epoch_;
    slot.channel = local_.channels[(localTime / kAwdlSlotUs) % kAwdlSequenceLength];
    slot.untilUs = addBounded(now, kAwdlSlotUs - localTime % kAwdlSlotUs);
    if (slot.channel.number && !ops_.channelAllowed(ops_.context, slot.channel)) slot.channel = {};
    const auto *remote = address ? peer(*address, now) : nullptr;
    if (remote) {
        const bool before = now < remote->nextWindowUs;
        const uint64_t elapsed = before ? 0 : now - remote->nextWindowUs;
        const uint64_t window = remote->window / 4 + elapsed / kAwdlSlotUs;
        const uint64_t until = before ? remote->nextWindowUs :
                              addBounded(now, kAwdlSlotUs - elapsed % kAwdlSlotUs);
        const uint64_t expiry = addBounded(remote->seenUs, kAwdlPeerLifetimeUs);
        if (until < slot.untilUs) slot.untilUs = until;
        if (expiry < slot.untilUs) slot.untilUs = expiry;
        const size_t index = (window + (before ? kAwdlSequenceLength - 1 : 0)) % kAwdlSequenceLength;
        slot.rendezvous = slot.channel.number && remote->sequence.channels[index] == slot.channel;
    }
    if (!(slot.channel == dwellChannel_) || (slot.channel.number && slot.untilUs != dwellUntil_)) {
        if (!ops_.dwell(ops_.context, slot.channel, slot.channel.number ? slot.untilUs : 0)) {
            slot = {};
            return Result::Busy;
        }
        dwellChannel_ = slot.channel;
        dwellUntil_ = slot.untilUs;
    }
    return Result::Ok;
}

} // namespace dodge::wifi27
