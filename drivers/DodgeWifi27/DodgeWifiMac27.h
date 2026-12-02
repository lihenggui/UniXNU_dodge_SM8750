// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeWifiTransport27.h"

// The wire codec and these structures are provided by Ath12kWifi nw_control.h.
struct nw_control_view;
struct nw_control_builder;

namespace dodge::wifi27 {

enum class Band : uint8_t { GHz2, GHz5, GHz6 };
struct Channel { Band band; uint16_t number; };
bool operator==(Channel, Channel);
uint16_t frequencyMHz(Channel);

enum class Security : uint8_t { Open, Wpa1Tkip, Wpa2Ccmp, Wpa3Sae };
constexpr uint8_t securityBit(Security security) { return 1u << unsigned(security); }

struct Address { uint8_t bytes[6]; };
struct Bss {
    Address bssid;
    uint8_t ssid[32];
    uint8_t ssidLength;
    Channel channel;
    int8_t signalDbm;
    uint8_t security;
    bool pmf;
};
struct AssociationPolicy {
    uint32_t pairwise, group, akm;
    uint8_t wpaVersions;
    bool pmfRequired;
};
enum class StationState : uint8_t { Offline, Idle, Scanning, Authenticating, Associating, Keys, Associated, Fault };

constexpr const char *kControlSocket = "org.unixnu.wifi.control";
constexpr const char *kSupplicantLabel = "org.unixnu.wifi.supplicant";
constexpr uint8_t kScanLimit = 32;
struct ScanChannel { Channel channel; bool active; };

// Callbacks run on the serialized radio worker. The native supplicant and
// firmware own authentication, key installation, and Ethernet data. Return
// success from setPort only after the authorization change was applied.
struct StationOps {
    void *context;
    bool (*channelAllowed)(void *, Channel, bool transmit);
    bool (*scan)(void *, const ScanChannel *, size_t, uint64_t generation);
    bool (*authenticate)(void *, const Bss &, Security, AssociationPolicy, uint64_t generation);
    bool (*associate)(void *, const Bss &, uint64_t generation);
    bool (*setPort)(void *, bool authorized);
    bool (*disconnect)(void *);
    int (*control)(void *, const nw_control_view &, nw_control_builder &);
};

class Station {
public:
    Result start(const Transport *, const StationOps *, bool legacyTkip = false);
    Result stop();
    Result scan(const Channel *, size_t, bool active, uint64_t nowMs, uint64_t &generation);
    Result reportBss(uint64_t generation, const Bss &);
    Result scanDone(uint64_t generation, bool success);
    size_t bssCount() const { return bssCount_; }
    const Bss *bss(size_t index) const { return index < bssCount_ ? &bss_[index] : nullptr; }
    Result connect(size_t index, Security, uint64_t nowMs, uint64_t &generation);
    Result authenticated(uint64_t generation, bool success);
    Result associated(uint64_t generation, bool success);
    Result keysInstalled(uint64_t generation, bool pairwise, bool group, bool pmf);
    Result advance(uint64_t nowMs);
    Result disconnect();

    // The kernel control adapter supplies the privileged owner decision and a
    // unique nonzero session ID for each socket connection.
    Result openControl(uint64_t session, bool privileged);
    Result closeControl(uint64_t session);
    Result controlRequest(const void *, size_t, void *reply, size_t capacity, size_t &replyBytes);
    StationState state() const { return state_; }
    uint64_t generation() const { return generation_; }

private:
    bool online() const;
    Result finish(Result);
    bool begin(uint64_t now, uint64_t &generation);
    bool allowsControl(unsigned operation) const;
    bool validJoinRequest(const nw_control_view &) const;

    const Transport *transport_ = nullptr;
    StationOps ops_{};
    StationState state_ = StationState::Offline;
    Bss bss_[kScanLimit]{};
    ScanChannel channels_[kScanLimit]{};
    size_t bssCount_ = 0, channelCount_ = 0;
    Bss target_{};
    Security security_ = Security::Open;
    AssociationPolicy policy_{};
    uint64_t generation_ = 0, deadline_ = 0, clock_ = 0, session_ = 0;
    bool legacyTkip_ = false;
};

constexpr uint8_t kAwdlSequenceLength = 16;
constexpr uint64_t kAwdlWindowUs = 16 * 1024;
constexpr uint64_t kAwdlSlotUs = 4 * kAwdlWindowUs;
constexpr uint64_t kAwdlPeerLifetimeUs = 3 * 1000 * 1000;
struct AwdlSequence { Channel channels[kAwdlSequenceLength]; }; // channel 0 is an idle slot
struct AwdlPeer {
    Address address;
    uint64_t seenUs, nextWindowUs;
    uint16_t window;
    AwdlSequence sequence;
};
struct AwdlSlot {
    Channel channel;
    uint64_t untilUs;
    bool rendezvous;
};
struct AwdlOps {
    void *context;
    bool (*channelAllowed)(void *, Channel);
    // Request a bounded dwell. Channel 0 releases the off-channel lease.
    bool (*dwell)(void *, Channel, uint64_t untilUs);
};

class Awdl {
public:
    Result start(const Transport *, const AwdlOps *, const AwdlSequence &, uint64_t epochUs);
    Result stop();
    // The platform strips the 802.11 MAC header and supplies a receive
    // timestamp in the same clock domain as advance(). Discovery is passive.
    Result receive(Address source, const uint8_t *body, size_t length, uint64_t receivedUs);
    const AwdlPeer *peer(Address, uint64_t nowUs) const;
    Result advance(uint64_t nowUs, const Address *peer, AwdlSlot &);

private:
    const Transport *transport_ = nullptr;
    AwdlOps ops_{};
    AwdlSequence local_{};
    AwdlPeer peers_[16]{};
    bool live_[16]{};
    uint64_t epoch_ = 0, last_ = 0, dwellUntil_ = 0;
    Channel dwellChannel_{};
};

} // namespace dodge::wifi27
