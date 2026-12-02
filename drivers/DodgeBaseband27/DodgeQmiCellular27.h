// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "DodgeModemTransport27.h"

namespace dodge::modem {

enum class Service : uint8_t { Ctl = 0, Wds = 1, Dms = 2, Nas = 3, Uim = 0x0b, Loc = 0x10 };
enum class MessageType : uint8_t { Request, Response, Indication };

struct Message {
    MessageType type{};
    uint16_t transaction = 0, id = 0;
    Bytes tlvs{};
    Bytes find(uint8_t tag) const;
    Status result(uint16_t *error = nullptr) const;
};

class TlvWriter {
public:
    explicit TlvWriter(Buffer buffer) : buffer_(buffer) {}
    bool add(uint8_t tag, Bytes value);
    bool u8(uint8_t tag, uint8_t value);
    bool u32(uint8_t tag, uint32_t value);
    bool u64(uint8_t tag, uint64_t value);
    Bytes bytes() const { return {buffer_.data, used_}; }

private:
    Buffer buffer_;
    size_t used_ = 0;
};

size_t encodeQmi(Service service, const Message &, Buffer output);
bool decodeQmi(Service service, Bytes, Message &);
size_t encodeQmux(Service service, uint8_t client, const Message &, Buffer output);
bool decodeQmux(Bytes, Service &, uint8_t &client, Message &);

// Service SDUs on QRTR use 16-bit transaction IDs. CTL uses QMUX and an
// 8-bit transaction ID. QRTR selects a distinct local port for each WDS family.
class Client {
public:
    Client(Transport &transport, Service service, uint32_t port)
        : transport_(transport), service_(service), port_(port) {}
    Status call(uint16_t id, Bytes tlvs, Buffer reply, Message &message);
    bool accepts(Address source, uint32_t localPort) const;
    Status release() { return transport_.releaseClient(static_cast<uint8_t>(service_), port_); }
    uint32_t revision() const { return transport_.serverRevision(static_cast<uint8_t>(service_)); }

private:
    Transport &transport_;
    Service service_;
    uint32_t port_;
    uint16_t next_ = 0;
};

enum class Variant { Pjz110, Global };
enum class EsimEvidence { AbsentOnPjz110, NoGpio, ProbeUnavailable, DetectInactive, DetectAsserted };
inline constexpr unsigned esimDetectPm8550Pin = 11;
inline constexpr unsigned esimEnablePmih010xPin = 10;
struct EsimProbe {
    void *context;
    bool gpioDeclared;
    // Electrical level of PM8550 SID 1 pin 11, active low. The enable pin is left untouched.
    bool (*readLevel)(void *, unsigned pin, bool &high);
};
EsimEvidence probeEsim(Variant variant, EsimProbe probe);

enum class Slot : uint8_t { Sim1 = 1, Sim2 = 2 };
enum class Card : uint8_t { Unknown, Absent, Present };
struct SimState { Card card; uint8_t logicalSlot; }; // Logical slot 0 denotes inactive.
enum class Registration : uint8_t { Unregistered, Registered, Searching, Denied, Unknown };
enum class Rat : uint8_t { None = 0, Gsm = 4, Umts = 5, Lte = 8, Nr5g = 12 };
struct Network {
    Registration registration = Registration::Unknown;
    Rat rat = Rat::None;
    bool packetAttached = false;
    bool roamingKnown = false, roaming = false;
    bool signalValid = false;
    int16_t rssi = 0, rsrp = 0, rsrq = 0, snr = 0;
};
struct IpSettings {
    uint8_t address[16], gateway[16], dns1[16], dns2[16];
    uint8_t prefixLength;
    uint32_t mtu;
};
struct Bearer {
    uint32_t handle = 0;
    uint8_t mux = 0;
    bool configured = false;
    IpSettings ip{};
};
struct DataEndpoint {
    uint32_t type; // QMI data endpoint type (4 for an embedded endpoint).
    uint32_t interfaceNumber; // Provisioned by the SM8750 IPA binding.
    uint8_t mux;
};

class Cellular {
public:
    explicit Cellular(Transport &transport);
    Status refreshSlots();
    Status mapSlot(Slot physical, uint8_t logical);
    Status selectDataSim(Slot physical);
    uint8_t selectedSlot();
    SimState slot(Slot physical);
    Status refreshNetwork();
    Network network();
    Status operatingMode(uint8_t &mode);
    Status startBearer(Family family, DataEndpoint endpoint, Bytes apn);
    Status stopBearer(Family family);
    Bearer bearer(Family family);
    Status indication(Address source, uint32_t port, Bytes packet);

private:
    void synchronize();
    Status readSlots(const Message &);
    Status readServing(const Message &);
    Status readSignal(const Message &);
    Status applySettings(Family family, Bearer &bearer, const Message &);
    Status disconnect(Family family, Bearer &, Client &);
    bool leased() const;

    Transport &transport_;
    Client uim_, nas_, dms_, wds4_, wds6_;
    uint32_t uimRevision_ = 0, nasRevision_ = 0, wdsRevision_ = 0;
    SimState slots_[2]{};
    uint8_t selected_ = 0;
    Network network_{};
    Bearer ipv4_{}, ipv6_{};
    bool orphan4_ = false, orphan6_ = false;
};

} // namespace dodge::modem
