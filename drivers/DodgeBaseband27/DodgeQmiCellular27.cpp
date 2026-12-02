// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeQmiCellular27.h"

namespace dodge::modem {
namespace {
constexpr uint32_t uimPort = 0x4200, nasPort = 0x4201, dmsPort = 0x4202,
                   wds4Port = 0x4203, wds6Port = 0x4204;
constexpr uint16_t getSlots = 0x0047, changeSlot = 0x0046, slotChanged = 0x0048;
constexpr uint16_t servingSystem = 0x0024, getSignal = 0x004f, signalInfo = 0x0051;
constexpr uint16_t getMode = 0x002d, bindSubscription = 0x00af, bindMux = 0x00a2,
                   setFamily = 0x004d, startNetwork = 0x0020, stopNetwork = 0x0021,
                   currentSettings = 0x002d, packetService = 0x0022;

bool validTlvs(Bytes bytes) {
    if (!bytes.data && bytes.size)
        return false;
    uint8_t seen[32]{};
    for (size_t at = 0; at < bytes.size;) {
        const uint8_t *p = bytes.data + at;
        if (bytes.size - at < 3)
            return false;
        const unsigned length = le16(p + 1);
        const uint8_t tag = p[0], mask = 1u << (tag % 8);
        if ((seen[tag / 8] & mask) || length > bytes.size - at - 3)
            return false;
        seen[tag / 8] |= mask;
        at += length + 3;
    }
    return true;
}

bool validFamily(Family family) { return family == Family::IPv4 || family == Family::IPv6; }

int signed8(uint8_t value) { return value < 128 ? value : int(value) - 256; }
int signed16(uint16_t value) { return value < 32768 ? value : int(value) - 65536; }

unsigned rank(Rat rat) {
    switch (rat) {
    case Rat::Gsm: return 1;
    case Rat::Umts: return 2;
    case Rat::Lte: return 3;
    case Rat::Nr5g: return 4;
    default: return 0;
    }
}

bool ipv4Address(const Message &message, uint8_t tag, uint8_t *out, bool required) {
    const auto field = message.find(tag);
    if (!field.data)
        return !required;
    if (field.size != 4)
        return false;
    for (unsigned i = 0; i < 4; ++i)
        out[i] = field.data[3 - i];
    return true;
}

bool ipv6Address(const Message &message, uint8_t tag, uint8_t *out, uint8_t *prefix,
                 bool required) {
    const auto field = message.find(tag);
    if (!field.data)
        return !required;
    if (field.size != (prefix ? 17u : 16u) || (prefix && field.data[16] > 128))
        return false;
    __builtin_memcpy(out, field.data, 16);
    if (prefix)
        *prefix = field.data[16];
    return true;
}
} // namespace

Bytes Message::find(uint8_t tag) const {
    if (!tlvs.data)
        return {};
    for (size_t at = 0; tlvs.size - at >= 3;) {
        const auto *p = tlvs.data + at;
        const size_t size = le16(p + 1);
        if (size > tlvs.size - at - 3)
            break;
        if (p[0] == tag)
            return {p + 3, size};
        at += 3 + size;
    }
    return {};
}

Status Message::result(uint16_t *error) const {
    if (error)
        *error = 0;
    const auto field = find(2);
    if (type != MessageType::Response || field.size != 4 || le16(field.data) > 1)
        return Status::Protocol;
    const auto code = le16(field.data + 2);
    if (error)
        *error = code;
    if (le16(field.data))
        return Status::Rejected;
    return code ? Status::Protocol : Status::Ok;
}

bool TlvWriter::add(uint8_t tag, Bytes value) {
    if (!buffer_.data || buffer_.size - used_ < 3 || value.size > UINT16_MAX ||
        value.size > buffer_.size - used_ - 3 || (!value.data && value.size))
        return false;
    uint8_t *p = buffer_.data + used_;
    p[0] = tag;
    put16(p + 1, uint16_t(value.size));
    if (value.size)
        __builtin_memcpy(p + 3, value.data, value.size);
    used_ += 3 + value.size;
    return true;
}

bool TlvWriter::u8(uint8_t tag, uint8_t value) { return add(tag, {&value, 1}); }

bool TlvWriter::u32(uint8_t tag, uint32_t value) {
    uint8_t bytes[4];
    put32(bytes, value);
    return add(tag, {bytes, sizeof(bytes)});
}

bool TlvWriter::u64(uint8_t tag, uint64_t value) {
    uint8_t bytes[8];
    put32(bytes, value);
    put32(bytes + 4, value >> 32);
    return add(tag, {bytes, sizeof(bytes)});
}

size_t encodeQmi(Service service, const Message &message, Buffer output) {
    const bool ctl = service == Service::Ctl;
    const size_t header = ctl ? 6 : 7;
    const auto type = static_cast<uint8_t>(message.type);
    if (!output.data || output.size < header || message.tlvs.size > UINT16_MAX ||
        message.tlvs.size > output.size - header || type > 2 ||
        (ctl && message.transaction > 255) ||
        (!message.transaction && message.type != MessageType::Indication) ||
        !validTlvs(message.tlvs))
        return 0;
    uint8_t *p = output.data;
    p[0] = ctl ? type : type * 2;
    p[1] = message.transaction;
    if (!ctl)
        p[2] = message.transaction >> 8;
    put16(p + header - 4, message.id);
    put16(p + header - 2, message.tlvs.size);
    if (message.tlvs.size)
        __builtin_memcpy(p + header, message.tlvs.data, message.tlvs.size);
    return header + message.tlvs.size;
}

bool decodeQmi(Service service, Bytes bytes, Message &message) {
    const bool ctl = service == Service::Ctl;
    const size_t header = ctl ? 6 : 7;
    if (!bytes.data || bytes.size < header)
        return false;
    const uint8_t *p = bytes.data;
    const unsigned type = ctl ? p[0] : p[0] / 2;
    const uint16_t txn = ctl ? p[1] : le16(p + 1);
    const Bytes tlvs{p + header, bytes.size - header};
    if ((!ctl && (p[0] & 1)) || type > 2 || (!txn && type != 2) ||
        tlvs.size != le16(p + header - 2) || !validTlvs(tlvs))
        return false;
    message = {static_cast<MessageType>(type), txn, le16(p + header - 4), tlvs};
    return true;
}

size_t encodeQmux(Service service, uint8_t client, const Message &message, Buffer output) {
    if (!output.data || output.size < 6 || message.tlvs.size > UINT16_MAX - 12 ||
        ((service == Service::Ctl) != (client == 0)) ||
        (client == 255 && message.type != MessageType::Indication))
        return 0;
    const size_t size = encodeQmi(service, message, {output.data + 6, output.size - 6});
    if (!size)
        return 0;
    output.data[0] = 1;
    put16(output.data + 1, size + 5);
    output.data[3] = message.type == MessageType::Request ? 0 : 0x80;
    output.data[4] = static_cast<uint8_t>(service);
    output.data[5] = client;
    return size + 6;
}

bool decodeQmux(Bytes bytes, Service &service, uint8_t &client, Message &message) {
    if (!bytes.data || bytes.size < 6)
        return false;
    const auto *p = bytes.data;
    const auto svc = static_cast<Service>(p[4]);
    Message parsed{};
    if (p[0] != 1 || le16(p + 1) != bytes.size - 1 ||
        ((svc == Service::Ctl) != (p[5] == 0)) ||
        !decodeQmi(svc, {p + 6, bytes.size - 6}, parsed) ||
        p[3] != (parsed.type == MessageType::Request ? 0 : 0x80) ||
        (p[5] == 255 && parsed.type != MessageType::Indication))
        return false;
    service = svc;
    client = p[5];
    message = parsed;
    return true;
}

Status Client::call(uint16_t id, Bytes tlvs, Buffer reply, Message &message) {
    uint8_t request[256];
    if (++next_ == 0)
        ++next_;
    const size_t size = encodeQmi(service_, {MessageType::Request, next_, id, tlvs},
                                  {request, sizeof(request)});
    if (!size)
        return Status::Invalid;
    size_t used = 0;
    const uint32_t peerRevision = revision();
    const Status status = transport_.request(static_cast<uint8_t>(service_), port_,
                                              {request, size}, reply, used);
    if (status != Status::Ok)
        return status;
    if (peerRevision != revision())
        return Status::Unavailable;
    if (!decodeQmi(service_, {reply.data, used}, message) || message.type != MessageType::Response)
        return Status::Protocol;
    return message.result();
}

bool Client::accepts(Address source, uint32_t localPort) const {
    Address expected{};
    return localPort == port_ && transport_.server(static_cast<uint8_t>(service_), expected) &&
           source.node == expected.node && source.port == expected.port;
}

EsimEvidence probeEsim(Variant variant, EsimProbe probe) {
    if (variant == Variant::Pjz110)
        return EsimEvidence::AbsentOnPjz110;
    if (!probe.gpioDeclared)
        return EsimEvidence::NoGpio;
    bool high = false;
    if (!probe.readLevel || !probe.readLevel(probe.context, esimDetectPm8550Pin, high))
        return EsimEvidence::ProbeUnavailable;
    return high ? EsimEvidence::DetectInactive : EsimEvidence::DetectAsserted;
}

Cellular::Cellular(Transport &transport)
    : transport_(transport), uim_(transport, Service::Uim, uimPort),
      nas_(transport, Service::Nas, nasPort), dms_(transport, Service::Dms, dmsPort),
      wds4_(transport, Service::Wds, wds4Port), wds6_(transport, Service::Wds, wds6Port) {}

void Cellular::synchronize() {
    const uint32_t uim = uim_.revision(), nas = nas_.revision(), wds = wds4_.revision();
    if (uimRevision_ != uim) {
        uimRevision_ = uim;
        slots_[0] = slots_[1] = {};
        selected_ = 0;
        transport_.rmnet().setBearer(ipv4_.mux, Family::IPv4, false);
        transport_.rmnet().setBearer(ipv6_.mux, Family::IPv6, false);
        ipv4_.configured = ipv6_.configured = false;
    }
    if (nasRevision_ != nas) {
        nasRevision_ = nas;
        network_ = {};
    }
    if (wdsRevision_ != wds) {
        wdsRevision_ = wds;
        ipv4_ = ipv6_ = {};
        orphan4_ = orphan6_ = false;
    }
}

bool Cellular::leased() const { return ipv4_.handle || ipv6_.handle || orphan4_ || orphan6_; }

Status Cellular::readSlots(const Message &message) {
    const Bytes field = message.find(0x10);
    if (!field.size || field.data[0] < 2)
        return Status::Protocol;
    SimState slots[2]{};
    size_t at = 1;
    for (unsigned i = 0; i < field.data[0]; ++i) {
        if (field.size - at < 10)
            return Status::Protocol;
        const uint8_t *p = field.data + at;
        const uint32_t card = le32(p), slotState = le32(p + 4);
        const unsigned iccidSize = p[9];
        if (iccidSize > field.size - at - 10 || card > 2 || slotState > 1 ||
            (slotState && !p[8]))
            return Status::Protocol;
        if (i < 2)
            slots[i] = {static_cast<Card>(card), slotState ? p[8] : uint8_t(0)};
        at += 10 + iccidSize;
    }
    if (at != field.size || (slots[0].logicalSlot && slots[0].logicalSlot == slots[1].logicalSlot))
        return Status::Protocol;
    if (selected_ && (slots[selected_ - 1].card != Card::Present ||
                      slots[selected_ - 1].logicalSlot != slots_[selected_ - 1].logicalSlot)) {
        selected_ = 0;
        transport_.rmnet().setBearer(ipv4_.mux, Family::IPv4, false);
        transport_.rmnet().setBearer(ipv6_.mux, Family::IPv6, false);
        ipv4_.configured = ipv6_.configured = false;
    }
    slots_[0] = slots[0];
    slots_[1] = slots[1];
    return Status::Ok;
}

Status Cellular::refreshSlots() {
    synchronize();
    uint8_t reply[512];
    Message message{};
    const Status status = uim_.call(getSlots, {}, {reply, sizeof(reply)}, message);
    return status == Status::Ok ? readSlots(message) : status;
}

Status Cellular::mapSlot(Slot physical, uint8_t logical) {
    synchronize();
    const auto index = static_cast<uint8_t>(physical);
    if (index < 1 || index > 2 || logical < 1 || logical > 2)
        return Status::Invalid;
    if (leased())
        return Status::Busy;
    uint8_t request[11], reply[64];
    TlvWriter tlvs({request, sizeof(request)});
    tlvs.u8(1, logical);
    tlvs.u32(2, index);
    Message message{};
    const Status status = uim_.call(changeSlot, tlvs.bytes(), {reply, sizeof(reply)}, message);
    if (status != Status::Ok)
        return status;
    selected_ = 0;
    slots_[0] = slots_[1] = {};
    const Status refresh = refreshSlots();
    if (refresh != Status::Ok)
        return refresh;
    return slots_[index - 1].logicalSlot == logical ? Status::Ok : Status::Protocol;
}

Status Cellular::selectDataSim(Slot physical) {
    synchronize();
    const auto index = static_cast<uint8_t>(physical);
    if (index < 1 || index > 2)
        return Status::Invalid;
    if (slots_[index - 1].card != Card::Present || slots_[index - 1].logicalSlot < 1 ||
        slots_[index - 1].logicalSlot > 2)
        return Status::Unavailable;
    if (leased() && selected_ != index)
        return Status::Busy;
    selected_ = index;
    return Status::Ok;
}

uint8_t Cellular::selectedSlot() {
    synchronize();
    return selected_;
}

SimState Cellular::slot(Slot physical) {
    synchronize();
    const auto index = static_cast<uint8_t>(physical);
    return index >= 1 && index <= 2 ? slots_[index - 1] : SimState{};
}

Status Cellular::readServing(const Message &message) {
    const Bytes system = message.find(1), roaming = message.find(0x10);
    if (system.size < 5 || system.size != 5u + system.data[4] || system.data[0] > 4 ||
        system.data[2] > 2 || (roaming.data && (roaming.size != 1 || roaming.data[0] > 1)))
        return Status::Protocol;
    Network newState = network_;
    newState.registration = static_cast<Registration>(system.data[0]);
    newState.packetAttached = system.data[2] == 1;
    newState.roamingKnown = roaming.size == 1;
    newState.roaming = newState.roamingKnown && roaming.data[0] == 0;
    newState.rat = Rat::None;
    for (unsigned i = 0; i < system.data[4]; ++i) {
        const auto rat = static_cast<Rat>(system.data[5 + i]);
        if (rank(rat) > rank(newState.rat))
            newState.rat = rat;
    }
    if (newState.rat != network_.rat || newState.registration != Registration::Registered)
        newState.signalValid = false;
    network_ = newState;
    return Status::Ok;
}

Status Cellular::readSignal(const Message &message) {
    uint8_t tag;
    size_t size;
    switch (network_.rat) {
    case Rat::Gsm: tag = 0x12; size = 1; break;
    case Rat::Umts: tag = 0x13; size = 3; break;
    case Rat::Lte: tag = 0x14; size = 6; break;
    case Rat::Nr5g: tag = 0x17; size = 4; break;
    default: network_.signalValid = false; return Status::Ok;
    }
    const auto field = message.find(tag);
    if (field.data && field.size != size)
        return Status::Protocol;
    network_.signalValid = field.size == size && network_.registration == Registration::Registered;
    network_.rssi = network_.rsrp = network_.rsrq = network_.snr = 0;
    if (!network_.signalValid)
        return Status::Ok;
    const auto *p = field.data;
    if (network_.rat == Rat::Nr5g) {
        network_.rsrp = signed16(le16(p));
        network_.snr = signed16(le16(p + 2));
    } else {
        network_.rssi = signed8(p[0]);
        if (network_.rat == Rat::Lte) {
            network_.rsrq = signed8(p[1]);
            network_.rsrp = signed16(le16(p + 2));
            network_.snr = signed16(le16(p + 4));
        }
    }
    return Status::Ok;
}

Status Cellular::refreshNetwork() {
    synchronize();
    uint8_t reply[1024];
    Message message{};
    Status status = nas_.call(servingSystem, {}, {reply, sizeof(reply)}, message);
    if (status != Status::Ok || (status = readServing(message)) != Status::Ok)
        return status;
    status = nas_.call(getSignal, {}, {reply, sizeof(reply)}, message);
    return status == Status::Ok ? readSignal(message) : status;
}

Network Cellular::network() {
    synchronize();
    return network_;
}

Status Cellular::operatingMode(uint8_t &mode) {
    synchronize();
    uint8_t reply[64];
    Message message{};
    const Status status = dms_.call(getMode, {}, {reply, sizeof(reply)}, message);
    if (status != Status::Ok)
        return status;
    const auto value = message.find(1);
    if (value.size != 1)
        return Status::Protocol;
    mode = value.data[0];
    return Status::Ok;
}

Status Cellular::applySettings(Family family, Bearer &bearer, const Message &message) {
    const auto ipFamily = message.find(0x2b), mtu = message.find(0x29);
    IpSettings ip{};
    if ((ipFamily.data && (ipFamily.size != 1 || ipFamily.data[0] != uint8_t(family))) ||
        (mtu.data && mtu.size != 4))
        return Status::Protocol;
    if (mtu.data) {
        ip.mtu = le32(mtu.data);
        if (ip.mtu < (family == Family::IPv6 ? 1280u : 68u) || ip.mtu > Rmnet::maxPacket)
            return Status::Protocol;
    }

    if (family == Family::IPv4) {
        uint8_t mask[4]{};
        if (!ipv4Address(message, 0x1e, ip.address, true) ||
            !ipv4Address(message, 0x20, ip.gateway, false) ||
            !ipv4Address(message, 0x21, mask, true) ||
            !ipv4Address(message, 0x15, ip.dns1, false) ||
            !ipv4Address(message, 0x16, ip.dns2, false))
            return Status::Protocol;
        bool zero = false;
        for (uint8_t octet : mask) {
            for (unsigned bit = 128; bit; bit >>= 1) {
                if (!(octet & bit))
                    zero = true;
                else if (zero)
                    return Status::Protocol;
                else
                    ++ip.prefixLength;
            }
        }
    } else {
        uint8_t gatewayPrefix = 0;
        if (!ipv6Address(message, 0x25, ip.address, &ip.prefixLength, true) ||
            !ipv6Address(message, 0x26, ip.gateway, &gatewayPrefix, false) ||
            !ipv6Address(message, 0x27, ip.dns1, nullptr, false) ||
            !ipv6Address(message, 0x28, ip.dns2, nullptr, false))
            return Status::Protocol;
    }
    bearer.ip = ip;
    bearer.configured = true;
    return Status::Ok;
}

Status Cellular::disconnect(Family family, Bearer &bearer, Client &client) {
    if (!bearer.handle)
        return Status::Ok;
    uint8_t request[7], reply[64];
    TlvWriter tlvs({request, sizeof(request)});
    tlvs.u32(1, bearer.handle);
    Message message{};
    const Status status = client.call(stopNetwork, tlvs.bytes(), {reply, sizeof(reply)}, message);
    if (status == Status::Ok) {
        transport_.rmnet().setBearer(bearer.mux, family, false);
        bearer = {};
    }
    return status;
}

Status Cellular::startBearer(Family family, DataEndpoint endpoint, Bytes apn) {
    synchronize();
    if (!validFamily(family) || !endpoint.type || !endpoint.mux || (apn.size && !apn.data) ||
        apn.size > 100)
        return Status::Invalid;
    if (!selected_)
        return Status::Unavailable;
    auto &bearer = family == Family::IPv4 ? ipv4_ : ipv6_;
    auto &client = family == Family::IPv4 ? wds4_ : wds6_;
    auto &orphan = family == Family::IPv4 ? orphan4_ : orphan6_;
    if (bearer.handle || orphan)
        return Status::Busy;
    const uint32_t peerRevision = client.revision();
    const uint8_t physical = selected_;
    const uint8_t logical = slots_[selected_ - 1].logicalSlot;
    uint8_t request[128], reply[1024];
    const Buffer input{request, sizeof(request)}, output{reply, sizeof(reply)};
    Message message{};
    TlvWriter subscription(input);
    subscription.u32(1, logical);
    Status status = client.call(bindSubscription, subscription.bytes(), output, message);
    if (status != Status::Ok)
        return status;

    TlvWriter bind(input);
    uint8_t address[8];
    put32(address, endpoint.type);
    put32(address + 4, endpoint.interfaceNumber);
    bind.add(0x10, {address, sizeof(address)});
    bind.u8(0x11, endpoint.mux);
    bind.u32(0x13, 1); // Tethered client.
    status = client.call(bindMux, bind.bytes(), output, message);
    if (status != Status::Ok)
        return status;
    TlvWriter preference(input);
    preference.u8(1, uint8_t(family));
    status = client.call(setFamily, preference.bytes(), output, message);
    if (status != Status::Ok)
        return status;
    synchronize();
    if (selected_ != physical || peerRevision != client.revision())
        return Status::Unavailable;

    TlvWriter start(input);
    if (apn.size)
        start.add(0x14, apn);
    start.u8(0x19, uint8_t(family));
    status = client.call(startNetwork, start.bytes(), output, message);
    if (status == Status::Ok) {
        const auto handle = message.find(1);
        if (handle.size == 4 && le32(handle.data))
            bearer = {le32(handle.data), endpoint.mux, false, {}};
        else
            status = Status::Protocol;
    }
    if (status != Status::Ok) {
        // A lost or malformed response can leave a lease without a known handle.
        if (status != Status::Rejected && peerRevision == client.revision() &&
            client.release() != Status::Ok)
            orphan = true;
        return status;
    }

    TlvWriter settings(input);
    settings.u32(0x10, 0xa310); // DNS, IP address, gateway, MTU, family.
    status = client.call(currentSettings, settings.bytes(), output, message);
    synchronize();
    if (status == Status::Ok) {
        if (!bearer.handle || selected_ != physical)
            status = Status::Unavailable;
        else
            status = applySettings(family, bearer, message);
    }
    if (status != Status::Ok) {
        if (peerRevision == client.revision())
            disconnect(family, bearer, client);
        return status;
    }
    transport_.rmnet().setBearer(endpoint.mux, family, true);
    return Status::Ok;
}

Status Cellular::stopBearer(Family family) {
    synchronize();
    if (!validFamily(family))
        return Status::Invalid;
    if (transport_.state() != State::Online)
        return Status::Unavailable;
    auto &client = family == Family::IPv4 ? wds4_ : wds6_;
    auto &orphan = family == Family::IPv4 ? orphan4_ : orphan6_;
    if (orphan) {
        const Status status = client.release();
        if (status == Status::Ok)
            orphan = false;
        return status;
    }
    return disconnect(family, family == Family::IPv4 ? ipv4_ : ipv6_, client);
}

Bearer Cellular::bearer(Family family) {
    synchronize();
    return family == Family::IPv4 ? ipv4_ : (family == Family::IPv6 ? ipv6_ : Bearer{});
}

Status Cellular::indication(Address source, uint32_t port, Bytes packet) {
    synchronize();
    Message message{};
    if (uim_.accepts(source, port)) {
        if (!decodeQmi(Service::Uim, packet, message) || message.type != MessageType::Indication)
            return Status::Protocol;
        return message.id == slotChanged ? readSlots(message) : Status::Unavailable;
    }
    if (nas_.accepts(source, port)) {
        if (!decodeQmi(Service::Nas, packet, message) || message.type != MessageType::Indication)
            return Status::Protocol;
        if (message.id == servingSystem)
            return readServing(message);
        return message.id == signalInfo ? readSignal(message) : Status::Unavailable;
    }
    const bool ipv4 = wds4_.accepts(source, port);
    if (!ipv4 && !wds6_.accepts(source, port))
        return Status::Unavailable;
    if (!decodeQmi(Service::Wds, packet, message) || message.type != MessageType::Indication)
        return Status::Protocol;
    if (message.id != packetService)
        return Status::Unavailable;
    const auto status = message.find(1);
    if (status.size != 2 || status.data[0] > 4 || status.data[1] > 1)
        return Status::Protocol;
    const Family family = ipv4 ? Family::IPv4 : Family::IPv6;
    auto &bearer = ipv4 ? ipv4_ : ipv6_;
    if (status.data[0] == 1 || status.data[1]) {
        transport_.rmnet().setBearer(bearer.mux, family, false);
        if (status.data[0] == 1)
            bearer = {};
        else
            bearer.configured = false;
    }
    return Status::Ok;
}

} // namespace dodge::modem
