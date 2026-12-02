// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeQmiGnss27.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <deque>
#include <limits>
#include <vector>

using namespace dodge::modem;

namespace {
constexpr uint32_t ctrl = 0xfffffffe, modemNode = 3;
constexpr uint16_t qrtrChannel = 13;
constexpr uint32_t wdsPort = 0x101, dmsPort = 0x102, nasPort = 0x103,
                   uimPort = 0x10b, locServer = 0x110;

Bytes bytes(const std::vector<uint8_t> &v) { return {v.data(), v.size()}; }

std::vector<uint8_t> wire(uint32_t type, Address source, Address destination, Bytes payload,
                          bool confirm = false, bool v2 = false) {
    const size_t prefix = v2 ? 20 : 32; // v2 fixture includes four option bytes.
    std::vector<uint8_t> out(prefix + ((payload.size + 3) & ~size_t(3)));
    auto *p = out.data();
    if (v2) {
        p[0] = 3;
        p[1] = type;
        p[2] = confirm;
        p[3] = 4;
        put32(p + 4, payload.size);
        put16(p + 8, source.node);
        put16(p + 10, source.port == ctrl ? 0xfffe : source.port);
        put16(p + 12, destination.node);
        put16(p + 14, destination.port == ctrl ? 0xfffe : destination.port);
    } else {
        const uint32_t header[]{1, type, source.node, source.port, confirm,
                                uint32_t(payload.size), destination.node, destination.port};
        for (unsigned i = 0; i < 8; ++i)
            put32(p + 4 * i, header[i]);
    }
    std::copy_n(payload.data, payload.size, p + prefix);
    return out;
}

std::vector<uint8_t> ip4() {
    std::vector<uint8_t> packet(21);
    packet[0] = 0x45;
    packet[3] = packet.size();
    packet.back() = 0x55;
    return packet;
}

std::vector<uint8_t> ip6() {
    std::vector<uint8_t> packet(42);
    packet[0] = 0x60;
    packet[5] = packet.size() - 40;
    packet.back() = 0xaa;
    return packet;
}

struct Request {
    uint32_t port, server;
    uint16_t id;
    std::vector<uint8_t> fields;
};
struct FakeModem {
    Transport *link = nullptr;
    Cellular *cellular = nullptr;
    Gnss *gnss = nullptr;
    uint64_t now = 0;
    unsigned boots = 0, stops = 0, shutdowns = 0, delClients = 0;
    bool failBoot = false, failShutdown = false, failIpa = false;
    bool crashOnWait = false, dropReply = false, poisonFirstReply = false, malformedSettings = false;
    bool mappedInReverse = false, card2Present = true;
    uint16_t rejectMessage = UINT16_MAX, dropMessage = UINT16_MAX;
    bool failRelease = false;
    uint8_t locSession = 0;
    std::vector<State> states;
    std::vector<std::vector<uint8_t>> outgoing;
    std::deque<std::vector<uint8_t>> incoming;
    std::vector<Request> requests;
    std::vector<uint8_t> ipa, channelData;
    Status lastIndication = Status::Unavailable;

    static FakeModem &get(void *ctx) { return *static_cast<FakeModem *>(ctx); }
    static Status boot(void *ctx, const ModemResources &resources, uint32_t generation) {
        auto &m = get(ctx);
        assert(generation == m.link->generation() && m.link->state() == State::Booting);
        assert(resources.mpss.base == 0x8ba00000 && resources.modemDtb.base == 0x9b000000);
        assert(resources.smem.size == 0x200000 && resources.smemRemotePid == 1);
        assert(std::strcmp(resources.firmware, "modem.mdt") == 0);
        assert(std::strcmp(resources.dtbFirmware, "modem_dtb.mdt") == 0);
        ++m.boots;
        return m.failBoot ? Status::Io : Status::Ok;
    }
    static Status shutdown(void *ctx, uint32_t generation) {
        auto &m = get(ctx);
        assert(generation == m.link->generation());
        ++m.shutdowns;
        m.incoming.clear();
        m.locSession = 0;
        return m.failShutdown ? Status::Io : Status::Ok;
    }
    static Status stop(void *ctx, uint32_t generation) {
        auto &m = get(ctx);
        assert(generation == m.link->generation() && m.link->state() == State::Stopping);
        ++m.stops;
        return Status::Ok;
    }
    static uint64_t time(void *ctx) { return get(ctx).now; }
    static Status wait(void *ctx, uint64_t deadline) {
        auto &m = get(ctx);
        if (m.crashOnWait) {
            m.crashOnWait = false;
            assert(m.link->crash(m.link->generation()) == Status::Ok);
            return Status::Ok;
        }
        if (m.incoming.empty()) {
            m.now = deadline;
            return Status::Timeout;
        }
        ++m.now;
        const auto packet = std::move(m.incoming.front());
        m.incoming.pop_front();
        return m.receive(packet);
    }
    static Status sendIpa(void *ctx, Bytes frame) {
        auto &m = get(ctx);
        if (m.failIpa)
            return Status::Busy;
        m.ipa.assign(frame.data, frame.data + frame.size);
        return Status::Ok;
    }
    static void state(void *ctx, State state, uint32_t generation) {
        assert(generation == get(ctx).link->generation());
        get(ctx).states.push_back(state);
    }
    static void event(void *ctx, Address source, uint32_t port, Bytes packet) {
        auto &m = get(ctx);
        if (port == locPort && m.gnss)
            m.lastIndication = m.gnss->indication(source, port, packet);
        else if (m.cellular)
            m.lastIndication = m.cellular->indication(source, port, packet);
    }
    static void channel(void *ctx, Channel type, Bytes message) {
        assert(type == Channel::DataServices);
        get(ctx).channelData.assign(message.data, message.data + message.size);
    }

    static Status send(void *ctx, uint16_t channel, Bytes packet) {
        auto &m = get(ctx);
        m.outgoing.emplace_back(packet.data, packet.data + packet.size);
        if (channel != qrtrChannel)
            return Status::Ok;
        assert(packet.size >= 32 && le32(packet.data) == 1);
        const auto *p = packet.data;
        const uint32_t type = le32(p + 4);
        if (type == 6) {
            assert(le32(p + 32) == 6 && le32(p + 36) == 1);
            ++m.delClients;
            return m.failRelease ? Status::Io : Status::Ok;
        }
        if (type != 1)
            return Status::Ok;
        const uint32_t local = le32(p + 12), remote = le32(p + 28);
        const auto service = static_cast<Service>(remote & 0xff);
        Message qmi{};
        assert(le32(p + 8) == 1 && le32(p + 24) == modemNode);
        assert(decodeQmi(service, {p + 32, le32(p + 20)}, qmi) && qmi.type == MessageType::Request);
        m.requests.push_back({local, remote, qmi.id,
                              std::vector<uint8_t>(qmi.tlvs.data, qmi.tlvs.data + qmi.tlvs.size)});
        if (!m.dropReply && qmi.id != m.dropMessage)
            m.reply(service, remote, local, qmi);
        return Status::Ok;
    }

    void reply(Service service, uint32_t remote, uint32_t local, const Message &request) {
        uint8_t fields[512], sdu[512];
        TlvWriter t({fields, sizeof(fields)});
        const bool rejected = request.id == rejectMessage;
        assert(t.u32(2, rejected ? 0x00300001 : 0));
        if (!rejected) {
            if (service == Service::Uim && request.id == 0x0047) {
                writeSlots(t);
            } else if (service == Service::Uim && request.id == 0x0046) {
                assert(request.find(1).size == 1 && request.find(2).size == 4);
                mappedInReverse = request.find(1).data[0] == 1 && le32(request.find(2).data) == 2;
            } else if (service == Service::Nas && request.id == 0x0024) {
                const uint8_t system[]{1, 1, 1, 2, 2, 8, 12};
                assert(t.add(1, {system, sizeof(system)}) && t.u8(0x10, 1));
            } else if (service == Service::Nas && request.id == 0x004f) {
                const uint8_t signal[]{0xb0, 0xff, 0xa0, 0x00};
                assert(t.add(0x17, {signal, sizeof(signal)}));
            } else if (service == Service::Dms && request.id == 0x002d) {
                assert(t.u8(1, 0));
            } else if (service == Service::Wds && request.id == 0x0020) {
                assert(request.find(0x19).size == 1);
                assert(t.u32(1, local == 0x4203 ? 501 : 601));
            } else if (service == Service::Wds && request.id == 0x002d && !malformedSettings) {
                assert(request.find(0x10).size == 4 && le32(request.find(0x10).data) == 0xa310);
                assert(t.u32(0x29, 1500));
                if (local == 0x4203) {
                    assert(t.u8(0x2b, 4) && t.u32(0x1e, 0x0a000102));
                    assert(t.u32(0x20, 0x0a000101) && t.u32(0x21, 0xffffff00));
                    assert(t.u32(0x15, 0x01010101));
                } else {
                    const uint8_t address[17]{0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0,
                                              0, 0, 0, 0, 0, 0, 0, 2, 64};
                    assert(t.u8(0x2b, 6) && t.add(0x25, {address, sizeof(address)}));
                }
            } else if (service == Service::Loc && request.id == 0x0021) {
                assert(request.find(1).size == 8 && le64(request.find(1).data) == 7);
            } else if (service == Service::Loc && request.id == 0x0022) {
                assert(request.find(1).size == 1 && request.find(0x13).size == 4);
                assert(le32(request.find(0x10).data) == 1 && le32(request.find(0x13).data) == 1000);
                locSession = request.find(1).data[0];
            } else if (service == Service::Loc && request.id == 0x0023) {
                assert(request.find(1).size == 1 && request.find(1).data[0] == locSession);
                locSession = 0;
            }
        }

        const size_t size = encodeQmi(service, {MessageType::Response, request.transaction, request.id, t.bytes()},
                                      {sdu, sizeof(sdu)});
        assert(size);
        if (poisonFirstReply) {
            poisonFirstReply = false;
            incoming.push_back(wire(1, {modemNode, remote + 1}, {1, local}, {sdu, size}));
            incoming.push_back(wire(1, {modemNode, remote}, {1, local + 1}, {sdu, size}));
            sdu[1] ^= 0x80;
            incoming.push_back(wire(1, {modemNode, remote}, {1, local}, {sdu, size}));
            sdu[1] ^= 0x80;
        }
        incoming.push_back(wire(1, {modemNode, remote}, {1, local}, {sdu, size}, false, true));
    }

    void writeSlots(TlvWriter &t) {
        // Ignore the ICCID contents; the two slots are identified structurally.
        uint8_t slots[24]{};
        slots[0] = 2;
        put32(slots + 1, 2);
        put32(slots + 5, 1);
        slots[9] = mappedInReverse ? 2 : 1;
        slots[10] = 3;
        slots[11] = 0x98;
        put32(slots + 14, card2Present ? 2 : 1);
        put32(slots + 18, 1);
        slots[22] = mappedInReverse ? 1 : 2;
        assert(t.add(0x10, {slots, sizeof(slots)}));
    }

    TransportOps ops(bool present = true) {
        return {this, present, boot, shutdown, stop, send, wait, time, sendIpa, state, event, channel};
    }
    Status receive(const std::vector<uint8_t> &packet) {
        return link->receiveChannel(link->generation(), qrtrChannel, bytes(packet));
    }

    Status announce(uint32_t service, uint32_t port, uint32_t instance = 1,
                    uint32_t type = 4) {
        uint8_t payload[20]{};
        put32(payload, type);
        put32(payload + 4, service);
        put32(payload + 8, instance);
        put32(payload + 12, modemNode);
        put32(payload + 16, port);
        return receive(wire(type, {modemNode, ctrl}, {1, ctrl}, {payload, sizeof(payload)}, false, true));
    }

    Status indicate(Service service, uint32_t remote, uint32_t local, uint16_t message,
                    Bytes payload, bool confirm = false) {
        uint8_t sdu[4096];
        const size_t size = encodeQmi(service, {MessageType::Indication, 0, message, payload},
                                      {sdu, sizeof(sdu)});
        assert(size);
        lastIndication = Status::Unavailable;
        const Status status = receive(wire(1, {modemNode, remote}, {1, local}, {sdu, size}, confirm));
        return status == Status::Ok ? lastIndication : status;
    }
};

struct Fixture {
    FakeModem modem;
    Transport transport{modem.ops()};
    Cellular cellular{transport};
    Fixture() { modem.link = &transport; modem.cellular = &cellular; }

    void online() {
        assert(transport.start() == Status::Ok);
        assert(transport.ready(transport.generation()) == Status::Ok);
        assert(transport.openChannel(transport.generation(), "IPCRTR", qrtrChannel) == Status::Ok);
    }
    void services() {
        assert(modem.announce(0x0b, uimPort) == Status::Ok);
        assert(modem.announce(3, nasPort) == Status::Ok);
        assert(modem.announce(2, dmsPort) == Status::Ok);
        assert(modem.announce(1, wdsPort) == Status::Ok);
    }
};

void pilAndSsr() {
    Fixture f;
    assert(f.transport.start() == Status::Ok && f.transport.state() == State::Booting);
    const auto first = f.transport.generation();
    f.modem.now = 5000;
    assert(f.transport.tick() == Status::Timeout && f.transport.state() == State::Crashed);
    f.modem.failShutdown = true;
    assert(f.transport.restart() == Status::Io && f.transport.generation() == first);
    f.modem.failShutdown = false;
    assert(f.transport.restart() == Status::Ok);
    const auto current = f.transport.generation();
    assert(current != first && f.transport.ready(first) == Status::Unavailable);
    assert(f.transport.ready(current) == Status::Ok);
    assert(f.transport.openChannel(current, "IPCRTR", qrtrChannel) == Status::Ok);
    f.services();
    f.modem.crashOnWait = true;
    assert(f.cellular.refreshSlots() == Status::Unavailable && f.transport.state() == State::Crashed);
    assert(f.transport.receiveChannel(current, qrtrChannel, {}) == Status::Unavailable);
    Address address{};
    assert(!f.transport.server(0x0b, address));
    assert(f.transport.restart() == Status::Ok);
    const auto recovered = f.transport.generation();
    assert(f.transport.ready(recovered) == Status::Ok);
    assert(f.cellular.selectedSlot() == 0 && f.cellular.slot(Slot::Sim1).card == Card::Unknown);
    assert(f.transport.stop() == Status::Ok && f.modem.stops == 1);
    assert(f.transport.stopped(current) == Status::Unavailable);
    assert(f.transport.stopped(recovered) == Status::Ok && f.transport.state() == State::Off);
    f.modem.failBoot = true;
    assert(f.transport.start() == Status::Io && f.transport.state() == State::Crashed);
    assert(f.modem.boots == 4);
}

void glinkAndQrtr() {
    Fixture f;
    f.online();
    assert(f.transport.discover() == Status::Ok);
    assert(le32(f.modem.outgoing.back().data() + 4) == 2 &&
           le32(f.modem.outgoing.back().data() + 24) == 0xffffffff);
    const auto generation = f.transport.generation();
    const uint8_t ds[]{1, 2, 3};
    assert(f.transport.openChannel(generation, "DS", qrtrChannel) == Status::Busy);
    assert(f.transport.openChannel(generation, "DS", 2) == Status::Ok);
    assert(f.transport.receiveChannel(generation, 2, {ds, sizeof(ds)}) == Status::Ok);
    assert(f.modem.channelData == std::vector<uint8_t>(ds, ds + sizeof(ds)));
    assert(f.transport.sendChannel(Channel::DataServices, {ds, sizeof(ds)}) == Status::Ok);
    assert(f.transport.receiveChannel(generation, 4, {ds, sizeof(ds)}) == Status::Invalid);
    assert(f.modem.announce(0x0b, 0x20b, 0x0101) == Status::Ok);
    assert(f.modem.announce(0x0b, uimPort) == Status::Ok);
    Address address{};
    assert(f.transport.server(0x0b, address) && address.port == uimPort);
    f.modem.poisonFirstReply = true;
    assert(f.cellular.refreshSlots() == Status::Ok && f.cellular.slot(Slot::Sim2).logicalSlot == 2);
    uint8_t mal[32]{};
    put32(mal, 1);
    put32(mal + 20, 4097);
    assert(f.transport.receiveChannel(generation, qrtrChannel, {mal, sizeof(mal)}) == Status::Protocol);
    assert(f.modem.announce(0x0b, uimPort, 1, 5) == Status::Ok);
    assert(f.transport.server(0x0b, address) && address.port == 0x20b);
    assert(f.transport.closeChannel(generation, qrtrChannel) == Status::Ok);
    assert(!f.transport.server(0x0b, address) && f.transport.discover() == Status::Unavailable);
}

void qmiCodecs() {
    uint8_t buffer[128];
    const uint8_t input[]{1, 1, 0, 0x0b};
    const size_t size = encodeQmux(Service::Ctl, 0, {MessageType::Request, 0x5a, 0x0022,
                                                   {input, sizeof(input)}},
                                  {buffer, sizeof(buffer)});
    const uint8_t golden[]{1, 15, 0, 0, 0, 0, 0, 0x5a, 0x22, 0, 4, 0, 1, 1, 0, 0x0b};
    assert(size == sizeof(golden) && std::equal(std::begin(golden), std::end(golden), buffer));
    Service service{};
    uint8_t cid = 0;
    Message message{};
    assert(decodeQmux({buffer, size}, service, cid, message) && service == Service::Ctl);
    assert(message.transaction == 0x5a && message.find(1).data[0] == 0x0b);
    assert(!decodeQmux({buffer, size - 1}, service, cid, message));
    buffer[3] = 0x80;
    assert(!decodeQmux({buffer, size}, service, cid, message));
    const uint8_t dup[]{5, 0, 0, 5, 0, 0};
    assert(!encodeQmi(Service::Dms, {MessageType::Response, 256, 0x2d, {dup, sizeof(dup)}},
                      {buffer, sizeof(buffer)}));
    const uint8_t refused[]{2, 4, 0, 1, 0, 0x30, 0};
    const auto n = encodeQmi(Service::Dms, {MessageType::Response, 0x1201, 0x2d,
                                          {refused, sizeof(refused)}}, {buffer, sizeof(buffer)});
    assert(n == 14 && buffer[0] == 2 && buffer[1] == 1 && buffer[2] == 0x12);
    uint16_t error = 0;
    assert(decodeQmi(Service::Dms, {buffer, n}, message) &&
           message.result(&error) == Status::Rejected && error == 0x30);
    buffer[8] = 6;
    assert(!decodeQmi(Service::Dms, {buffer, n}, message));
}

void dualSimAndRegistration() {
    Fixture f;
    f.online();
    f.services();
    assert(f.cellular.refreshSlots() == Status::Ok);
    assert(f.cellular.slot(Slot::Sim1).card == Card::Present && f.cellular.slot(Slot::Sim1).logicalSlot == 1);
    assert(f.cellular.slot(Slot::Sim2).card == Card::Present && f.cellular.slot(Slot::Sim2).logicalSlot == 2);
    assert(f.cellular.mapSlot(Slot::Sim2, 1) == Status::Ok);
    assert(f.cellular.slot(Slot::Sim1).logicalSlot == 2 && f.cellular.slot(Slot::Sim2).logicalSlot == 1);
    assert(f.cellular.selectDataSim(Slot::Sim2) == Status::Ok && f.cellular.selectedSlot() == 2);
    uint8_t mode = 0xff;
    assert(f.cellular.operatingMode(mode) == Status::Ok && mode == 0);
    assert(f.cellular.refreshNetwork() == Status::Ok);
    auto network = f.cellular.network();
    assert(network.registration == Registration::Registered && network.packetAttached && network.signalValid);
    assert(network.rat == Rat::Nr5g && network.rsrp == -80 && network.snr == 160);
    uint8_t field[32];
    const uint8_t service[]{2, 2, 2, 0, 0};
    TlvWriter t({field, sizeof(field)});
    assert(t.add(1, {service, sizeof(service)}));
    assert(f.modem.indicate(Service::Nas, nasPort, 0x4201, 0x0024, t.bytes(), true) == Status::Ok);
    network = f.cellular.network();
    assert(network.registration == Registration::Searching && !network.signalValid && !network.packetAttached);
    const auto &resume = f.modem.outgoing.back();
    assert(le32(resume.data() + 4) == 7 && le32(resume.data() + 36) == 1 &&
           le32(resume.data() + 40) == 0x4201);

    unsigned reads = 0;
    const EsimProbe probe{&reads, true, [](void *p, unsigned pin, bool &high) {
        assert(pin == 11);
        ++*static_cast<unsigned *>(p);
        high = false;
        return true;
    }};
    assert(probeEsim(Variant::Pjz110, probe) == EsimEvidence::AbsentOnPjz110 && !reads);
    assert(probeEsim(Variant::Global, probe) == EsimEvidence::DetectAsserted && reads == 1);
    assert(probeEsim(Variant::Global, {nullptr, true, nullptr}) == EsimEvidence::ProbeUnavailable);
    assert(probeEsim(Variant::Global, {}) == EsimEvidence::NoGpio);
}

void wdsBearers() {
    Fixture f;
    f.online();
    f.services();
    assert(f.cellular.refreshSlots() == Status::Ok);
    assert(f.cellular.selectDataSim(Slot::Sim2) == Status::Ok);
    const uint8_t apn[]{'i','n','t','e','r','n','e','t'};
    const DataEndpoint endpoint{4, 1, 5};
    assert(f.cellular.startBearer(Family::IPv4, endpoint, {apn, sizeof(apn)}) == Status::Ok);
    assert(f.cellular.startBearer(Family::IPv6, endpoint, {apn, sizeof(apn)}) == Status::Ok);
    const auto ipv4 = f.cellular.bearer(Family::IPv4), ipv6 = f.cellular.bearer(Family::IPv6);
    assert(ipv4.configured && ipv4.handle == 501 && ipv4.mux == 5);
    assert(ipv4.ip.address[0] == 10 && ipv4.ip.address[3] == 2 && ipv4.ip.prefixLength == 24);
    assert(ipv4.ip.gateway[3] == 1 && ipv4.ip.dns1[0] == 1 && ipv4.ip.mtu == 1500);
    assert(ipv6.configured && ipv6.handle == 601 && ipv6.ip.address[0] == 0x20 && ipv6.ip.prefixLength == 64);
    assert(f.cellular.selectDataSim(Slot::Sim1) == Status::Busy);
    unsigned count = 0;
    for (const auto &r : f.modem.requests) {
        if (r.server != wdsPort || r.id != 0x00af)
            continue;
        ++count;
        assert(r.fields.size() == 7 && r.fields[0] == 1 && le32(r.fields.data() + 3) == 2);
    }
    assert(count == 2);
    assert(f.modem.announce(2, dmsPort, 1, 5) == Status::Ok);
    assert(f.cellular.bearer(Family::IPv4).configured && f.cellular.bearer(Family::IPv6).configured);
    assert(f.transport.rmnet().enqueue(5, bytes(ip4())) == Status::Ok);
    assert(f.transport.rmnet().enqueue(5, bytes(ip6())) == Status::Ok);
    assert(f.cellular.stopBearer(Family::IPv4) == Status::Ok);
    assert(!f.cellular.bearer(Family::IPv4).handle && f.cellular.bearer(Family::IPv6).configured);
    assert(f.transport.rmnet().enqueue(5, bytes(ip4())) == Status::Unavailable);
    uint8_t field[64];
    TlvWriter slots({field, sizeof(field)});
    f.modem.card2Present = false;
    f.modem.writeSlots(slots);
    assert(f.modem.indicate(Service::Uim, uimPort, 0x4200, 0x48, slots.bytes()) == Status::Ok);
    assert(!f.cellular.selectedSlot() && !f.cellular.bearer(Family::IPv6).configured);
    assert(f.transport.rmnet().enqueue(5, bytes(ip6())) == Status::Unavailable);
    assert(f.cellular.stopBearer(Family::IPv6) == Status::Ok);
    assert(f.cellular.selectDataSim(Slot::Sim1) == Status::Ok);
    f.modem.malformedSettings = true;
    assert(f.cellular.startBearer(Family::IPv4, endpoint, {}) == Status::Protocol);
    assert(!f.cellular.bearer(Family::IPv4).handle);
    assert(f.modem.requests.back().id == 0x0021);
    f.modem.dropMessage = 0x0020;
    f.modem.failRelease = true;
    assert(f.cellular.startBearer(Family::IPv4, endpoint, {}) == Status::Timeout);
    assert(f.cellular.startBearer(Family::IPv4, endpoint, {}) == Status::Busy);
    f.modem.failRelease = false;
    assert(f.cellular.stopBearer(Family::IPv4) == Status::Ok && f.modem.delClients == 2);
}

void rmnetAggregation() {
    Fixture f;
    f.online();
    auto &ring = f.transport.rmnet();
    ring.setBearer(1, Family::IPv4, true);
    ring.setBearer(3, Family::IPv6, true);
    const auto ipv4 = ip4(), ipv6 = ip6();
    assert(ring.enqueue(3, bytes(ipv4)) == Status::Unavailable);
    assert(ring.enqueue(1, bytes(ipv4)) == Status::Ok && ring.enqueue(3, bytes(ipv6)) == Status::Ok);
    uint8_t aggregate[8192];
    f.modem.failIpa = true;
    assert(f.transport.flushIpa({aggregate, sizeof(aggregate)}) == Status::Busy);
    f.modem.failIpa = false;
    assert(f.transport.flushIpa({aggregate, sizeof(aggregate)}) == Status::Ok);
    assert(f.modem.ipa.size() == 76 && f.modem.ipa[0] == 3 && f.modem.ipa[1] == 1);
    assert(f.modem.ipa[28] == 2 && f.modem.ipa[29] == 3);
    const auto gen = f.transport.generation();
    auto bad = f.modem.ipa;
    bad.pop_back();
    assert(f.transport.receiveIpa(gen, bytes(bad)) == Status::Protocol);
    Rmnet::Packet packet{};
    assert(ring.dequeue(packet) == Status::Busy);
    for (unsigned i = 0; i < Rmnet::depth / 2; ++i)
        assert(f.transport.receiveIpa(gen, bytes(f.modem.ipa)) == Status::Ok);
    assert(f.transport.receiveIpa(gen, bytes(f.modem.ipa)) == Status::Busy);
    assert(ring.dequeue(packet) == Status::Ok && packet.mux == 1 && packet.family == Family::IPv4);
    assert(packet.size == ipv4.size() && std::equal(ipv4.begin(), ipv4.end(), packet.data));
    ring.setBearer(1, Family::IPv4, false);
    for (unsigned i = 0; i < Rmnet::depth / 2; ++i) {
        assert(ring.dequeue(packet) == Status::Ok && packet.mux == 3 && packet.family == Family::IPv6);
        assert(packet.size == ipv6.size() && std::equal(ipv6.begin(), ipv6.end(), packet.data));
    }
    assert(ring.dequeue(packet) == Status::Busy);
    assert(f.transport.crash(gen) == Status::Ok);
    assert(f.transport.receiveIpa(gen, bytes(f.modem.ipa)) == Status::Unavailable);
    assert(ring.enqueue(3, bytes(ipv6)) == Status::Unavailable);
}

struct Location {
    std::vector<LocationFix> fixes;
    std::vector<Satellite> satellites;
    std::vector<FenceEvent> transitions;
    std::vector<uint8_t> nmea;
    uint32_t status = 0;
    LocationSink sink() {
        return {this,
                [](void *p, const LocationFix &fix) { static_cast<Location *>(p)->fixes.push_back(fix); },
                [](void *p, const Satellite *sv, size_t count) {
                    static_cast<Location *>(p)->satellites.assign(sv, sv + count);
                },
                [](void *p, Bytes nmea) {
                    static_cast<Location *>(p)->nmea.assign(nmea.data, nmea.data + nmea.size);
                },
                [](void *p, uint32_t id, FenceEvent event) {
                    assert(id == 19);
                    static_cast<Location *>(p)->transitions.push_back(event);
                },
                [](void *p, uint32_t code) { static_cast<Location *>(p)->status = code; }};
    }
};

void putFloat(uint8_t *p, float value) {
    uint32_t bits;
    std::memcpy(&bits, &value, sizeof(bits));
    put32(p, bits);
}

void putReal(TlvWriter &t, uint8_t tag, double value) {
    uint64_t bits;
    std::memcpy(&bits, &value, sizeof(bits));
    assert(t.u64(tag, bits));
}

Status fix(Fixture &f, double longitude, uint8_t session, uint32_t status = 0) {
    uint8_t field[128], scalar[4];
    TlvWriter t({field, sizeof(field)});
    assert(t.u32(1, status) && t.u8(2, session));
    if (!status) {
        putReal(t, 0x10, 0);
        putReal(t, 0x11, longitude);
        putFloat(scalar, 5);
        assert(t.add(0x12, {scalar, sizeof(scalar)}) && t.add(0x1c, {scalar, sizeof(scalar)}));
        putFloat(scalar, 12.5);
        assert(t.add(0x18, {scalar, sizeof(scalar)}));
        putFloat(scalar, -1);
        assert(t.add(0x1f, {scalar, sizeof(scalar)}) && t.u64(0x25, 1760000001500ull));
        putFloat(scalar, 270);
        assert(t.add(0x20, {scalar, sizeof(scalar)}));
    }
    return f.modem.indicate(Service::Loc, locServer, locPort, 0x0024, t.bytes());
}

void qmiLocAndCoreLocation() {
    Fixture f;
    Location location;
    Gnss gnss(f.transport, location.sink());
    f.modem.gnss = &gnss;
    f.online();
    assert(!standaloneGnssNode && !gnss.available() && gnss.start(11, 1000) == Status::Unavailable);
    assert(f.modem.announce(locServiceId, locServer) == Status::Ok);
    assert(gnss.available() && !gnss.active());
    assert(gnss.start(11, 1000) == Status::Ok && gnss.active() && f.modem.locSession == 11);
    assert(gnss.addFence({19, 0, 179.9995, 150}) == Status::Ok);
    assert(fix(f, -180, 12) == Status::Unavailable);
    assert(fix(f, -180, 11, 1) == Status::Ok && location.status == 1 && location.fixes.empty());
    assert(fix(f, std::numeric_limits<double>::quiet_NaN(), 11) == Status::Protocol);
    assert(fix(f, -180, 11) == Status::Ok && location.fixes.size() == 1);
    const auto &first = location.fixes.front();
    assert(first.version == coreLocationVersion && first.longitude == -180 && first.horizontalAccuracy == 5);
    assert(first.valid == (VerticalAccuracy | Speed | VerticalSpeed | Course | Timestamp));
    assert(first.speed == 12.5f && first.verticalSpeed == -1 && first.course == 270);
    assert(first.utcMilliseconds == 1760000001500ull);
    assert(fix(f, -179.9992, 11) == Status::Ok && location.transitions.empty());
    assert(fix(f, -179.990, 11) == Status::Ok && fix(f, 179.9997, 11) == Status::Ok);
    assert((location.transitions == std::vector<FenceEvent>{FenceEvent::Exit, FenceEvent::Enter}));

    uint8_t field[256], sats[1 + 4 * 28]{};
    sats[0] = 4;
    const uint32_t constellations[]{1, 2, 4, 5};
    for (unsigned i = 0; i < 4; ++i) {
        uint8_t *sv = sats + 1 + i * 28;
        put32(sv, 0xff);
        put32(sv + 4, constellations[i]);
        put16(sv + 8, i + 10);
        sv[10] = 1;
        put32(sv + 11, 2);
        putFloat(sv + 16, 45);
        putFloat(sv + 20, 90);
        putFloat(sv + 24, 32 + i);
    }
    TlvWriter sv({field, sizeof(field)});
    assert(sv.add(0x10, {sats, sizeof(sats)}));
    assert(f.modem.indicate(Service::Loc, locServer, locPort, 0x0025, sv.bytes()) == Status::Ok);
    assert(location.satellites.size() == 4);
    for (unsigned i = 0; i < 4; ++i)
        assert(location.satellites[i].constellation == static_cast<Constellation>(constellations[i]) &&
               location.satellites[i].id == i + 10 && location.satellites[i].carrierToNoise == 32 + i);
    TlvWriter invalidSv({field, sizeof(field)});
    assert(invalidSv.add(0x10, {sats, sizeof(sats) - 1}));
    assert(f.modem.indicate(Service::Loc, locServer, locPort, 0x0025, invalidSv.bytes()) == Status::Protocol);

    const uint8_t sentence[] = "$GPGLL,4916.45,N,12311.12,W,225444,A,*1D\r\n";
    TlvWriter nmea({field, sizeof(field)});
    assert(nmea.add(1, {sentence, sizeof(sentence) - 1}));
    assert(f.modem.indicate(Service::Loc, locServer, locPort, 0x0026, nmea.bytes()) == Status::Ok);
    assert(location.nmea.size() == sizeof(sentence) - 1);
    field[sizeof(sentence) - 2] ^= 1;
    assert(f.modem.indicate(Service::Loc, locServer, locPort, 0x0026, nmea.bytes()) == Status::Protocol);
    assert(gnss.stop() == Status::Ok && !gnss.active() && !f.modem.locSession);
    assert(fix(f, 0, 11) == Status::Unavailable);
    assert(gnss.start(11, 1000) == Status::Ok);
    assert(f.modem.announce(locServiceId, locServer, 1, 5) == Status::Ok && !gnss.active());
    assert(f.modem.announce(locServiceId, locServer) == Status::Ok && !gnss.active());
    assert(gnss.start(11, 1000) == Status::Ok);
    assert(f.transport.crash(f.transport.generation()) == Status::Ok && !gnss.active());
}

void qemuNoModem() {
    FakeModem modem;
    Transport link(modem.ops(false));
    modem.link = &link;
    Cellular cellular(link);
    Location location;
    Gnss gnss(link, location.sink());
    assert(link.state() == State::Absent && link.start() == Status::Unavailable);
    assert(link.tick() == Status::Unavailable && link.restart() == Status::Unavailable);
    assert(link.stop() == Status::Unavailable && link.discover() == Status::Unavailable);
    assert(cellular.refreshSlots() == Status::Unavailable && cellular.refreshNetwork() == Status::Unavailable);
    assert(cellular.selectDataSim(Slot::Sim2) == Status::Unavailable);
    assert(!gnss.available() && gnss.start(1, 1000) == Status::Unavailable && gnss.stop() == Status::Unavailable);
    assert(modem.outgoing.empty() && modem.boots == 0 && location.fixes.empty());
}
} // namespace

int main() {
    const struct { const char *name; void (*run)(); } cases[]{
        {"pil_smp2p_and_ssr_inflight_recovery", pilAndSsr},
        {"smem_glink_channels_and_qrtr_service_routing", glinkAndQrtr},
        {"qmi_ctl_qmux_and_service_codec_validation", qmiCodecs},
        {"pjz110_dual_sim_uim_nas_dms_and_esim_probe", dualSimAndRegistration},
        {"wds_ipv4_ipv6_bearers_and_rollback", wdsBearers},
        {"ipa_rmnet_aggregation_and_ring_backpressure", rmnetAggregation},
        {"qmi_loc_fixes_satellites_geofence_nmea_and_corelocation", qmiLocAndCoreLocation},
        {"qemu_no_modem_fallback", qemuNoModem},
    };
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
    std::printf("RESULT %zu/%zu\n", std::size(cases), std::size(cases));
}
