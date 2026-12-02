// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeSn220Nfc27.h"

namespace dodge::nfcfp27 {
namespace {

constexpr uint8_t Data = 0, Command = 1, Response = 2, Notification = 3;
constexpr uint8_t Core = 0, Rf = 1;
constexpr uint8_t CoreReset = 0, CoreInit = 1, CoreCredits = 6;
constexpr uint8_t DiscoverMap = 0, Discover = 3, Select = 4, Activated = 5, Deactivate = 6;
constexpr uint8_t FrameInterface = 1, IsoInterface = 2;
constexpr uint8_t UnlimitedCredits = 0xff;
constexpr size_t MaxExchange = 1024;
constexpr unsigned PacketBudget = 64;
constexpr uint32_t IrqTimeoutMs = 100;

template <typename T> T min(T a, T b) { return a < b ? a : b; }
uint16_t bigEndian(const uint8_t *p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint8_t technologyBit(uint8_t tech) { return tech <= 2 ? static_cast<uint8_t>(1u << tech) : 0; }

uint8_t tagInterface(uint8_t protocol, uint8_t tech) {
    if (protocol == 4 && tech <= 1) return IsoInterface;
    if ((protocol == 2 && tech == 0) || (protocol == 3 && tech == 2)) return FrameInterface;
    return 0;
}

void copy(uint8_t *dst, const uint8_t *src, size_t count) {
    for (size_t i = 0; i < count; ++i) dst[i] = src[i];
}

} // namespace

Result Sn220Nfc::powerOn() {
    if (!io_.present || !io_.gpio || !io_.waitIrq || !io_.delayMs || !io_.write || !io_.read)
        return Result::Unavailable;
    if (state_ != NfcState::Off) return Result::Busy;
    if (io_.downloadGpio == VenGpio || io_.downloadGpio == NfcIrqGpio ||
        io_.downloadGpio == VbatGpio || io_.downloadGpio == ClockRequestGpio)
        return Result::Invalid;
    ownsPower_ = true;
    auto result = io_.gpio(io_.context, VenGpio, false);
    if (result == Result::Ok && io_.downloadGpio != NoDownloadGpio)
        result = io_.gpio(io_.context, io_.downloadGpio, false);
    if (result == Result::Ok) result = io_.gpio(io_.context, VbatGpio, true);
    if (result != Result::Ok) return loseLink(result);
    io_.delayMs(io_.context, 20);
    result = io_.gpio(io_.context, VenGpio, true);
    if (result != Result::Ok) return loseLink(result);
    io_.delayMs(io_.context, 20);

    Packet packet{};
    const uint8_t reset[] = {1};
    result = command(Core, CoreReset, reset, sizeof(reset), packet);
    if (result != Result::Ok) return loseLink(result);
    if (packet.size != 1) return loseLink(Result::Unsupported);
    result = receive(packet);
    if (result != Result::Ok) return loseLink(result);
    if (packet.type != Notification || packet.id != Core || packet.opcode != CoreReset ||
        packet.more || packet.size < 5 || packet.size != 5u + packet.payload[4])
        return loseLink(Result::Protocol);
    if ((packet.payload[2] >> 4) != 2) return loseLink(Result::Unsupported);

    const uint8_t features[] = {0, 0};
    result = command(Core, CoreInit, features, sizeof(features), packet);
    if (result != Result::Ok) return loseLink(result);
    if (packet.size < 14 || !packet.payload[8]) return loseLink(Result::Protocol);
    controlPayload_ = packet.payload[8];
    size_t offset = 14;
    for (uint8_t i = 0; i < packet.payload[13]; ++i) {
        if (offset + 2 > packet.size) return loseLink(Result::Protocol);
        const uint8_t interface = packet.payload[offset++];
        const uint8_t extensionCount = packet.payload[offset++];
        if (offset + extensionCount > packet.size) return loseLink(Result::Protocol);
        offset += extensionCount;
        if (interface == FrameInterface || interface == IsoInterface) interfaces_ |= 1u << interface;
    }
    if (offset != packet.size) return loseLink(Result::Protocol);
    state_ = NfcState::Ready;
    return Result::Ok;
}

Result Sn220Nfc::powerOff() {
    if (!ownsPower_) return Result::Ok;
    const auto ven = io_.gpio(io_.context, VenGpio, false);
    io_.delayMs(io_.context, 20);
    auto download = Result::Ok;
    if (io_.downloadGpio != NoDownloadGpio) download = io_.gpio(io_.context, io_.downloadGpio, false);
    const auto vbat = io_.gpio(io_.context, VbatGpio, false);
    ownsPower_ = ven != Result::Ok || download != Result::Ok || vbat != Result::Ok;
    state_ = ownsPower_ ? NfcState::Fault : NfcState::Off;
    controlPayload_ = interfaces_ = pollMask_ = dataPayload_ = credits_ = 0;
    tag_ = candidate_ = {};
    hasCandidate_ = selectionPending_ = false;
    return ownsPower_ ? Result::Fault : Result::Ok;
}

Result Sn220Nfc::loseLink(Result reason) { return powerOff() == Result::Ok ? reason : Result::Fault; }

Result Sn220Nfc::send(uint8_t header, uint8_t opcode, const uint8_t *data, uint8_t size) {
    uint8_t bytes[258] = {header, opcode, size};
    copy(bytes + 3, data, size);
    return io_.write(io_.context, NfcAddress, bytes, size + 3u);
}

Result Sn220Nfc::receive(Packet &packet) {
    auto result = io_.waitIrq(io_.context, NfcIrqGpio, IrqTimeoutMs);
    if (result != Result::Ok) return result;
    uint8_t header[3]{};
    result = io_.read(io_.context, NfcAddress, header, sizeof(header));
    // Only an IRQ wait timeout is recoverable without resetting the byte stream.
    if (result != Result::Ok) return Result::Io;
    packet = {};
    packet.type = header[0] >> 5;
    packet.more = (header[0] & 0x10) != 0;
    packet.id = header[0] & 0x0f;
    packet.opcode = header[1];
    packet.size = header[2];
    if (packet.size && io_.read(io_.context, NfcAddress, packet.payload, packet.size) != Result::Ok)
        return Result::Io;
    if ((packet.type != Data && packet.type != Response && packet.type != Notification) ||
        (packet.opcode & (packet.type == Data ? 0xfc : 0xc0))) return Result::Protocol;
    return Result::Ok;
}

Result Sn220Nfc::command(uint8_t group, uint8_t opcode, const uint8_t *data,
                         uint8_t size, Packet &packet) {
    if (controlPayload_ && size > controlPayload_) return Result::Unsupported;
    auto result = send((Command << 5) | group, opcode, data, size);
    if (result != Result::Ok) return result;
    for (unsigned i = 0; i < PacketBudget; ++i) {
        result = receive(packet);
        if (result != Result::Ok) return result;
        if (packet.type == Response && packet.id == group && packet.opcode == opcode) {
            if (packet.more || !packet.size) return Result::Protocol;
            return packet.payload[0] == 0 ? Result::Ok : Result::Rejected;
        }
        result = notification(packet);
        if (result == Result::TagLost && group == Rf && opcode == Deactivate &&
            state_ == NfcState::Ready) continue;
        if (result != Result::Ok) return result;
    }
    return Result::Timeout;
}

Result Sn220Nfc::startPolling(uint8_t technologies) {
    if (!technologies || (technologies & ~(PollA | PollB | PollF))) return Result::Invalid;
    if (state_ != NfcState::Ready) return state_ == NfcState::Off ? Result::Unavailable : Result::Busy;
    uint8_t map[10]{}, discovery[7]{};
    const bool frame = interfaces_ & (1u << FrameInterface);
    const bool isoDep = interfaces_ & (1u << IsoInterface);
    const uint8_t supported = (frame ? PollA | PollF : 0) | (isoDep ? PollA | PollB : 0);
    if (technologies & ~supported) return Result::Unsupported;
    if (frame && (technologies & PollA)) map[1 + 3 * map[0]++] = 2;
    if (frame && (technologies & PollF)) map[1 + 3 * map[0]++] = 3;
    if (isoDep && (technologies & (PollA | PollB))) map[1 + 3 * map[0]++] = 4;
    for (uint8_t i = 0; i < map[0]; ++i) {
        map[2 + 3 * i] = 1; // Poll mode.
        map[3 + 3 * i] = map[1 + 3 * i] == 4 ? IsoInterface : FrameInterface;
    }
    for (uint8_t mode = 0; mode < 3; ++mode) {
        if (!(technologies & technologyBit(mode))) continue;
        discovery[1 + 2 * discovery[0]] = mode;
        discovery[2 + 2 * discovery[0]++] = 1; // Poll once per discovery cycle.
    }
    Packet packet{};
    auto result = command(Rf, DiscoverMap, map, 1 + 3 * map[0], packet);
    if (result == Result::Ok) result = command(Rf, Discover, discovery, 1 + 2 * discovery[0], packet);
    if (result != Result::Ok) return loseLink(result);
    pollMask_ = technologies;
    hasCandidate_ = selectionPending_ = false;
    state_ = NfcState::Polling;
    return Result::Ok;
}

Result Sn220Nfc::notification(const Packet &packet) {
    if (packet.type != Notification || packet.more) return Result::Protocol;
    if (packet.id == Core && packet.opcode == CoreCredits) {
        if (!packet.size || packet.size != 1u + 2u * packet.payload[0]) return Result::Protocol;
        for (uint8_t i = 0; i < packet.payload[0]; ++i) {
            if (packet.payload[1 + 2 * i] || credits_ == UnlimitedCredits) continue;
            const unsigned count = credits_ + packet.payload[2 + 2 * i];
            if (count >= UnlimitedCredits) return Result::Protocol;
            credits_ = static_cast<uint8_t>(count);
        }
        return Result::Ok;
    }
    if (packet.id == Core && (packet.opcode == CoreReset || packet.opcode == 7 || packet.opcode == 8))
        return Result::Protocol;
    if (packet.id == Rf && packet.opcode == Activated && state_ == NfcState::Polling)
        return activate(packet);
    if (packet.id == Rf && packet.opcode == Deactivate) {
        if (packet.size != 2 || packet.payload[0] > 3) return Result::Protocol;
        dataPayload_ = credits_ = 0;
        hasCandidate_ = selectionPending_ = false;
        if (packet.payload[0] == 1 || packet.payload[0] == 2) return loseLink(Result::TagLost);
        state_ = packet.payload[0] == 0 ? NfcState::Ready : NfcState::Polling;
        return Result::TagLost;
    }
    return Result::Ok;
}

Result Sn220Nfc::activate(const Packet &packet) {
    const auto *p = packet.payload;
    if (packet.more || packet.size < 11) return Result::Protocol;
    const size_t exchange = 7u + p[6];
    if (p[6] > sizeof(tag_.technologyParameters) ||
        exchange + 4 > packet.size || exchange + 4 + p[exchange + 3] != packet.size)
        return Result::Protocol;
    if (!p[0] || !p[4] || !(technologyBit(p[3]) & pollMask_) ||
        tagInterface(p[2], p[3]) != p[1] || (p[1] != FrameInterface && p[1] != IsoInterface) ||
        !(interfaces_ & (1u << p[1])) || p[exchange] != p[3]) return Result::Unsupported;
    if (hasCandidate_ && (candidate_.discoveryId != p[0] ||
        static_cast<uint8_t>(candidate_.protocol) != p[2])) return Result::Protocol;
    tag_ = {p[0], static_cast<Technology>(p[3]), static_cast<Protocol>(p[2]), p[6], {}};
    copy(tag_.technologyParameters, p + 7, tag_.technologySize);
    dataPayload_ = p[4];
    credits_ = p[5];
    hasCandidate_ = selectionPending_ = false;
    state_ = NfcState::Active;
    return Result::Ok;
}

Result Sn220Nfc::poll(Tag &tag) {
    if (state_ != NfcState::Polling) return state_ == NfcState::Active ? Result::Busy : Result::Unavailable;
    for (unsigned i = 0; i < PacketBudget; ++i) {
        Packet packet{};
        auto result = receive(packet);
        if (result == Result::Timeout) return selectionPending_ ? loseLink(result) : result;
        if (result != Result::Ok) return loseLink(result);
        if (packet.type == Notification && packet.id == Rf && packet.opcode == Activated) {
            result = activate(packet);
            if (result != Result::Ok) return loseLink(result);
            tag = tag_;
            return Result::Ok;
        }
        if (packet.type == Notification && packet.id == Rf && packet.opcode == Discover) {
            const auto *p = packet.payload;
            if (packet.more || packet.size < 5 || packet.size != 5u + p[3])
                return loseLink(Result::Protocol);
            const uint8_t marker = p[4u + p[3]];
            if (marker > 2) return loseLink(Result::Protocol);
            const auto interface = tagInterface(p[1], p[2]);
            if (!hasCandidate_ && p[0] && (technologyBit(p[2]) & pollMask_) && interface &&
                (interfaces_ & (1u << interface))) {
                candidate_ = {p[0], static_cast<Technology>(p[2]), static_cast<Protocol>(p[1]), 0, {}};
                hasCandidate_ = true;
            }
            if (marker == 2) continue; // More targets will follow.
            if (!hasCandidate_) return loseLink(Result::Unsupported);
            const auto protocol = static_cast<uint8_t>(candidate_.protocol);
            const uint8_t selection[] = {candidate_.discoveryId, protocol,
                                         tagInterface(protocol, static_cast<uint8_t>(candidate_.technology))};
            if (selectionPending_) return loseLink(Result::Protocol);
            result = command(Rf, Select, selection, sizeof(selection), packet);
            selectionPending_ = result == Result::Ok;
        } else {
            result = notification(packet);
        }
        if (result == Result::TagLost) return result;
        if (result != Result::Ok) return loseLink(result);
    }
    return Result::Timeout;
}

Result Sn220Nfc::stopPolling() {
    if (state_ == NfcState::Ready || state_ == NfcState::Off) return Result::Ok;
    if (state_ == NfcState::Fault) return Result::Fault;
    const bool wasActive = state_ == NfcState::Active;
    const uint8_t idle[] = {0};
    Packet packet{};
    auto result = command(Rf, Deactivate, idle, sizeof(idle), packet);
    if (result == Result::TagLost && state_ == NfcState::Off) return Result::Ok;
    if (result != Result::Ok) return loseLink(result);
    if (state_ != NfcState::Ready && (wasActive || state_ == NfcState::Active)) {
        for (unsigned i = 0; i < PacketBudget; ++i) {
            result = receive(packet);
            if (result != Result::Ok) return loseLink(result);
            result = notification(packet);
            if (result == Result::TagLost && state_ == NfcState::Ready) return Result::Ok;
            if (result != Result::Ok) return loseLink(result);
        }
        return loseLink(Result::Timeout);
    }
    hasCandidate_ = selectionPending_ = false;
    state_ = NfcState::Ready;
    return Result::Ok;
}

Result Sn220Nfc::transceive(const uint8_t *tx, size_t txSize, uint8_t *rx, size_t capacity, size_t &size) {
    size = 0;
    if (state_ != NfcState::Active) return Result::Unavailable;
    if (!tx || !txSize || txSize > MaxExchange || (!rx && capacity)) return Result::Invalid;
    size_t sent = 0, received = 0;
    uint8_t bytes[MaxExchange]{};
    for (unsigned i = 0; i < PacketBudget; ++i) {
        if (sent < txSize && credits_) {
            const auto part = static_cast<uint8_t>(min(txSize - sent, static_cast<size_t>(dataPayload_)));
            const bool more = sent + part < txSize;
            const auto result = send(more ? 0x10 : 0, 0, tx + sent, part);
            if (result != Result::Ok) return loseLink(result);
            if (credits_ != UnlimitedCredits) --credits_;
            sent += part;
            if (more) continue;
        }
        Packet packet{};
        auto result = receive(packet);
        if (result != Result::Ok) return loseLink(result);
        if (packet.type != Data) {
            result = notification(packet);
            if (result == Result::TagLost) return result;
            if (result != Result::Ok) return loseLink(result);
            continue;
        }
        if (sent != txSize || packet.id || packet.size > sizeof(bytes) - received ||
            (packet.more && !packet.size)) return loseLink(Result::Protocol);
        if (credits_ != UnlimitedCredits) {
            const unsigned count = credits_ + packet.opcode; // NCI 2.x credit piggyback.
            if (count >= UnlimitedCredits) return loseLink(Result::Protocol);
            credits_ = static_cast<uint8_t>(count);
        }
        copy(bytes + received, packet.payload, packet.size);
        received += packet.size;
        if (packet.more) continue;
        if (tag_.protocol != Protocol::IsoDep) {
            if (!received) return loseLink(Result::Protocol);
            if (bytes[--received] != 0) return Result::Rejected; // Frame RF interface status.
        }
        if (received > capacity) return Result::NoSpace;
        copy(rx, bytes, received);
        size = received;
        return Result::Ok;
    }
    return loseLink(Result::Timeout);
}

Result Sn220Nfc::apdu(const uint8_t *data, size_t size, uint8_t *response, size_t responseSize) {
    uint8_t bytes[257]{};
    size_t actual = 0;
    const auto result = transceive(data, size, bytes, sizeof(bytes), actual);
    if (result != Result::Ok) return result;
    if (actual < 2) return Result::Protocol;
    if (bigEndian(bytes + actual - 2) != 0x9000) return Result::Rejected;
    if (actual != responseSize + 2) return Result::Protocol;
    copy(response, bytes, responseSize);
    return Result::Ok;
}

Result Sn220Nfc::selectFile(uint16_t id) {
    const uint8_t select[] = {0, 0xa4, 0, 0x0c, 2, static_cast<uint8_t>(id >> 8), static_cast<uint8_t>(id)};
    return apdu(select, sizeof(select), nullptr, 0);
}

Result Sn220Nfc::readBinary(uint16_t offset, uint8_t *data, uint8_t size) {
    const uint8_t read[] = {0, 0xb0, static_cast<uint8_t>(offset >> 8), static_cast<uint8_t>(offset), size};
    return apdu(read, sizeof(read), data, size);
}

Result Sn220Nfc::writeBinary(uint16_t offset, const uint8_t *data, uint8_t size) {
    uint8_t write[260] = {0, 0xd6, static_cast<uint8_t>(offset >> 8), static_cast<uint8_t>(offset), size};
    copy(write + 5, data, size);
    return apdu(write, 5u + size, nullptr, 0);
}

Result Sn220Nfc::selectNdef(NdefFile &file) {
    if (state_ != NfcState::Active) return Result::Unavailable;
    if (tag_.protocol != Protocol::IsoDep) return Result::Unsupported;
    const uint8_t selectApp[] = {0, 0xa4, 4, 0, 7, 0xd2, 0x76, 0, 0, 0x85, 1, 1, 0};
    auto result = apdu(selectApp, sizeof(selectApp), nullptr, 0);
    if (result == Result::Ok) result = selectFile(0xe103);
    uint8_t cc[255]{};
    if (result == Result::Ok) result = readBinary(0, cc, 7);
    if (result != Result::Ok) return result;
    const auto length = bigEndian(cc);
    const auto version = cc[2] >> 4;
    const auto mle = bigEndian(cc + 3), mlc = bigEndian(cc + 5);
    if (length < 15 || !mle || mlc < 2) return Result::Protocol;
    if (length > sizeof(cc) || (version != 2 && version != 3)) return Result::Unsupported;
    for (uint16_t offset = 7; offset < length;) {
        const auto count = static_cast<uint8_t>(min<uint16_t>(length - offset, mle));
        result = readBinary(offset, cc + offset, count);
        if (result != Result::Ok) return result;
        offset += count;
    }
    for (size_t i = 7; i < length;) {
        const auto type = cc[i++];
        if (type == 0) continue;
        if (type == 0xfe) break;
        if (i == length) return Result::Protocol;
        const auto count = cc[i++];
        if (count > length - i) return Result::Protocol;
        if (type == 4) {
            if (count != 6) return Result::Protocol;
            const uint16_t id = bigEndian(cc + i);
            const uint16_t capacity = bigEndian(cc + i + 2);
            if (id == 0 || id == 0xffff || id == 0xe103 || capacity < 2) return Result::Protocol;
            if (cc[i + 4] != 0) return Result::Rejected;
            file = {min<uint16_t>(mle, 255), min<uint16_t>(mlc, 255),
                    static_cast<uint16_t>(min<uint16_t>(capacity, 0x8000) - 2), cc[i + 5] == 0};
            return selectFile(id);
        }
        i += count;
    }
    return Result::Unsupported;
}

Result Sn220Nfc::readNdef(uint8_t *data, size_t capacity, size_t &size) {
    size = 0;
    if (!data && capacity) return Result::Invalid;
    NdefFile file{};
    auto result = selectNdef(file);
    uint8_t length[2]{};
    if (result == Result::Ok) result = readBinary(0, length, sizeof(length));
    if (result != Result::Ok) return result;
    const auto nlen = bigEndian(length);
    if (nlen > file.capacity) return Result::Protocol;
    if (nlen > capacity) return Result::NoSpace;
    uint16_t offset = 0;
    while (offset < nlen) {
        const auto count = static_cast<uint8_t>(min<uint16_t>(nlen - offset, file.maxRead));
        result = readBinary(offset + 2, data + offset, count);
        if (result != Result::Ok) {
            for (uint16_t i = 0; i < offset; ++i) data[i] = 0;
            return result;
        }
        offset += count;
    }
    size = nlen;
    return Result::Ok;
}

Result Sn220Nfc::writeNdef(const uint8_t *data, size_t size) {
    if (!data && size) return Result::Invalid;
    NdefFile file{};
    auto result = selectNdef(file);
    if (result != Result::Ok) return result;
    if (!file.writable) return Result::Rejected;
    if (size > file.capacity) return Result::NoSpace;
    const uint8_t empty[] = {0, 0};
    result = writeBinary(0, empty, sizeof(empty));
    if (result != Result::Ok || !size) return result;
    for (uint16_t offset = 0; offset < size;) {
        const auto count = static_cast<uint8_t>(min<uint16_t>(static_cast<uint16_t>(size) - offset, file.maxWrite));
        result = writeBinary(offset + 2, data + offset, count);
        if (result != Result::Ok) return result;
        offset += count;
    }
    const uint8_t length[] = {static_cast<uint8_t>(size >> 8), static_cast<uint8_t>(size)};
    return writeBinary(0, length, sizeof(length));
}

Result CoreNfcBridge::begin(uint8_t technologies) {
    if (session_ || controller_.state() != NfcState::Off) return Result::Busy;
    auto result = controller_.powerOn();
    if (result == Result::Ok) {
        result = controller_.startPolling(technologies);
        if (result != Result::Ok && controller_.powerOff() != Result::Ok) result = Result::Fault;
    }
    session_ = result == Result::Ok;
    if (!session_ && events_.invalidated) events_.invalidated(events_.context, result);
    return result;
}

Result CoreNfcBridge::poll() {
    if (!session_) return Result::Unavailable;
    Tag tag{};
    const auto result = controller_.poll(tag);
    if (result == Result::Ok && events_.detected) events_.detected(events_.context, tag);
    return finish(result);
}

Result CoreNfcBridge::end() {
    const bool active = session_;
    session_ = false;
    const auto stop = active ? controller_.stopPolling() : Result::Ok;
    const auto off = (active || controller_.state() == NfcState::Fault) ? controller_.powerOff() : Result::Ok;
    const auto result = off == Result::Ok ? stop : off;
    if (active && events_.invalidated) events_.invalidated(events_.context, result);
    return result;
}

Result CoreNfcBridge::finish(Result result) {
    if (controller_.state() == NfcState::Off || controller_.state() == NfcState::Fault ||
        result == Result::TagLost) {
        session_ = false;
        if (controller_.powerOff() != Result::Ok) result = Result::Fault;
        if (events_.invalidated) events_.invalidated(events_.context, result);
    }
    return result;
}

Result CoreNfcBridge::transceive(const uint8_t *tx, size_t txSize, uint8_t *rx, size_t capacity,
                                size_t &size) {
    size = 0;
    return session_ ? finish(controller_.transceive(tx, txSize, rx, capacity, size)) : Result::Unavailable;
}

Result CoreNfcBridge::readNdef(uint8_t *data, size_t capacity, size_t &size) {
    size = 0;
    return session_ ? finish(controller_.readNdef(data, capacity, size)) : Result::Unavailable;
}

Result CoreNfcBridge::writeNdef(const uint8_t *data, size_t size) {
    return session_ ? finish(controller_.writeNdef(data, size)) : Result::Unavailable;
}

} // namespace dodge::nfcfp27
