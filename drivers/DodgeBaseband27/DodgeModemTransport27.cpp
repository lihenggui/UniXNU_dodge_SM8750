// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeModemTransport27.h"

namespace dodge::modem {
namespace {
constexpr uint32_t data = 1, hello = 2, bye = 3, newServer = 4, delServer = 5,
                   delClient = 6, resumeTx = 7;
constexpr uint32_t broadcast = 0xffffffff, controlPort = 0xfffffffe;
constexpr size_t maxQrtrPayload = 4096;
constexpr const char *channelNames[]{"IPCRTR", "DS", "LOOPBACK_CTL_MPSS", "LOOPBACK_DATA_MPSS"};

bool equal(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

bool same(Address a, Address b) { return a.node == b.node && a.port == b.port; }

uint64_t after(uint64_t now, uint64_t ms) {
    return now > UINT64_MAX - ms ? UINT64_MAX : now + ms;
}

uint8_t familyBit(Family family) {
    return family == Family::IPv4 ? 1 : (family == Family::IPv6 ? 2 : 0);
}

bool ipFamily(Bytes ip, Family &family) {
    if (!ip.data || !ip.size || ip.size > Rmnet::maxPacket)
        return false;
    const unsigned version = ip.data[0] >> 4;
    if (version == 4) {
        const size_t ihl = (ip.data[0] & 15) * 4;
        if (ihl < 20 || ip.size < ihl ||
            ((size_t(ip.data[2]) << 8) | ip.data[3]) != ip.size)
            return false;
        family = Family::IPv4;
        return true;
    }
    if (version == 6 && ip.size >= 40 &&
        40 + ((size_t(ip.data[4]) << 8) | ip.data[5]) == ip.size) {
        family = Family::IPv6;
        return true;
    }
    return false;
}
} // namespace

void Rmnet::Ring::push(uint8_t mux, Family family, Bytes ip) {
    Packet &packet = packets[(head + count) % depth];
    packet.mux = mux;
    packet.family = family;
    packet.size = ip.size;
    __builtin_memcpy(packet.data, ip.data, ip.size);
    ++count;
}

void Rmnet::Ring::pop() {
    head = (head + 1) % depth;
    --count;
}

void Rmnet::Ring::remove(uint8_t mux, Family family) {
    unsigned kept = 0;
    for (unsigned i = 0; i < count; ++i) {
        const Packet &p = packets[(head + i) % depth];
        if (p.mux == mux && p.family == family)
            continue;
        if (kept != i)
            packets[(head + kept) % depth] = p;
        ++kept;
    }
    count = kept;
}

void Rmnet::setBearer(uint8_t mux, Family family, bool active) {
    const uint8_t bit = familyBit(family);
    if (!mux || !bit)
        return;
    if (active) {
        active_[mux] |= bit;
    } else {
        active_[mux] &= ~bit;
        tx_.remove(mux, family);
        rx_.remove(mux, family);
    }
}

void Rmnet::reset() {
    __builtin_memset(active_, 0, sizeof(active_));
    tx_.head = tx_.count = rx_.head = rx_.count = 0;
}

Status Rmnet::enqueue(uint8_t mux, Bytes ip) {
    Family family{};
    if (!mux || !ipFamily(ip, family))
        return Status::Invalid;
    if (!(active_[mux] & familyBit(family)))
        return Status::Unavailable;
    if (tx_.count == depth)
        return Status::Busy;
    tx_.push(mux, family, ip);
    return Status::Ok;
}

size_t Rmnet::aggregate(Buffer output, unsigned &packets) const {
    packets = 0;
    if (!output.data)
        return 0;
    const size_t room = output.size < maxAggregate ? output.size : maxAggregate;
    size_t at = 0;
    while (packets < tx_.count) {
        const Packet &packet = tx_.packets[(tx_.head + packets) % depth];
        const size_t padded = (packet.size + 3) & ~size_t(3);
        if (4 + padded > room - at)
            break;
        output.data[at] = padded - packet.size;
        output.data[at + 1] = packet.mux;
        output.data[at + 2] = padded >> 8;
        output.data[at + 3] = padded;
        __builtin_memcpy(output.data + at + 4, packet.data, packet.size);
        __builtin_memset(output.data + at + 4 + packet.size, 0, padded - packet.size);
        at += 4 + padded;
        ++packets;
    }
    return at;
}

void Rmnet::sent(unsigned packets) {
    while (packets && tx_.count) {
        tx_.pop();
        --packets;
    }
}

Status Rmnet::receive(Bytes aggregate) {
    if (!aggregate.data || !aggregate.size || aggregate.size > maxAggregate)
        return Status::Invalid;
    struct Entry { Bytes ip; uint8_t mux; Family family; };
    Entry entries[depth];
    unsigned count = 0, datagrams = 0;
    for (size_t at = 0; at < aggregate.size;) {
        if (aggregate.size - at < 4 || ++datagrams > 32)
            return Status::Protocol;
        const uint8_t *p = aggregate.data + at;
        const unsigned padding = p[0] & 0x3f;
        const size_t size = (unsigned(p[2]) << 8) | p[3];
        if ((p[0] & 0xc0) || !p[1] || padding > 3 || size <= padding ||
            size > aggregate.size - at - 4)
            return Status::Protocol;
        const Bytes ip{p + 4, size - padding};
        Family family{};
        if (!ipFamily(ip, family))
            return Status::Protocol;
        if (active_[p[1]] & familyBit(family)) {
            if (count == depth - rx_.count)
                return Status::Busy;
            entries[count++] = {ip, p[1], family};
        }
        at += 4 + size;
    }
    for (unsigned i = 0; i < count; ++i)
        rx_.push(entries[i].mux, entries[i].family, entries[i].ip);
    return Status::Ok;
}

Status Rmnet::dequeue(Packet &packet) {
    if (!rx_.count)
        return Status::Busy;
    const Packet &front = rx_.packets[rx_.head];
    packet.mux = front.mux;
    packet.family = front.family;
    packet.size = front.size;
    __builtin_memcpy(packet.data, front.data, front.size);
    rx_.pop();
    return Status::Ok;
}

Transport::Transport(TransportOps ops, uint32_t localNode)
    : ops_(ops), localNode_(localNode),
      state_(ops.present && ops.pilBoot && ops.pilShutdown && ops.requestStop &&
                     ops.glinkSend && ops.nowMs && localNode && localNode < controlPort
                 ? State::Off : State::Absent) {}

void Transport::transition(State state) {
    state_ = state;
    if (ops_.stateChanged)
        ops_.stateChanged(ops_.context, state, generation_);
}

void Transport::clearLinks() {
    helloSent_ = false;
    __builtin_memset(channels_, 0, sizeof(channels_));
    __builtin_memset(servers_, 0, sizeof(servers_));
    rmnet_.reset();
    if (pending_) {
        pending_->done = true;
        pending_->result = Status::Unavailable;
    }
}

Status Transport::start() {
    if (state_ == State::Absent)
        return Status::Unavailable;
    if (state_ != State::Off || pending_)
        return Status::Busy;
    if (++generation_ == 0)
        ++generation_;
    deadline_ = after(ops_.nowMs(ops_.context), 5000);
    needsShutdown_ = true;
    transition(State::Booting);
    const Status status = ops_.pilBoot(ops_.context, dodgeModem, generation_);
    if (status != Status::Ok)
        crash(generation_);
    return status;
}

Status Transport::ready(uint32_t generation) {
    if (generation != generation_ || state_ != State::Booting)
        return Status::Unavailable;
    transition(State::Online);
    return Status::Ok;
}

Status Transport::stop() {
    if (state_ == State::Absent)
        return Status::Unavailable;
    if (state_ == State::Off)
        return Status::Ok;
    if (state_ != State::Online)
        return Status::Busy;
    clearLinks();
    deadline_ = after(ops_.nowMs(ops_.context), 1000);
    transition(State::Stopping);
    const Status status = ops_.requestStop(ops_.context, generation_);
    if (status != Status::Ok)
        crash(generation_);
    return status;
}

Status Transport::stopped(uint32_t generation) {
    if (generation != generation_ || state_ != State::Stopping)
        return Status::Unavailable;
    const Status status = ops_.pilShutdown(ops_.context, generation_);
    if (status == Status::Ok) {
        needsShutdown_ = false;
        transition(State::Off);
    } else {
        transition(State::Crashed);
    }
    return status;
}

Status Transport::crash(uint32_t generation) {
    if (generation != generation_ ||
        (state_ != State::Online && state_ != State::Booting && state_ != State::Stopping))
        return Status::Unavailable;
    clearLinks();
    transition(State::Crashed);
    return Status::Ok;
}

Status Transport::tick() {
    if ((state_ == State::Booting || state_ == State::Stopping) &&
        ops_.nowMs(ops_.context) >= deadline_) {
        crash(generation_);
        return Status::Timeout;
    }
    return state_ == State::Absent ? Status::Unavailable : Status::Ok;
}

Status Transport::restart() {
    if (state_ == State::Absent)
        return Status::Unavailable;
    if (state_ != State::Crashed || pending_)
        return Status::Busy;
    if (needsShutdown_) {
        const Status status = ops_.pilShutdown(ops_.context, generation_);
        if (status != Status::Ok)
            return status;
        needsShutdown_ = false;
    }
    transition(State::Off);
    return start();
}

Status Transport::openChannel(uint32_t generation, const char *name, uint16_t id) {
    if (generation != generation_ || state_ != State::Online)
        return Status::Unavailable;
    if (!name || !id)
        return Status::Invalid;
    for (unsigned i = 0; i < static_cast<unsigned>(Channel::Count); ++i) {
        if (channels_[i] == id)
            return equal(name, channelNames[i]) ? Status::Ok : Status::Busy;
    }
    for (unsigned i = 0; i < static_cast<unsigned>(Channel::Count); ++i) {
        if (equal(name, channelNames[i])) {
            if (channels_[i])
                return Status::Busy;
            channels_[i] = id;
            return Status::Ok;
        }
    }
    return Status::Invalid;
}

Status Transport::closeChannel(uint32_t generation, uint16_t id) {
    if (generation != generation_ || state_ != State::Online)
        return Status::Unavailable;
    if (!id)
        return Status::Invalid;
    for (unsigned i = 0; i < static_cast<unsigned>(Channel::Count); ++i) {
        if (channels_[i] != id)
            continue;
        channels_[i] = 0;
        if (i == static_cast<unsigned>(Channel::Qrtr)) {
            helloSent_ = false;
            __builtin_memset(servers_, 0, sizeof(servers_));
            rmnet_.reset();
            if (pending_) {
                pending_->done = true;
                pending_->result = Status::Unavailable;
            }
        }
        return Status::Ok;
    }
    return Status::Invalid;
}

Status Transport::sendChannel(Channel channel, Bytes payload) {
    const unsigned index = static_cast<unsigned>(channel);
    if (index >= static_cast<unsigned>(Channel::Count) || !payload.data || !payload.size)
        return Status::Invalid;
    if (state_ != State::Online || !channels_[index])
        return Status::Unavailable;
    return ops_.glinkSend(ops_.context, channels_[index], payload);
}

Status Transport::receiveChannel(uint32_t generation, uint16_t id, Bytes payload) {
    if (generation != generation_ || state_ != State::Online)
        return Status::Unavailable;
    if (!id || !payload.data || !payload.size)
        return Status::Invalid;
    for (unsigned i = 0; i < static_cast<unsigned>(Channel::Count); ++i) {
        if (channels_[i] != id)
            continue;
        const auto channel = static_cast<Channel>(i);
        if (channel == Channel::Qrtr)
            return receiveQrtr(payload);
        if (ops_.glinkData)
            ops_.glinkData(ops_.context, channel, payload);
        return Status::Ok;
    }
    return Status::Invalid;
}

Status Transport::sendQrtr(uint32_t type, uint32_t port, Address destination, Bytes payload) {
    if (payload.size > maxQrtrPayload)
        return Status::Invalid;
    uint8_t frame[32 + maxQrtrPayload];
    const uint32_t header[]{1, type, localNode_, port, 0, uint32_t(payload.size),
                            destination.node, destination.port};
    for (unsigned i = 0; i < 8; ++i)
        put32(frame + 4 * i, header[i]);
    __builtin_memcpy(frame + 32, payload.data, payload.size);
    const size_t padded = (payload.size + 3) & ~size_t(3);
    __builtin_memset(frame + 32 + payload.size, 0, padded - payload.size);
    return sendChannel(Channel::Qrtr, {frame, 32 + padded});
}

Status Transport::discover() {
    uint8_t payload[20]{};
    put32(payload, hello);
    const Status status = sendQrtr(hello, controlPort, {broadcast, controlPort},
                                   {payload, sizeof(payload)});
    helloSent_ = status == Status::Ok;
    return status;
}

Status Transport::releaseClient(uint8_t service, uint32_t port) {
    Address peer{};
    if (!port || port >= controlPort)
        return Status::Invalid;
    if (!server(service, peer))
        return Status::Unavailable;
    uint8_t payload[20]{};
    put32(payload, delClient);
    put32(payload + 4, localNode_);
    put32(payload + 8, port);
    return sendQrtr(delClient, controlPort, {peer.node, controlPort}, {payload, sizeof(payload)});
}

const Transport::Server *Transport::lookup(uint32_t service) const {
    if (!service || state_ != State::Online)
        return nullptr;
    const Server *best = nullptr;
    for (const auto &entry : servers_) {
        if (entry.service == service && (!best || (entry.instance >> 8) < (best->instance >> 8)))
            best = &entry;
    }
    return best;
}

bool Transport::server(uint32_t service, Address &address) const {
    const Server *best = lookup(service);
    if (!best)
        return false;
    address = best->address;
    return true;
}

uint32_t Transport::serverRevision(uint32_t service) const {
    const Server *best = lookup(service);
    return best ? best->revision : 0;
}

Status Transport::control(uint32_t type, Address source, Bytes payload) {
    if (source.port != controlPort || payload.size < 4 || le32(payload.data) != type)
        return Status::Protocol;
    if (type == resumeTx && payload.size == 20)
        return Status::Ok;
    if (type == hello)
        return helloSent_ ? Status::Ok : discover();
    if (type == bye) {
        const uint32_t wds = serverRevision(1);
        for (auto &entry : servers_)
            if (entry.address.node == source.node)
                entry = {};
        if (wds != serverRevision(1))
            rmnet_.reset();
        if (pending_ && pending_->peer.node == source.node) {
            pending_->result = Status::Unavailable;
            pending_->done = true;
        }
        return Status::Ok;
    }
    if ((type != newServer && type != delServer) || payload.size != 20)
        return Status::Protocol;
    Server advertised{le32(payload.data + 4), le32(payload.data + 8),
                      {le32(payload.data + 12), le32(payload.data + 16)}, 0};
    if (!advertised.service) // Empty NEW_SERVER terminates a lookup.
        return type == newServer && !advertised.address.node && !advertised.address.port
                   ? Status::Ok : Status::Protocol;
    if (!advertised.address.node || advertised.address.node == localNode_ ||
        advertised.address.node >= controlPort || !advertised.address.port ||
        advertised.address.port >= controlPort)
        return Status::Protocol;
    const uint32_t wds = serverRevision(1);
    Server *free = nullptr;
    for (auto &entry : servers_) {
        if (!entry.service && !free)
            free = &entry;
        if (entry.service == advertised.service && entry.instance == advertised.instance &&
            same(entry.address, advertised.address)) {
            if (type == delServer) {
                entry = {};
                if (wds != serverRevision(1))
                    rmnet_.reset();
                if (pending_ && same(pending_->peer, advertised.address)) {
                    pending_->result = Status::Unavailable;
                    pending_->done = true;
                }
            }
            return Status::Ok;
        }
    }
    if (type == delServer)
        return Status::Ok;
    if (!free)
        return Status::Busy;
    if (++serverRevision_ == 0)
        ++serverRevision_;
    advertised.revision = serverRevision_;
    *free = advertised;
    if (wds && wds != serverRevision(1))
        rmnet_.reset();
    return Status::Ok;
}

Status Transport::receiveQrtr(Bytes frame) {
    const uint8_t *p = frame.data;
    Address src{}, dst{};
    uint32_t type, confirm, size;
    size_t prefix;
    if (frame.size >= 32 && le32(p) == 1) {
        prefix = 32;
        type = le32(p + 4);
        src = {le32(p + 8), le32(p + 12)};
        confirm = le32(p + 16);
        size = le32(p + 20);
        dst = {le32(p + 24), le32(p + 28)};
    } else if (frame.size >= 16 && p[0] == 3 && !(p[2] & ~1)) {
        prefix = 16 + p[3];
        type = p[1];
        confirm = p[2] & 1;
        size = le32(p + 4);
        src = {le16(p + 8), le16(p + 10)};
        dst = {le16(p + 12), le16(p + 14)};
        if (src.port >= 0xfffe) src.port = controlPort;
        if (dst.port >= 0xfffe) dst.port = controlPort;
        if (dst.node == 0xffff) dst.node = broadcast;
    } else {
        return Status::Protocol;
    }
    if (src.port == 0xffff) src.port = controlPort;
    if (dst.port == 0xffff) dst.port = controlPort;
    if (!src.node || src.node == localNode_ || src.node >= controlPort || confirm > 1 ||
        !size || size > maxQrtrPayload || frame.size != prefix + ((size + 3) & ~3u))
        return Status::Protocol;
    const Bytes payload{p + prefix, size};
    if (dst.port == controlPort)
        return (dst.node == localNode_ || dst.node == broadcast) && !confirm
                   ? control(type, src, payload) : Status::Protocol;
    if (type == resumeTx && dst.node == localNode_ && size == 20 && le32(payload.data) == type)
        return Status::Ok;
    if (type != data || dst.node != localNode_ || !dst.port || dst.port >= controlPort ||
        !src.port || src.port >= controlPort || size < 7)
        return Status::Protocol;
    if (confirm) {
        uint8_t resume[20]{};
        put32(resume, resumeTx);
        put32(resume + 4, dst.node);
        put32(resume + 8, dst.port);
        const Status status = sendQrtr(resumeTx, dst.port, src,
                                       {resume, sizeof(resume)});
        if (status != Status::Ok)
            return status;
    }
    p = payload.data;
    if (size != 7u + le16(p + 5))
        return Status::Protocol;
    if (p[0] == 2 && pending_ && !pending_->done && same(src, pending_->peer) &&
        dst.port == pending_->port && le16(p + 1) == pending_->transaction &&
        le16(p + 3) == pending_->message) {
        pending_->result = size <= pending_->buffer.size ? Status::Ok : Status::Invalid;
        if (pending_->result == Status::Ok) {
            __builtin_memcpy(pending_->buffer.data, p, size);
            pending_->used = size;
        }
        pending_->done = true;
    } else if (p[0] == 4 && ops_.qmiIndication) {
        bool known = false;
        for (const auto &entry : servers_)
            known |= entry.service && same(entry.address, src);
        if (known)
            ops_.qmiIndication(ops_.context, src, dst.port, payload);
    }
    return Status::Ok;
}

Status Transport::request(uint8_t service, uint32_t port, Bytes bytes, Buffer reply, size_t &used) {
    used = 0;
    if (!bytes.data || bytes.size < 7 || bytes.size > maxQrtrPayload || bytes.data[0] ||
        !le16(bytes.data + 1) || bytes.size != 7u + le16(bytes.data + 5) ||
        !reply.data || !reply.size || !port || port >= controlPort)
        return Status::Invalid;
    if (pending_)
        return Status::Busy;
    Address address{};
    if (!ops_.wait || !server(service, address))
        return Status::Unavailable;
    Pending pending{address, port, le16(bytes.data + 1), le16(bytes.data + 3), reply, 0,
                    Status::Timeout, false};
    pending_ = &pending;
    Status status = sendQrtr(data, port, address, bytes);
    const uint64_t deadline = after(ops_.nowMs(ops_.context), 3000);
    for (unsigned events = 0; status == Status::Ok && !pending.done &&
                              ops_.nowMs(ops_.context) < deadline && events < 8192; ++events)
        status = ops_.wait(ops_.context, deadline);
    pending_ = nullptr;
    if (status == Status::Ok || (status == Status::Timeout && pending.done))
        status = pending.result;
    if (status == Status::Ok)
        used = pending.used;
    return status;
}

Status Transport::flushIpa(Buffer scratch) {
    if (state_ != State::Online || !ops_.ipaSend)
        return Status::Unavailable;
    if (!scratch.data || scratch.size < 4 + Rmnet::maxPacket)
        return Status::Invalid;
    unsigned packets = 0;
    const size_t size = rmnet_.aggregate(scratch, packets);
    if (!size)
        return Status::Ok;
    const Status status = ops_.ipaSend(ops_.context, {scratch.data, size});
    if (status == Status::Ok)
        rmnet_.sent(packets);
    return status;
}

Status Transport::receiveIpa(uint32_t generation, Bytes aggregate) {
    return generation == generation_ && state_ == State::Online
               ? rmnet_.receive(aggregate) : Status::Unavailable;
}

} // namespace dodge::modem
