// SPDX-License-Identifier: BSD-2-Clause-Patent
// Gen2 wire layout and VPU35 boot/drain sequencing follow QcomIris and EldenIris.
#include "DodgeIrisHfi27.h"

// Placement construction of trivial wire objects in caller-owned DMA memory.
enum class IrisPlacement {};
inline void *operator new(size_t, void *p, IrisPlacement) noexcept { return p; }
inline void *operator new[](size_t, void *p, IrisPlacement) noexcept { return p; }

namespace dodge::iris27 {
namespace {
constexpr uint64_t BootMs = 1000, ControlMs = 500, DrainMs = 500;
constexpr uint32_t BothPorts = (1 << uint32_t(Port::Bitstream)) | (1 << uint32_t(Port::Raw));
constexpr uint32_t U32 = 1, Structure = 5, Q16 = 8, Enum = 9, Packed = 10, Array = 11;
constexpr uint32_t NoOutput = 0x0300016a;

bool packetSize(uint32_t bytes) { return bytes >= 4 && bytes <= PacketBytes && bytes % 4 == 0; }
uint32_t used(uint32_t read, uint32_t write, uint32_t words) {
    return write >= read ? write - read : words - read + write;
}
uint64_t deadline(uint64_t now, uint64_t interval) {
    return now <= UINT64_MAX - interval ? now + interval : UINT64_MAX;
}
void notify(Client client, Event event, Result result = Result::Ok) {
    if (client.event) client.event(client.context, event, result);
}
uint32_t wireCodec(const Parameters &p) {
    if (p.codec == Codec::AV1) return 7;
    return (p.codec == Codec::HEVC ? 3u : 1u) + uint32_t(p.direction == Direction::Encode);
}
uint32_t wireFormat(Format format) {
    switch (format) {
    case Format::NV12: return 1;
    case Format::NV12Ubwc: return 2;
    case Format::P010: return 3;
    case Format::P010Ubwc: return 4; // Qualcomm's packed TP10, not linear P010 samples.
    }
    return 0;
}
bool iovaRange(uint64_t address, uint32_t bytes) {
    return address >= regs::IovaFirst && address < regs::IovaEnd &&
           bytes != 0 && bytes <= regs::IovaEnd - address;
}
}

bool validate(const Parameters &p) {
    if (p.direction != Direction::Decode && p.direction != Direction::Encode) return false;
    if (p.codec != Codec::H264 && p.codec != Codec::HEVC && p.codec != Codec::AV1) return false;
    if (!wireFormat(p.format) || p.width < 64 || p.height < 64 ||
        p.width > 4096 || p.height > 4096 || ((p.width | p.height) & 1u) ||
        uint64_t(p.width) * p.height > 4096u * 2304u ||
        !p.framesPerSecond || p.framesPerSecond > 120) return false;
    const bool tenBit = p.format == Format::P010 || p.format == Format::P010Ubwc;
    if (p.codec == Codec::H264 && tenBit) return false;
    if (p.direction == Direction::Decode) return p.bitrate == 0;
    return p.codec != Codec::AV1 && !tenBit && p.bitrate >= 16000 && p.bitrate <= 120000000;
}

void Ring::bind(QueueHeader &header, uint32_t *data, uint32_t words, MemoryOrder order,
                bool requestInterrupt) {
    header_ = &header;
    data_ = data;
    words_ = words;
    order_ = order;
    requestInterrupt_ = requestInterrupt;
}

Result Ring::put(const uint32_t *data, uint32_t bytes) {
    if (!data_ || !data || !packetSize(bytes) || data[0] != bytes || !order_.barrier)
        return Result::Invalid;
    const auto read = __atomic_load_n(&header_->read, __ATOMIC_ACQUIRE);
    const auto write = __atomic_load_n(&header_->write, __ATOMIC_RELAXED);
    if (read >= words_ || write >= words_) return Result::Protocol;
    const uint32_t count = bytes / 4;
    if (count >= words_) return Result::Invalid;
    if (count >= words_ - used(read, write, words_)) {
        __atomic_store_n(&header_->txRequest, 1, __ATOMIC_RELEASE);
        order_.barrier(order_.context);
        const auto updated = __atomic_load_n(&header_->read, __ATOMIC_ACQUIRE);
        if (updated >= words_) return Result::Protocol;
        if (count >= words_ - used(updated, write, words_)) return Result::Busy;
    }
    __atomic_store_n(&header_->txRequest, 0, __ATOMIC_RELAXED);
    const uint32_t tail = count < words_ - write ? count : words_ - write;
    __builtin_memcpy(data_ + write, data, tail * sizeof(*data));
    if (tail != count) __builtin_memcpy(data_, data + tail, (count - tail) * sizeof(*data));
    order_.barrier(order_.context);
    __atomic_store_n(&header_->write, (write + count) % words_, __ATOMIC_RELEASE);
    return Result::Ok;
}

Result Ring::get(uint32_t *data, uint32_t capacity, uint32_t &bytes) {
    bytes = 0;
    if (!data_ || !data || capacity < 4 || !order_.barrier) return Result::Invalid;
    const auto read = __atomic_load_n(&header_->read, __ATOMIC_RELAXED);
    auto write = __atomic_load_n(&header_->write, __ATOMIC_ACQUIRE);
    if (read == write && requestInterrupt_) {
        __atomic_store_n(&header_->rxRequest, 1, __ATOMIC_RELEASE);
        order_.barrier(order_.context);
        write = __atomic_load_n(&header_->write, __ATOMIC_ACQUIRE);
    }
    if (read >= words_ || write >= words_) return Result::Protocol;
    if (read == write) return Result::Empty;
    __atomic_store_n(&header_->rxRequest, 0, __ATOMIC_RELAXED);
    order_.barrier(order_.context);
    const uint32_t size = data_[read];
    if (!packetSize(size) || size / 4 > used(read, write, words_)) return Result::Protocol;
    if (size > capacity) return Result::Invalid;
    const uint32_t count = size / 4;
    const uint32_t tail = count < words_ - read ? count : words_ - read;
    __builtin_memcpy(data, data_ + read, tail * sizeof(*data));
    if (tail != count) __builtin_memcpy(data + tail, data_, (count - tail) * sizeof(*data));
    order_.barrier(order_.context);
    __atomic_store_n(&header_->read, (read + size / 4) % words_, __ATOMIC_RELEASE);
    bytes = size;
    return Result::Ok;
}

bool Ring::kickReader() const { return __atomic_load_n(&header_->rxRequest, __ATOMIC_ACQUIRE); }
bool Ring::kickWriter() const { return __atomic_load_n(&header_->txRequest, __ATOMIC_ACQUIRE); }

Result Hfi::boot(void *shared, uint32_t bytes, uint32_t iova, uint64_t nowMs) {
    if (device_ != Device::Off) return Result::State;
    if (!shared || uintptr_t(shared) % alignof(QueueTable) || bytes < SharedBytes ||
        iova % RegionBytes || !iovaRange(iova, RegionBytes) || !ops_.powerOn || !ops_.powerOff ||
        !ops_.bootPil || !ops_.shutdownPil || !ops_.read || !ops_.write || !ops_.barrier)
        return Result::Invalid;
    device_ = Device::Booting;
    powered_ = true;
    if (!ops_.powerOn(ops_.context)) {
        fault(Result::Hardware);
        return Result::Hardware;
    }
    auto *table = new (shared, IrisPlacement{}) QueueTable{};
    table->size = sizeof(*table);
    table->queueOffset = offsetof(QueueTable, queues);
    table->queueSize = sizeof(QueueHeader);
    table->count = table->active = 3;
    __builtin_memcpy(table->name, "iris-hfi-queues", sizeof("iris-hfi-queues"));
    auto *base = static_cast<uint8_t *>(shared);
    __builtin_memset(base + FailureOffset, 0, regs::PageBytes);
    new (base + FailureOffset, IrisPlacement{}) uint32_t(regs::PageBytes);
    for (uint32_t i = 0; i < 3; ++i) {
        const uint32_t offset = sizeof(*table) + i * RingBytes;
        auto &q = table->queues[i];
        q.status = 1;
        q.address = iova + offset;
        q.type = (0x0101u << 16) | i;
        q.words = RingBytes / 4;
        q.rxWatermark = q.txWatermark = 1;
        q.rxRequest = i != 2;
        auto *ring = new (base + offset, IrisPlacement{}) uint32_t[RingBytes / 4];
        rings_[i].bind(q, ring, q.words, {ops_.context, ops_.barrier}, i != 2);
    }
    ops_.barrier(ops_.context);
    pil_ = true;
    if (!ops_.bootPil(ops_.context, regs::PasId, regs::Firmware, regs::FirmwareMemory)) {
        fault(Result::Hardware);
        return Result::Hardware;
    }
    ops_.write(ops_.context, regs::RegionAddress, iova);
    ops_.write(ops_.context, regs::RegionSize, RegionBytes);
    ops_.write(ops_.context, regs::QueueTableAddress, iova);
    ops_.write(ops_.context, regs::QueueTableInfo, 1);
    ops_.write(ops_.context, regs::FailureAddress, (iova + FailureOffset) | 1u);
    ops_.write(ops_.context, regs::FirmwareSpare, 1);
    const uint32_t mask = ops_.read(ops_.context, regs::InterruptMask);
    ops_.write(ops_.context, regs::InterruptMask, mask & ~(regs::MessageInterrupt | regs::WatchdogInterrupt));
    ops_.write(ops_.context, regs::SoftInterruptEnable, 1);
    ops_.barrier(ops_.context);
    ops_.write(ops_.context, regs::ControlInit, 1);
    ops_.write(ops_.context, regs::FirmwareBootNotify, 1);
    bootDeadline_ = deadline(nowMs, BootMs);
    initSent_ = false;
    return Result::Pending;
}

Result Hfi::reset() {
    if (device_ == Device::Off) return Result::Ok;
    const bool shutDown = !pil_ || ops_.shutdownPil(ops_.context, regs::PasId);
    pil_ = !shutDown;
    const bool off = !powered_ || ops_.powerOff(ops_.context);
    powered_ = !off;
    if (!off || !shutDown) {
        device_ = Device::Fault;
        return Result::Hardware;
    }
    device_ = Device::Off;
    for (auto &session : sessions_) {
        const auto client = session.client;
        const bool active = session.id != 0;
        session = {};
        if (active) notify(client, Event::Reset, Result::Hardware);
    }
    return Result::Ok;
}

void Hfi::fault(Result result) {
    if (device_ == Device::Off || device_ == Device::Fault) return;
    device_ = Device::Fault;
    for (auto &session : sessions_) {
        if (session.id) notify(session.client, Event::Fault, result);
    }
}

Result Hfi::send(uint32_t session, const Field *fields, uint32_t count) {
    Header header{sizeof(Header), session, ++sequence_, {}, count};
    for (uint32_t i = 0; i < count; ++i) {
        const auto &field = fields[i];
        const uint32_t size = sizeof(Packet) + field.bytes;
        if (size > PacketBytes - header.size || size % 4) return Result::Invalid;
        const Packet pkt{size, field.type, field.flags, field.payload, field.port, ++sequence_, {}};
        auto *dst = reinterpret_cast<uint8_t *>(tx_) + header.size;
        __builtin_memcpy(dst, &pkt, sizeof(pkt));
        if (field.bytes) __builtin_memcpy(dst + sizeof(pkt), field.data, field.bytes);
        header.size += size;
    }
    __builtin_memcpy(tx_, &header, sizeof(header));
    const auto result = rings_[0].put(tx_, header.size);
    if (result == Result::Ok) {
        ops_.barrier(ops_.context);
        ops_.write(ops_.context, regs::Doorbell, 1);
    } else if (result == Result::Protocol) {
        fault(result);
    }
    return result;
}

Result Hfi::command(uint32_t session, Command type, Port port, const uint32_t *value) {
    const uint32_t flags = HostResponse | (type == Command::Resume ? 0 : 4);
    const Field field{uint32_t(type), flags, value ? U32 : 0, uint32_t(port), value, value ? 4u : 0u};
    return send(session, &field, 1);
}

Hfi::Session *Hfi::find(uint32_t id) {
    if (id) for (auto &session : sessions_) if (session.id == id) return &session;
    return nullptr;
}

SessionState Hfi::state(uint32_t id) const {
    if (id) for (const auto &session : sessions_) if (session.id == id) return session.state;
    return SessionState::Closed;
}

Result Hfi::open(Client client, uint32_t &id, uint64_t nowMs) {
    id = 0;
    if (!ready()) return Result::State;
    for (auto &session : sessions_) {
        if (session.id) continue;
        uint32_t next;
        do { next = ++sessionSequence_; } while (!next || find(next));
        const auto result = command(0, Command::Open, Port::None, &next);
        if (result != Result::Ok) return result;
        session = {client, next, SessionState::Opening, {}, 0, deadline(nowMs, ControlMs), 0, 0, false, false, false, false};
        id = next;
        return Result::Pending;
    }
    return Result::Busy;
}

Result Hfi::configure(uint32_t id, const Parameters &p, const uint32_t (&geometry)[4]) {
    if (!ready()) return Result::State;
    auto *session = find(id);
    if (!session || (session->state != SessionState::Open && session->state != SessionState::Configured))
        return Result::State;
    const bool compressed = p.format == Format::NV12Ubwc || p.format == Format::P010Ubwc;
    const uint32_t stride = geometry[0] >> 16, scanlines = geometry[0] & 0xffff;
    if (!validate(p) || stride < p.width || stride > 16384 || scanlines < p.height ||
        scanlines > 8192 || stride % 128 || scanlines % (p.format == Format::P010Ubwc ? 16 : 32) ||
        !(geometry[1] >> 16) || !(geometry[1] & 0xffff) ||
        (compressed && (!geometry[2] || !geometry[3]))) return Result::Invalid;
    const uint32_t align = p.codec == Codec::H264 ? 16 : 32;
    const uint32_t codedWidth = (p.width + align - 1) & ~(align - 1);
    const uint32_t codedHeight = (p.height + align - 1) & ~(align - 1);
    const uint32_t codec = wireCodec(p), color = wireFormat(p.format);
    const uint32_t size = codedWidth << 16 | codedHeight, rawSize = p.width << 16 | p.height;
    const uint32_t rates = p.framesPerSecond << 16;
    const uint32_t crop[2]{0, (codedWidth - p.width) << 16 | (codedHeight - p.height)};
    const uint32_t enabled = 1, disabled = 0, stage = 2, pipes = 4, rc = 1; // CBR CFR.
    const bool decode = p.direction == Direction::Decode;
    const uint32_t subscription[2]{2, NoOutput};
    const uint32_t settings[]{1, 0x03000103, 0x03000105, 0x0300010f, 0x03000124};
    Field fields[16]{
        {0x03000100, 0, Enum, 0, &codec, 4},
        {0x03000103, 0, decode ? U32 : Packed, 1, &size, 4},
        {0x03000101, 0, Enum, 2, &color, 4},
        {0x03000105, 0, 13, 1, crop, 8},
        {0x0300010a, 0, U32, 0, &stage, 4},
        {0x0300010b, 0, U32, 0, &pipes, 4},
        {0x0300010c, 0, Q16, decode ? 1u : 2u, &rates, 4},
    };
    uint32_t count = 7;
    if (!compressed) fields[count++] = {0x03000104, 0, 13, 2, geometry, 8};
    if (decode && p.codec == Codec::AV1 && compressed)
        fields[count++] = {0x03000190, 0, Array, 2, geometry, 16};
    if (decode) {
        fields[count++] = {0x03000184, 0, U32, 2, &enabled, 4};
        fields[count++] = {uint32_t(Command::Subscribe), 0, Array, 1, subscription, sizeof(subscription)};
        fields[count++] = {uint32_t(Command::Subscribe), 0, Array, 1, settings, sizeof(settings)};
    } else {
        fields[count++] = {0x03000178, 0, Packed, 2, &rawSize, 4};
        fields[count++] = {0x0300012a, 0, Enum, 1, &rc, 4};
        fields[count++] = {0x0300012b, 0, U32, 1, &disabled, 4}; // Disable time-delta RC.
        fields[count++] = {0x03000147, 0, U32, 1, &disabled, 4}; // No B-frame delay in this encoder mode.
    }
    const auto result = send(id, fields, count);
    if (result == Result::Ok) {
        session->direction = p.direction;
        session->bitrate = p.bitrate;
        session->state = SessionState::Configured;
    }
    return result;
}

Result Hfi::ports(Session &session, Command type, SessionState next, uint64_t nowMs) {
    const Field fields[]{
        {uint32_t(type), HostResponse | 4, 0, uint32_t(Port::Bitstream), nullptr, 0},
        {uint32_t(type), HostResponse | 4, 0, uint32_t(Port::Raw), nullptr, 0},
    };
    const auto result = send(session.id, fields, 2);
    if (result != Result::Ok) return result;
    session.ackPorts = 0;
    session.state = next;
    session.deadline = deadline(nowMs, ControlMs);
    return Result::Pending;
}

Result Hfi::start(uint32_t id, uint64_t nowMs) {
    auto *session = find(id);
    if (!ready() || !session || session->state != SessionState::Configured) return Result::State;
    if (session->direction == Direction::Decode)
        return ports(*session, Command::Start, SessionState::Starting, nowMs);
    const auto result = command(id, Command::Start, Port::Raw);
    if (result != Result::Ok) return result;
    session->state = SessionState::Starting;
    session->deadline = deadline(nowMs, ControlMs);
    session->ackPorts = 0;
    session->bitstreamStartSent = false;
    return Result::Pending;
}

Result Hfi::startEncodeBitstream(Session &session) {
    // A RAW START acknowledgement precedes the rate caps. VPU35 otherwise
    // overwrites the target bitrate while initializing the encoder.
    const Field fields[]{
        {0x0300017c, 0, U32, uint32_t(Port::Raw), &session.bitrate, 4},
        {0x0300013b, 0, U32, uint32_t(Port::Raw), &session.bitrate, 4},
        {uint32_t(Command::Start), HostResponse | 4, 0, uint32_t(Port::Bitstream), nullptr, 0},
    };
    const auto result = send(session.id, fields, 3);
    if (result == Result::Ok) session.bitstreamStartSent = true;
    return result;
}

Result Hfi::queue(uint32_t id, const Buffer &buffer) {
    auto *session = find(id);
    if (!ready() || !session) return Result::State;
    const bool draining = session->state == SessionState::Draining;
    const bool internal = buffer.type >= BufferType::Dpb && buffer.type <= BufferType::Vpss;
    if (session->state != SessionState::Running && !draining &&
        !(internal && session->state == SessionState::Configured)) return Result::State;
    if (!internal && buffer.type != BufferType::Raw && buffer.type != BufferType::Bitstream)
        return Result::Invalid;
    const bool input = session->direction == Direction::Decode ? buffer.type == BufferType::Bitstream
                                                                : buffer.type == BufferType::Raw;
    if (draining && input) return Result::State;
    if (buffer.address % regs::PageBytes) return Result::Invalid;
    if (!iovaRange(buffer.address, buffer.capacity) || buffer.addressOffset > buffer.capacity ||
        buffer.dataOffset > buffer.capacity - buffer.addressOffset ||
        buffer.bytes > buffer.capacity - buffer.addressOffset - buffer.dataOffset ||
        (input && !buffer.bytes)) return Result::Invalid;
    Buffer wire = buffer;
    wire.flags = 0x200 | (input ? buffer.flags & HostCodecConfig : 0);
    __builtin_memset(wire.reserved, 0, sizeof(wire.reserved));
    uint32_t port = uint32_t(buffer.type);
    if (internal) {
        if (buffer.type == BufferType::Arp || buffer.type == BufferType::Persist) port = uint32_t(Port::None);
        else if (buffer.type == BufferType::Dpb && session->direction == Direction::Decode) port = uint32_t(Port::Raw);
        else port = uint32_t(Port::Bitstream);
    }
    const Field field{uint32_t(Command::Buffer), input || !internal ? HostResponse : 0, Structure, port,
                      &wire, sizeof(wire)};
    const bool frame = input && !(wire.flags & HostCodecConfig);
    if (frame && session->outstandingFrames == UINT32_MAX) return Result::Busy;
    const auto result = send(id, &field, 1);
    if (result == Result::Ok && frame) ++session->outstandingFrames;
    return result;
}

Result Hfi::drain(uint32_t id, uint64_t nowMs) {
    auto *session = find(id);
    if (!ready() || !session || session->state != SessionState::Running) return Result::State;
    // H.264 and HEVC firmware can stall on DRAIN after every input already emitted a frame.
    if (!session->outstandingFrames && !session->settingsChange) return Result::Ok;
    if (session->settingsChange || session->direction == Direction::Encode) return Result::Busy;
    const auto result = command(id, Command::Drain, Port::Bitstream);
    if (result != Result::Ok) return result;
    session->drainLast = false;
    session->drainAck = false;
    session->state = SessionState::Draining;
    session->deadline = deadline(nowMs, DrainMs);
    return Result::Pending;
}

void Hfi::finishDrain(Session &session) {
    // VPU35 may omit LAST if the last reordered frame raced DRAIN. An
    // acknowledged drain with every submitted frame accounted for is sufficient.
    if (!session.drainLast && !(session.drainAck && session.outstandingFrames == 0)) return;
    const uint32_t reason = uint32_t(Command::Drain);
    if (command(session.id, Command::Resume, Port::Bitstream, &reason) != Result::Ok) return;
    session.deadline = 0;
    session.outstandingFrames = 0;
    session.state = SessionState::Running;
    // Spare firmware-owned output buffers are returned by later BUFFER/STOP or reset.
    // Never wait for their return or invoke a surface allocator before reporting drain.
    notify(session.client, Event::Drained);
}

Result Hfi::resumeSettings(uint32_t id) {
    auto *session = find(id);
    if (!ready() || !session || !session->settingsChange) return Result::State;
    const uint32_t reason = uint32_t(Command::SettingsChange);
    const auto result = command(id, Command::Resume, Port::Bitstream, &reason);
    if (result == Result::Ok) {
        session->settingsChange = false;
        if (session->state != SessionState::Draining) session->deadline = 0;
    }
    return result;
}

Result Hfi::stop(uint32_t id, uint64_t nowMs) {
    auto *session = find(id);
    if (!ready() || !session || session->state != SessionState::Running) return Result::State;
    return ports(*session, Command::Stop, SessionState::Stopping, nowMs);
}

Result Hfi::close(uint32_t id, uint64_t nowMs) {
    auto *session = find(id);
    if (!ready() || !session || (session->state != SessionState::Open &&
        session->state != SessionState::Configured)) return Result::State;
    const auto result = command(id, Command::Close);
    if (result != Result::Ok) return result;
    session->state = SessionState::Closing;
    session->deadline = deadline(nowMs, ControlMs);
    return Result::Pending;
}

Result Hfi::packet(Session *session, const Packet &pkt, const uint32_t *payload, uint64_t nowMs) {
    if ((pkt.flags & 8) || (pkt.type > 0x05000000 && pkt.type < 0x05ffffff))
        return Result::Hardware;
    if ((pkt.flags & 4) || (pkt.type > 0x04000000 && pkt.type < 0x04ffffff))
        return Result::Protocol;
    if (!session) {
        if (pkt.type == uint32_t(Command::Init) && device_ == Device::Booting && initSent_) {
            if (!(pkt.flags & FirmwareSuccess)) return Result::Hardware;
            device_ = Device::Ready;
        }
        return Result::Ok;
    }
    const auto type = static_cast<Command>(pkt.type);
    const auto port = static_cast<Port>(pkt.port);
    switch (type) {
    case Command::Open:
        if (session->state != SessionState::Opening) return Result::Protocol;
        if (!(pkt.flags & FirmwareSuccess)) return Result::Hardware;
        session->state = SessionState::Open;
        session->deadline = 0;
        notify(session->client, Event::Opened);
        break;
    case Command::Start:
    case Command::Stop: {
        const bool start = type == Command::Start;
        if (session->state != (start ? SessionState::Starting : SessionState::Stopping) ||
            (port != Port::Bitstream && port != Port::Raw) ||
            (start && session->direction == Direction::Encode && port == Port::Bitstream &&
             !session->bitstreamStartSent)) return Result::Protocol;
        if (!(pkt.flags & FirmwareSuccess)) return Result::Hardware;
        session->ackPorts |= 1u << pkt.port;

        break;
    }
    case Command::Close: {
        if (session->state != SessionState::Closing) return Result::Protocol;
        if (!(pkt.flags & FirmwareSuccess)) return Result::Hardware;
        const auto client = session->client;
        *session = {};
        notify(client, Event::Closed);
        break;
    }
    case Command::Buffer: {
        if (pkt.size != sizeof(pkt) + sizeof(Buffer) ||
            (port != Port::None && port != Port::Raw && port != Port::Bitstream)) return Result::Protocol;
        Buffer buffer;
        __builtin_memcpy(&buffer, payload, sizeof(buffer));
        if ((!buffer.address && buffer.bytes) || (port == Port::None && buffer.type < BufferType::Dpb))
            return Result::Protocol;
        const bool output = port == (session->direction == Direction::Decode ? Port::Raw : Port::Bitstream);
        if (output && session->state == SessionState::Draining && (buffer.flags & FirmwareLast))
            session->drainLast = true;
        if (output && buffer.bytes && session->outstandingFrames) --session->outstandingFrames;
        // A zero-length LAST marker may stand alone, without a host buffer address.
        if (session->client.buffer && (buffer.address || !(buffer.flags & FirmwareLast)) &&
            !session->client.buffer(session->client.context, port, buffer)) return Result::Protocol;
        break;
    }
    case Command::Drain:
        if (!(pkt.flags & FirmwareSuccess)) return Result::Hardware;
        if (session->state == SessionState::Draining) session->drainAck = true;
        break;
    case Command::Resume:
        if (!(pkt.flags & FirmwareSuccess)) return Result::Hardware;
        break;
    case Command::SettingsChange:
        if (!session->settingsChange) {
            session->settingsChange = true;
            if (session->state != SessionState::Draining) session->deadline = deadline(nowMs, ControlMs);
            notify(session->client, Event::SettingsChanged);
        }
        break;
    default:
        if (pkt.type == DrainLast && session->state == SessionState::Draining) session->drainLast = true;
        if (pkt.type == NoOutput && session->outstandingFrames) --session->outstandingFrames;
        break;
    }
    return Result::Ok;
}

Result Hfi::receive(uint32_t bytes, uint64_t nowMs) {
    if (bytes < sizeof(Header)) return Result::Protocol;
    Header header;
    __builtin_memcpy(&header, rx_, sizeof(header));
    if (!header.count || header.size != bytes || header.count > (bytes - sizeof(header)) / sizeof(Packet))
        return Result::Protocol;
    // Validate the whole message before delivering any effects to clients.
    for (uint32_t pass = 0; pass < 2; ++pass) {
        uint32_t offset = sizeof(Header);
        for (uint32_t i = 0; i < header.count; ++i) {
            if (bytes - offset < sizeof(Packet)) return Result::Protocol;
            Packet pkt;
            __builtin_memcpy(&pkt, rx_ + offset / 4, sizeof(pkt));
            if (pkt.size < sizeof(pkt) || pkt.size % 4 || pkt.size > bytes - offset)
                return Result::Protocol;
            const auto *payload = rx_ + (offset + sizeof(pkt)) / 4;
            if (!pass) {
                if ((pkt.flags & 8) || (pkt.type > 0x05000000 && pkt.type < 0x05ffffff))
                    return Result::Hardware;
                if ((pkt.flags & 4) || (pkt.type > 0x04000000 && pkt.type < 0x04ffffff))
                    return Result::Protocol;
                if (pkt.type == uint32_t(Command::Buffer) && (pkt.size != sizeof(pkt) + sizeof(Buffer) ||
                    pkt.port > uint32_t(Port::Raw)))
                    return Result::Protocol;
            } else {
                uint32_t id = header.session;
                if (!id && pkt.type == uint32_t(Command::Open) && pkt.size == sizeof(pkt) + 4)
                    id = *payload;
                if (auto *session = find(id)) {
                    const auto result = packet(session, pkt, payload, nowMs);
                    if (result != Result::Ok) return result;
                } else if (!id) {
                    const auto result = packet(nullptr, pkt, payload, nowMs);
                    if (result != Result::Ok) return result;
                }
            }
            offset += pkt.size;
        }
        if (offset != bytes) return Result::Protocol;
    }
    return Result::Ok;
}

void Hfi::interrupt(uint64_t nowMs) {
    if (!ready() && device_ != Device::Booting) return;
    const uint32_t status = ops_.read(ops_.context, regs::InterruptStatus);
    if (status & (regs::WatchdogInterrupt | regs::MessageInterrupt))
        ops_.write(ops_.context, regs::ClearInterrupt, 1);
    if (status & regs::WatchdogInterrupt) {
        fault(Result::Hardware);
        return;
    }
    service(nowMs);
}

void Hfi::service(uint64_t nowMs) {
    if (device_ == Device::Booting) {
        if (nowMs >= bootDeadline_) {
            fault(Result::Timeout);
            return;
        }
        const uint32_t status = ops_.read(ops_.context, regs::ControlStatus);
        if (status & regs::ControlError) {
            fault(Result::Hardware);
            return;
        }
        if (!initSent_ && status) {
            const uint32_t ubwc[]{1, 8, 32, 16, 0, 1, 1, 1};
            Field fields[8];
            fields[0] = {uint32_t(Command::Init), HostResponse | 4, U32, 0, ubwc, 4};
            for (uint32_t i = 1; i < 8; ++i) fields[i] = {0x03000002u + i, 0, U32, 0, ubwc + i, 4};
            initSent_ = send(0, fields, 8) == Result::Ok;
        }
        if (!initSent_) return;
    } else if (!ready()) {
        return;
    }

    // Bound the work done per interrupt. The periodic workloop tick also polls the rings.
    for (uint32_t queue = 1; queue <= 2; ++queue) {
        for (uint32_t i = 0; i < 64; ++i) {
            uint32_t bytes;
            const auto read = rings_[queue].get(rx_, sizeof(rx_), bytes);
            if (read == Result::Empty) break;
            const auto result = read == Result::Ok && queue == 1 ? receive(bytes, nowMs) : read;
            if (result != Result::Ok) {
                fault(result);
                return;
            }
            if (rings_[queue].kickWriter()) {
                ops_.barrier(ops_.context);
                ops_.write(ops_.context, regs::Doorbell, 1);
            }
        }
    }
    for (auto &session : sessions_) {
        if (!session.id) continue;
        if (session.state == SessionState::Starting && session.direction == Direction::Encode &&
            !session.bitstreamStartSent && (session.ackPorts & (1u << uint32_t(Port::Raw)))) {
            const auto result = startEncodeBitstream(session);
            if (result != Result::Ok && result != Result::Busy) return;
        }
        if (session.ackPorts == BothPorts) {
            if (session.state == SessionState::Starting) {
                session.state = SessionState::Running;
                session.deadline = 0;
                notify(session.client, Event::Started);
            } else if (session.state == SessionState::Stopping) {
                session.state = SessionState::Configured;
                session.deadline = 0;
                session.outstandingFrames = 0;
                session.settingsChange = false;
                notify(session.client, Event::Stopped);
            }
            session.ackPorts = 0;
        }
        if (session.state == SessionState::Draining && !session.settingsChange) finishDrain(session);
        if (!ready()) return;
        if (session.deadline && nowMs >= session.deadline) {
            fault(Result::Timeout);
            return;
        }
    }
}
}
