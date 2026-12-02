// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeAdspAudioReach27.h"

namespace dodge::audio {
namespace {

constexpr uint32_t graphOpen = 0x01001000;
constexpr uint32_t graphPrepare = 0x01001001;
constexpr uint32_t graphStart = 0x01001002;
constexpr uint32_t graphStop = 0x01001003;
constexpr uint32_t graphClose = 0x01001004;
constexpr uint32_t setConfig = 0x01001006;
constexpr uint32_t mapMemory = 0x0100100c;
constexpr uint32_t unmapMemory = 0x0100100d;
constexpr uint32_t getSpfState = 0x01001021;
constexpr uint32_t mapped = 0x02001001;
constexpr uint32_t basicResult = 0x02001005;
constexpr uint32_t spfState = 0x02001007;
constexpr uint32_t writeBuffer = 0x0400100a;
constexpr uint32_t readBuffer = 0x0400100b;
constexpr uint32_t writeDone = 0x05001004;
constexpr uint32_t readDone = 0x05001005;
constexpr unsigned headerBytes = 24;
constexpr unsigned maxPacket = 2048;
static_assert(periodFrames * captureChannels * sizeof(int32_t) <= dmaSlotBytes);

uint32_t word(const uint8_t *p)
{
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}

void put(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = uint8_t(value >> (8 * i));
}

template <size_t N>
void words(uint8_t (&bytes)[4 * N], const uint32_t (&values)[N])
{
    for (unsigned i = 0; i < N; ++i)
        put(bytes + 4 * i, values[i]);
}

Payload packet(uint8_t *out, uint32_t src, uint32_t dst, uint32_t token, uint32_t op, Payload body)
{
    const size_t size = headerBytes + body.size;
    put(out, uint32_t(size << 8) | 0x60);
    put(out + 4, 0x0302); // APPS -> ADSP
    put(out + 8, src);
    put(out + 12, dst);
    put(out + 16, token);
    put(out + 20, op);
    for (size_t i = 0; i < body.size; ++i)
        out[headerBytes + i] = body.data[i];
    return {out, size};
}

bool header(Payload reply)
{
    return reply.data && reply.size >= headerBytes && reply.size <= maxPacket &&
           word(reply.data) == ((reply.size << 8) | 0x60) &&
           word(reply.data + 4) == 0x0203;
}

bool validPayload(Payload p)
{
    return p.size <= maxPacket - headerBytes && (!p.size || p.data) && p.size % 4 == 0;
}

unsigned slotOffset(unsigned direction, unsigned slot)
{
    return (direction * dmaSlots + slot) * dmaSlotBytes;
}

int32_t pcm24(int32_t container)
{
    constexpr uint32_t sign = 1u << (sampleBits - 1);
    constexpr uint32_t mask = (sign << 1) - 1;
    const auto sample = uint32_t(container) & mask;
    return int32_t(sample ^ sign) - int32_t(sign);
}

} // namespace

DodgeAdspAudioReach27::DodgeAdspAudioReach27(AdspTransport transport, DmaRegion dma,
                                           const AudioReachTopology &topology)
    : transport_(transport), dma_(dma), topology_(topology) {}

uint32_t DodgeAdspAudioReach27::nextToken()
{
    if (!++token_)
        ++token_;
    return token_;
}

bool DodgeAdspAudioReach27::command(uint32_t opcode, Payload body, uint32_t port,
                                   uint32_t client, uint32_t *value)
{
    if (!validPayload(body))
        return false;

    const auto token = nextToken();
    uint8_t tx[maxPacket], rx[64];
    size_t size = 0;
    if (!transport_.exchange(transport_.context, packet(tx, client, port, token, opcode, body),
                             rx, sizeof(rx), size) ||
        size > sizeof(rx) || !header({rx, size}) || word(rx + 8) != port ||
        word(rx + 12) != client || word(rx + 16) != token)
        return false;

    const auto reply = word(rx + 20);
    if (value) {
        const auto expected = opcode == mapMemory ? mapped : spfState;
        if (reply != expected || size < headerBytes + 4)
            return false;
        *value = word(rx + headerBytes);
        return true;
    }
    return reply == basicResult && size >= headerBytes + 8 &&
           word(rx + headerBytes) == opcode && !word(rx + headerBytes + 4);
}

bool DodgeAdspAudioReach27::graphCommand(uint32_t opcode, uint32_t subgraph)
{
    uint8_t body[40];
    words(body, {0, 0, 0, 24, 1, 0x08001005, 8, 0, 1, subgraph});
    return command(opcode, {body, sizeof(body)});
}

bool DodgeAdspAudioReach27::powerAndOpen()
{
    if (!transport_.boot || !transport_.quiesce || !transport_.exchange || !transport_.post ||
        !transport_.sync || !dma_.cpu || uintptr_t(dma_.cpu) % alignof(int32_t) ||
        !dma_.dspAddress || dma_.dspAddress % dmaSlotBytes ||
        dma_.dspAddress > UINT64_MAX - dmaBytes || dma_.size < dmaBytes)
        return false;

    const uint32_t ids[] = {topology_.playback.device.subgraph, topology_.playback.stream.subgraph,
                            topology_.capture.device.subgraph, topology_.capture.stream.subgraph};
    for (unsigned i = 0; i < 4; ++i) {
        if (!ids[i])
            return false;
        for (unsigned j = 0; j < i; ++j)
            if (ids[i] == ids[j])
                return false;
    }

    powered_ = true;
    uint32_t ready = 0;
    if (!transport_.boot(transport_.context) ||
        !command(getSpfState, {}, 1, 3, &ready) || ready != 1)
        return false;
    const StreamDescription *streams[] = {&topology_.playback, &topology_.capture};
    for (const auto *description : streams) {
        if (!description->endpoint || !description->clientPort ||
            !description->device.open.size || !description->stream.open.size ||
            !command(graphOpen, description->device.open) ||
            !command(graphOpen, description->stream.open))
            return false;
    }

    uint8_t body[36];
    words(body, {0x00010003, 0, uint32_t(dma_.dspAddress), uint32_t(dma_.dspAddress >> 32),
                 dmaBytes, 0, 0, 0, 0});
    return command(mapMemory, {body, sizeof(body)}, 1, 3, &mapping_) && mapping_;
}

bool DodgeAdspAudioReach27::advance(GraphState target)
{
    const StreamDescription *streams[] = {&topology_.playback, &topology_.capture};
    if (state_ == GraphState::Closed && target >= GraphState::Open) {
        if (!powerAndOpen())
            return false;
        state_ = GraphState::Open;
    }
    if (state_ == GraphState::Open && target >= GraphState::Prepared) {
        for (const auto *s : streams) {
            if ((s->device.configure.size && !command(setConfig, s->device.configure)) ||
                (s->stream.configure.size && !command(setConfig, s->stream.configure)) ||
                (s->endpointConfig.size && !command(setConfig, s->endpointConfig, s->endpoint, s->clientPort)) ||
                !graphCommand(graphPrepare, s->device.subgraph) ||
                !graphCommand(graphPrepare, s->stream.subgraph))
                return false;
        }
        state_ = GraphState::Prepared;
    }
    if (state_ == GraphState::Prepared && target == GraphState::Running) {
        for (const auto *s : streams) {
            if (!graphCommand(graphStart, s->device.subgraph) ||
                !graphCommand(graphStart, s->stream.subgraph))
                return false;
        }
        state_ = GraphState::Running;
    }
    return state_ == target;
}

bool DodgeAdspAudioReach27::open()
{
    if (requested_ != GraphState::Closed)
        return false;
    requested_ = GraphState::Open;
    if (recover())
        return true;
    requested_ = GraphState::Closed;
    return false;
}

bool DodgeAdspAudioReach27::prepare()
{
    if (requested_ != GraphState::Open)
        return false;
    requested_ = GraphState::Prepared;
    return recover();
}

bool DodgeAdspAudioReach27::start()
{
    if (requested_ != GraphState::Prepared)
        return false;
    requested_ = GraphState::Running;
    return recover();
}

bool DodgeAdspAudioReach27::stop()
{
    if (requested_ != GraphState::Running)
        return false;
    requested_ = GraphState::Prepared;
    const StreamDescription *streams[] = {&topology_.capture, &topology_.playback};
    if (state_ != GraphState::Running)
        return recover();
    for (const auto *s : streams) {
        if (!graphCommand(graphStop, s->stream.subgraph) || !graphCommand(graphStop, s->device.subgraph)) {
            reset();
            return false;
        }
    }
    queues_[0] = {};
    queues_[1] = {};
    state_ = GraphState::Prepared;
    return true;
}

void DodgeAdspAudioReach27::close()
{
    if (state_ == GraphState::Running)
        (void)stop();
    requested_ = GraphState::Closed;
    if (state_ != GraphState::Closed) {
        const StreamDescription *streams[] = {&topology_.capture, &topology_.playback};
        bool closed = true;
        for (const auto *s : streams) {
            closed = graphCommand(graphClose, s->stream.subgraph) && closed;
            closed = graphCommand(graphClose, s->device.subgraph) && closed;
        }
        if (closed) {
            uint8_t body[20];
            words(body, {mapping_, 0, 0, 0, 0});
            (void)command(unmapMemory, {body, sizeof(body)});
        }
    }
    reset();
}

void DodgeAdspAudioReach27::reset()
{
    if (powered_)
        transport_.quiesce(transport_.context);
    powered_ = false;
    mapping_ = 0;
    queues_[0] = {};
    queues_[1] = {};
    state_ = GraphState::Closed;
}

void DodgeAdspAudioReach27::subsystemRestart()
{
    reset();
}

bool DodgeAdspAudioReach27::recover()
{
    if (advance(requested_))
        return true;
    reset();
    return false;
}

bool DodgeAdspAudioReach27::playbackAvailable() const
{
    return state_ == GraphState::Running && queues_[0].used < dmaSlots;
}

bool DodgeAdspAudioReach27::checkDmaTimeout(uint64_t now)
{
    constexpr uint64_t completionTimeoutNs = 100000000;
    for (auto &queue : queues_) {
        const auto &head = queue.slots[queue.head];
        if (!queue.used || head.done) {
            queue.watchedToken = 0;
        } else if (queue.watchedToken != head.token) {
            queue.watchedToken = head.token;
            queue.watchedSince = now;
        } else if (now >= queue.watchedSince && now - queue.watchedSince >= completionTimeoutNs) {
            reset();
            return false;
        }
    }
    return true;
}

bool DodgeAdspAudioReach27::submitPlayback(const int32_t *pcm, unsigned frames)
{
    return pcm && queue(Direction::Playback, pcm, frames);
}

bool DodgeAdspAudioReach27::requestCapture()
{
    return queue(Direction::Capture, nullptr, periodFrames);
}

bool DodgeAdspAudioReach27::queue(Direction direction, const int32_t *pcm, unsigned frames)
{
    const unsigned dir = unsigned(direction);
    auto &q = queues_[dir];
    if (state_ != GraphState::Running || q.used == dmaSlots || !frames || frames > periodFrames)
        return false;

    const bool capture = direction == Direction::Capture;
    const unsigned index = (q.head + q.used) % dmaSlots;
    const unsigned offset = slotOffset(dir, index);
    const size_t bytes = frames * (capture ? captureChannels : playbackChannels) * sizeof(int32_t);
    const auto address = dma_.dspAddress + offset;
    const auto &s = capture ? topology_.capture : topology_.playback;
    const auto token = nextToken();
    if (pcm) {
        auto *target = dma_.cpu + offset / sizeof(int32_t);
        for (unsigned i = 0; i < frames * playbackChannels; ++i)
            target[i] = pcm[i];
    }
    transport_.sync(transport_.context, offset, bytes, direction, true);
    uint8_t tx[headerBytes + 44], body[44];
    words(body, {uint32_t(address), uint32_t(address >> 32), mapping_, uint32_t(bytes),
                 0, 0, 0, 0, 0, 0, 0});
    if (!transport_.post(transport_.context,
                         packet(tx, s.clientPort, s.endpoint, token, capture ? readBuffer : writeBuffer,
                                {body, capture ? 32u : sizeof(body)})))
        return false;
    q.slots[index] = {token, frames, 0, 0, false};
    ++q.used;
    return true;
}

void DodgeAdspAudioReach27::retire(Queue &q)
{
    q.slots[q.head] = {};
    q.head = (q.head + 1) % dmaSlots;
    --q.used;
}

bool DodgeAdspAudioReach27::complete(Payload reply)
{
    if (state_ != GraphState::Running || !header(reply))
        return false;
    const auto opcode = word(reply.data + 20);
    const bool capture = opcode == readDone;
    if ((!capture && opcode != writeDone) || reply.size < headerBytes + (capture ? 24 : 16))
        return false;
    const unsigned dir = capture ? 1 : 0;
    auto &q = queues_[dir];
    const auto &s = capture ? topology_.capture : topology_.playback;
    if (word(reply.data + 8) != s.endpoint || word(reply.data + 12) != s.clientPort)
        return false;

    const auto *body = reply.data + headerBytes;
    const auto *address = body + (capture ? 4 : 0);
    const uint64_t dspAddress = word(address) | uint64_t(word(address + 4)) << 32;
    for (unsigned i = 0; i < q.used; ++i) {
        const unsigned index = (q.head + i) % dmaSlots;
        auto &slot = q.slots[index];
        const unsigned offset = slotOffset(dir, index);
        if (slot.done || slot.token != word(reply.data + 16) ||
            dspAddress != dma_.dspAddress + offset || word(address + 8) != mapping_)
            continue;

        const auto status = word(body + (capture ? 0 : 12));
        const unsigned frameBytes = captureChannels * sizeof(int32_t);
        const unsigned bytes = capture ? word(body + 16) : 0;
        const unsigned skip = capture ? word(body + 20) : 0;
        const unsigned capacity = slot.frames * frameBytes;
        if (status || (capture && (skip > capacity || bytes > capacity - skip ||
                                  skip % frameBytes || bytes % frameBytes))) {
            reset();
            return false;
        }
        if (capture) {
            slot.offset = skip;
            slot.frames = bytes / frameBytes;
            if (bytes)
                transport_.sync(transport_.context, offset + skip, bytes, Direction::Capture, false);
        }
        slot.done = true;
        if (!capture)
            while (q.used && q.slots[q.head].done)
                retire(q);
        return true;
    }
    return false;
}

unsigned DodgeAdspAudioReach27::readCapture(int32_t *pcm, unsigned frames)
{
    if (!pcm || state_ != GraphState::Running)
        return 0;
    auto &q = queues_[1];
    unsigned copied = 0;
    while (q.used && q.slots[q.head].done && copied < frames) {
        auto &slot = q.slots[q.head];
        const unsigned available = slot.frames - slot.consumed;
        const unsigned requested = frames - copied;
        const unsigned count = available < requested ? available : requested;
        const auto *source = dma_.cpu + (slotOffset(1, q.head) + slot.offset) / sizeof(int32_t) +
                             slot.consumed * captureChannels;
        for (unsigned i = 0; i < count * captureChannels; ++i)
            pcm[size_t(copied) * captureChannels + i] = pcm24(source[i]);
        copied += count;
        slot.consumed += count;
        if (slot.consumed == slot.frames)
            retire(q);
    }
    return copied;
}

} // namespace dodge::audio
