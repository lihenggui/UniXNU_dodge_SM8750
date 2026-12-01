#include "Sm8750SmemGlink.h"
#include "Sm8750BoardMap.h"

namespace dodge::sm8750 {

namespace {
constexpr unsigned TocPage = 4096, TocHeader = 32, TocEntry = 48, PartHeader = 32, ItemHeader = 16;
constexpr unsigned DescItem = 478, TxItem = 479, RxItem = 480;

struct Partition {
    uint32_t base, size, cacheline, hosts;
};

uint32_t sharedWord(const volatile uint8_t *p) {
    return *reinterpret_cast<const volatile uint32_t *>(p);
}

Status partition(const volatile uint8_t *base, uint32_t toc, uint16_t host, uint16_t remote,
                 Partition &out) {
    if (sharedWord(base + toc) != 0x434f5424 || sharedWord(base + toc + 4) != 1)
        return Status::corrupt;
    const uint32_t count = sharedWord(base + toc + 8);
    if (count > (TocPage - TocHeader) / TocEntry) return Status::corrupt;
    const uint32_t hosts = host | (uint32_t(remote) << 16);
    const uint32_t reversed = remote | (uint32_t(host) << 16);
    for (unsigned i = 0; i < count; ++i) {
        const auto *entry = base + toc + TocHeader + i * TocEntry;
        const uint32_t pair = sharedWord(entry + 12);
        if (pair != hosts && pair != reversed) continue;
        const auto start = sharedWord(entry);
        const auto size = sharedWord(entry + 4);
        auto line = sharedWord(entry + 16);
        if (!start && !size) continue;
        if (!line) line = 8;
        if (out.size || !start || (start & 7) || (size & 7) ||
            size < PartHeader || !fits(start, size, toc) || line > TocPage || (line & (line - 1)))
            return Status::corrupt;
        out = {start, size, line, pair};
    }
    return out.size ? Status::ok : Status::missing;
}

bool usablePipe(const GlinkPipe &pipe, bool missingAllowed = false) {
    if (!pipe.tail || !pipe.head || pipe.tail == pipe.head ||
        ((reinterpret_cast<uintptr_t>(pipe.tail) | reinterpret_cast<uintptr_t>(pipe.head)) & 3))
        return false;
    if (!pipe.data) return missingAllowed && !pipe.bytes;
    return !(reinterpret_cast<uintptr_t>(pipe.data) & 3) &&
           pipe.bytes >= 32 && !(pipe.bytes & 7);
}

bool separatePipes(const GlinkPipes &pipes) {
    const board::Range ranges[] = {
        {reinterpret_cast<uintptr_t>(pipes.tx.tail), 4},
        {reinterpret_cast<uintptr_t>(pipes.tx.head), 4},
        {reinterpret_cast<uintptr_t>(pipes.tx.data), pipes.tx.bytes},
        {reinterpret_cast<uintptr_t>(pipes.rx.tail), 4},
        {reinterpret_cast<uintptr_t>(pipes.rx.head), 4},
        {reinterpret_cast<uintptr_t>(pipes.rx.data), pipes.rx.bytes},
    };
    for (unsigned i = 0; i < sizeof ranges / sizeof ranges[0]; ++i) {
        if (ranges[i].bytes && !ranges[i].valid()) return false;
        for (unsigned prior = 0; prior < i; ++prior)
            if (ranges[i].overlaps(ranges[prior])) return false;
    }
    return true;
}

uint32_t alignFrame(uint32_t length) { return (length + 7u) & ~7u; }

struct Cursor {
    uint32_t head, tail, used;
};

Status cursor(const GlinkPipe &p, Cursor &c) {
    const uint32_t head = *p.head, tail = *p.tail;
    if ((head | tail) & 7 || head >= p.bytes || tail >= p.bytes) return Status::corrupt;
    deviceBarrier();
    c = {head, tail, head >= tail ? head - tail : p.bytes - tail + head};
    return Status::ok;
}

uint32_t advance(uint32_t position, uint32_t delta, uint32_t size) {
    return delta < size - position ? position + delta : delta - (size - position);
}

// On legacy RPM message RAM, the interconnect requires word-wide accesses.
void peek(const GlinkPipe &pipe, uint32_t at, uint8_t *out, uint32_t n, bool words) {
    if (words) {
        for (uint32_t i = 0; i < n;) {
            const auto value = sharedWord(pipe.data + at);
            for (unsigned b = 0; b < 4 && i < n; ++b, ++i) out[i] = uint8_t(value >> (8 * b));
            at = advance(at, 4, pipe.bytes);
        }
    } else {
        for (uint32_t i = 0; i < n; ++i) {
            out[i] = pipe.data[at];
            at = advance(at, 1, pipe.bytes);
        }
    }
}

void publish(const GlinkPipe &pipe, uint32_t head, const uint8_t *header, uint32_t headerBytes,
             const uint8_t *data, uint32_t bytes, uint32_t padded, bool words) {
    auto nextByte = [&](uint32_t i) -> uint8_t {
        if (i < headerBytes) return header[i];
        i -= headerBytes;
        return i < bytes ? data[i] : 0;
    };
    if (words) {
        for (uint32_t i = 0; i < padded; i += 4) {
            uint32_t value = 0;
            for (unsigned b = 0; b < 4; ++b) value |= uint32_t(nextByte(i + b)) << (8 * b);
            *reinterpret_cast<volatile uint32_t *>(pipe.data + head) = value;
            head = advance(head, 4, pipe.bytes);
        }
    } else {
        for (uint32_t i = 0; i < padded; ++i) {
            pipe.data[head] = nextByte(i);
            head = advance(head, 1, pipe.bytes);
        }
    }
    deviceBarrier();
    *pipe.head = head;
    deviceBarrier();
}

unsigned nameBytes(const char *name) {
    unsigned n = 0;
    if (name) while (n < 32 && name[n]) ++n;
    return n && n < 32 ? n + 1 : 0;
}

bool equalName(const char *a, const char *b) {
    for (unsigned i = 0; i < 32; ++i) {
        if (a[i] != b[i]) return false;
        if (!a[i]) return true;
    }
    return false;
}

enum Command : uint16_t {
    Version, VersionAck, Open, Close, OpenAck, IntentOffer, RxDone, IntentReq,
    IntentAck, Data, CloseAck = 11, DataCont, ReadNotif, RxDoneReuse, Signals
};
}

Status Smem::item(uint16_t host, uint16_t remote, uint16_t id, SmemItem &out) const {
    if (!base_ || (reinterpret_cast<uintptr_t>(base_) & 3) || bytes_ < 2 * TocPage ||
        bytes_ > board::Smem.bytes || (bytes_ & (TocPage - 1))) return Status::invalid;
    Partition part{};
    auto result = partition(base_, bytes_ - TocPage, host, remote, part);
    if (result != Status::ok) return result;
    const auto *p = base_ + part.base;
    if (sharedWord(p) != 0x54525024 || sharedWord(p + 4) != part.hosts ||
        sharedWord(p + 8) != part.size) return Status::corrupt;
    const uint32_t low = sharedWord(p + 12), high = sharedWord(p + 16);
    if (((low | high) & 3) || low < PartHeader || low > high || high > part.size) return Status::corrupt;
    deviceBarrier();
    for (uint32_t at = PartHeader; at < low;) {
        if (!fits(at, ItemHeader, low)) return Status::corrupt;
        const uint32_t tag = sharedWord(p + at), size = sharedWord(p + at + 4), pads = sharedWord(p + at + 8);
        const uint32_t payload = at + ItemHeader + (pads >> 16);
        if ((tag & 0xffff) != 0xa5a5 || !size || (pads & 0xffff) >= size ||
            ((payload | size) & 3) || !fits(payload, size, low)) return Status::corrupt;
        if ((tag >> 16) == id) {
            out = {part.base + payload, size - (pads & 0xffff)};
            return Status::ok;
        }
        at = payload + size;
    }
    const uint32_t stride = part.cacheline > ItemHeader ? part.cacheline : ItemHeader;
    for (uint32_t end = part.size; end > high;) {
        if (end - high < stride) return Status::corrupt;
        const uint32_t at = end - stride;
        const uint32_t tag = sharedWord(p + at), size = sharedWord(p + at + 4), pads = sharedWord(p + at + 8);
        if ((tag & 0xffff) != 0xa5a5 || !size || (pads & 0xffff) >= size ||
            (size & 3) || (at & 3) || size > at - high) return Status::corrupt;
        end = at - size;
        if ((tag >> 16) == id) {
            out = {part.base + end, size - (pads & 0xffff)};
            return Status::ok;
        }
    }
    return Status::missing;
}

Status Smem::socInfo(SocInfo &out) const {
    SmemItem found;
    auto result = item(Global, Global, 137, found);
    if (result != Status::ok) return result;
    if (found.bytes < 44) return Status::corrupt;
    const auto *data = base_ + found.offset;
    SocInfo value{};
    value.format = sharedWord(data);
    value.socId = sharedWord(data + 4);
    value.revision = sharedWord(data + 8);
    if (!value.format) return Status::corrupt;
    if (value.socId != board::SocIdSun && value.socId != board::SocIdSunP) return Status::unsupported;
    if ((value.format >= 2 && found.bytes < 52) || (value.format >= 3 && found.bytes < 56) ||
        (value.format >= 4 && found.bytes < 60) || (value.format >= 5 && found.bytes < 64) ||
        (value.format >= 6 && found.bytes < 68)) return Status::corrupt;
    for (unsigned i = 0; i < 32; ++i) value.buildId[i] = char(data[12 + i]);
    if (value.format >= 3) value.hardwarePlatform = sharedWord(data + 52);
    if (value.format >= 4) value.platformVersion = sharedWord(data + 56);
    if (value.format >= 6) value.platformSubtype = sharedWord(data + 64);
    out = value;
    return Status::ok;
}

Status smemGlinkPipes(const Smem &smem, GlinkEdge edge, GlinkPipes &out) {
    if (edge != GlinkEdge::adsp && edge != GlinkEdge::mss) return Status::invalid;
    const auto remote = edge == GlinkEdge::adsp ? board::Adsp.remoteHost : board::Mss.remoteHost;
    SmemItem desc, tx, rx{};
    auto result = smem.item(Smem::Apps, remote, DescItem, desc);
    if (result != Status::ok) return result;
    if (desc.bytes != 32) return Status::corrupt;
    if ((result = smem.item(Smem::Apps, remote, TxItem, tx)) != Status::ok) return result;
    result = smem.item(Smem::Apps, remote, RxItem, rx);
    if (result != Status::ok && result != Status::missing) return result;
    auto *memory = smem.base();
    auto *words = reinterpret_cast<volatile uint32_t *>(memory + desc.offset);
    const GlinkPipes pipes{{words, words + 1, memory + tx.offset, tx.bytes},
                          {words + 2, words + 3, rx.bytes ? memory + rx.offset : nullptr, rx.bytes}};
    if (!usablePipe(pipes.tx) || !usablePipe(pipes.rx, true)) return Status::corrupt;
    out = pipes;
    return Status::ok;
}

Status rpmGlinkPipes(volatile void *messageRam, uint32_t size, GlinkPipes &out) {
    constexpr unsigned tableBytes = 256;
    if (!messageRam || (reinterpret_cast<uintptr_t>(messageRam) & 3) ||
        size < tableBytes || (size & 3)) return Status::invalid;
    auto *base = static_cast<volatile uint8_t *>(messageRam);
    const auto *table = base + size - tableBytes;
    const auto count = sharedWord(table + 4);
    if (sharedWord(table) != 0x67727430 || count > (tableBytes - 8) / 12) return Status::corrupt;
    GlinkPipes pipes{};
    board::Range tx{}, rx{};
    for (unsigned i = 0; i < count; ++i) {
        const auto *entry = table + 8 + i * 12;
        const auto id = sharedWord(entry);
        if (id != 0x61703272 && id != 0x72326170) continue;
        auto &pipe = id == 0x61703272 ? pipes.tx : pipes.rx;
        auto &range = id == 0x61703272 ? tx : rx;
        const auto start = sharedWord(entry + 4), bytes = sharedWord(entry + 8);
        if (pipe.data || (start & 3) || !fits(start, uint64_t(bytes) + 8, size - tableBytes))
            return Status::corrupt;
        auto *indices = reinterpret_cast<volatile uint32_t *>(base + start);
        pipe = {indices, indices + 1, base + start + 8, bytes};
        range = {start, uint64_t(bytes) + 8};
    }
    if (!pipes.tx.data || !pipes.rx.data) return Status::missing;
    if (tx.overlaps(rx) || !usablePipe(pipes.tx) || !usablePipe(pipes.rx)) return Status::corrupt;
    out = pipes;
    return Status::ok;
}

Status Glink::bind(GlinkEdge edge, GlinkPipes pipes, Doorbell kick, void *context) {
    if ((edge != GlinkEdge::rpm && edge != GlinkEdge::adsp && edge != GlinkEdge::mss) ||
        !kick || !usablePipe(pipes.tx) || !usablePipe(pipes.rx, edge != GlinkEdge::rpm) ||
        !separatePipes(pipes)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (kick_) return Status::conflict;
    Cursor state;
    if (cursor(pipes.tx, state) != Status::ok ||
        (pipes.rx.data && cursor(pipes.rx, state) != Status::ok)) return Status::corrupt;
    edge_ = edge;
    pipes_ = pipes;
    kick_ = kick;
    context_ = context;
    features_ = edge == GlinkEdge::rpm ? 0 : 1;
    return Status::ok;
}

Status Glink::attachReceive(GlinkPipe rx) {
    if (!usablePipe(rx)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (!kick_ || pipes_.rx.data || rx.head != pipes_.rx.head || rx.tail != pipes_.rx.tail)
        return Status::conflict;
    if (!separatePipes({pipes_.tx, rx})) return Status::invalid;
    Cursor state;
    if (cursor(rx, state) != Status::ok) return Status::corrupt;
    pipes_.rx = rx;
    return Status::ok;
}

Glink::Channel *Glink::findLocal(uint16_t id) {
    if (id) for (auto &c : channels_) if (c.local == id) return &c;
    return nullptr;
}

Glink::Channel *Glink::findRemote(uint16_t id) {
    if (id) for (auto &c : channels_) if (c.remote == id) return &c;
    return nullptr;
}

Glink::Channel *Glink::findName(const char *name) {
    for (auto &c : channels_) if (c.name[0] && equalName(c.name, name)) return &c;
    return nullptr;
}

Status Glink::channel(const char *name, bool initiate, uint8_t *buffer, uint32_t capacity,
                      Receive receive, void *context, uint16_t &localId) {
    const unsigned bytes = nameBytes(name);
    if (!bytes || !buffer || !capacity || !receive) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (!kick_) return Status::uninitialized;
    if (failed_) return Status::corrupt;
    if (alignFrame(8 + bytes) > pipes_.tx.bytes - (edge_ == GlinkEdge::rpm ? 8 : 16))
        return Status::noSpace;
    auto *c = findName(name);
    if (c && c->local) return Status::conflict;
    if (!c) {
        for (auto &slot : channels_) if (!slot.name[0]) { c = &slot; break; }
        if (!c) return Status::noSpace;
        for (unsigned i = 0; i < bytes; ++i) c->name[i] = name[i];
    }
    while (!nextId_ || findLocal(nextId_)) ++nextId_;
    c->local = nextId_++;
    c->buffer = buffer;
    c->capacity = capacity;
    c->receive = receive;
    c->context = context;
    c->initiate = initiate;
    localId = c->local;
    return Status::ok;
}

Status Glink::transmit(uint16_t cmd, uint16_t id, uint32_t value, const uint8_t *data,
                       uint32_t bytes, bool dataHeader) {
    const uint32_t headerBytes = dataHeader ? 16 : 8;
    const auto &pipe = pipes_.tx;
    const bool rpm = edge_ == GlinkEdge::rpm;
    const uint32_t reserve = rpm ? 8 : 16;
    if (uint64_t(headerBytes) + bytes + 7 > UINT32_MAX ||
        alignFrame(headerBytes + bytes) > pipe.bytes - reserve) return Status::noSpace;
    const uint32_t padded = alignFrame(headerBytes + bytes);
    Cursor state;
    if (cursor(pipe, state) != Status::ok) {
        failed_ = true;
        return Status::corrupt;
    }
    const uint32_t free = pipe.bytes - state.used;
    if (padded + reserve > free) {
        if (!rpm && free >= 16 && notifiedTail_ != state.tail) {
            const uint8_t notification[8] = {ReadNotif};
            publish(pipe, state.head, notification, 8, nullptr, 0, 8, false);
            notifiedTail_ = state.tail;
            kick_(context_);
        }
        return Status::again;
    }
    uint8_t header[16]{};
    put32(header, cmd | (uint32_t(id) << 16));
    put32(header + 4, value);
    if (dataHeader) put32(header + 8, bytes);
    publish(pipe, state.head, header, headerBytes, data, bytes, padded, rpm);
    notifiedTail_ = UINT32_MAX;
    kick_(context_);
    return Status::ok;
}

Status Glink::progress(Channel &c) {
    if (!c.local) return Status::ok;
    Status result;
    if (c.closing) {
        if (c.openSent && !c.closeSent) {
            result = transmit(Close, c.local, 0);
            if (result != Status::ok) return result;
            c.closeSent = true;
        }
        if (!c.remote && !c.openSent) c = {};
        return Status::ok;
    }
    if (c.remote && !c.remoteAck) {
        result = transmit(OpenAck, c.remote, 0);
        if (result != Status::ok) return result;
        c.remoteAck = true;
    }
    if (!c.openSent && (c.initiate || c.remoteAck)) {
        const uint32_t bytes = nameBytes(c.name);
        result = transmit(Open, c.local, bytes, reinterpret_cast<const uint8_t *>(c.name), bytes);
        if (result != Status::ok) return result;
        c.openSent = true;
    }
    if (!c.up() || edge_ == GlinkEdge::rpm) return Status::ok;
    if (c.doneDue) {
        result = transmit(features_ & 1 ? RxDoneReuse : RxDone, c.local, 1);
        if (result != Status::ok) return result;
        c.doneDue = false;
        c.advertised = (features_ & 1) != 0;
    }
    if (!c.advertised) {
        uint8_t offer[8];
        put32(offer, c.capacity);
        put32(offer + 4, 1);
        result = transmit(IntentOffer, c.local, 1, offer, sizeof offer);
        if (result != Status::ok) return result;
        c.advertised = true;
    }
    if (c.grantDue) {
        result = transmit(IntentAck, c.local, 1);
        if (result != Status::ok) return result;
        c.grantDue = false;
    }
    return Status::ok;
}

Status Glink::close(uint16_t localId) {
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (failed_) return Status::corrupt;
    auto *c = findLocal(localId);
    if (!c) return Status::missing;
    if (!c->openSent && !c->remoteAck) {
        // A pending remote OPEN can still be matched by another listener.
        if (!c->remote) *c = {};
        else c->local = 0;
        return Status::ok;
    }
    c->closing = true;
    return progress(*c);
}

Status Glink::send(uint16_t localId, const void *data, uint32_t length) {
    if (!data || !length) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (failed_) return Status::corrupt;
    auto *c = findLocal(localId);
    if (!c) return Status::missing;
    if (!c->up()) return Status::again;
    const auto *payload = static_cast<const uint8_t *>(data);
    if (edge_ == GlinkEdge::rpm) return transmit(Data, c->local, 0, payload, length, true);
    if (uint64_t(length) + 32 > pipes_.tx.bytes ||
        alignFrame(16 + length) > pipes_.tx.bytes - 16) return Status::noSpace;
    Intent *best = nullptr;
    for (auto &intent : c->intents)
        if (intent.id && !intent.busy && intent.size >= length && (!best || intent.size < best->size))
            best = &intent;
    if (!best) {
        if (!c->requested) {
            const auto result = transmit(IntentReq, c->local, length);
            if (result != Status::ok) return result;
            c->requested = length;
        }
        return Status::again;
    }
    const auto result = transmit(Data, c->local, best->id, payload, length, true);
    if (result == Status::ok) best->busy = true;
    return result;
}

Status Glink::receiveOne() {
    const auto &pipe = pipes_.rx;
    const bool rpm = edge_ == GlinkEdge::rpm;
    if (!pipe.data) return Status::again;
    Cursor state;
    if (cursor(pipe, state) != Status::ok) return Status::corrupt;
    if (state.used < 8) return Status::again;
    const auto copy = [&](uint32_t offset, uint8_t *out, uint32_t n) {
        peek(pipe, advance(state.tail, offset, pipe.bytes), out, n, rpm);
    };
    uint8_t header[8];
    copy(0, header, sizeof header);
    const auto cmd = le16(header);
    const auto id = uint16_t(le16(header + 2));
    const auto value = le32(header + 4);
    uint32_t bytes = 8, chunk = 0, left = 0;
    if (cmd == Open) {
        // OPEN may carry a priority in the top half.
        bytes += value & 0xffff;
        if (!id || bytes < 10 || bytes > 8 + NameBytes) return Status::corrupt;
    } else if (cmd == IntentOffer) {
        if (!value || uint64_t(value) * 8 + 8 > pipe.bytes - 8) return Status::corrupt;
        bytes += value * 8;
    } else if (cmd == Data || cmd == DataCont) {
        if (state.used < 16) return Status::again;
        copy(8, header, sizeof header);
        chunk = le32(header);
        left = le32(header + 4);
        if (!chunk || uint64_t(chunk) + 16 > pipe.bytes - 8) return Status::corrupt;
        bytes = 16 + chunk;
    }
    if (uint64_t(bytes) + 7 > UINT32_MAX || alignFrame(bytes) > pipe.bytes - 8) return Status::corrupt;
    const auto padded = alignFrame(bytes);
    if (state.used < padded) return Status::again;
    auto *remote = findRemote(id);
    auto *local = findLocal(id);
    Channel *deliver = nullptr;
    uint32_t delivered = 0;
    Status result;

    if (!agreed_ && cmd > VersionAck) return Status::corrupt;
    switch (cmd) {
    case Version:
    case VersionAck: {
        if (id != 1) return Status::unsupported;
        const uint32_t features = features_ & value;
        const bool counterOffer = cmd == VersionAck && features_ != value;
        if (cmd == Version || counterOffer) {
            result = transmit(cmd == Version ? VersionAck : Version, 1, features);
            if (result != Status::ok) return result;
        }
        features_ = features;
        agreed_ = !counterOffer;
        break;
    }
    case Open: {
        char name[NameBytes]{};
        copy(8, reinterpret_cast<uint8_t *>(name), bytes - 8);
        if (nameBytes(name) != bytes - 8) return Status::corrupt;
        auto *c = findName(name);
        if (remote && remote != c) return Status::corrupt;
        if (!c) {
            for (auto &slot : channels_) if (!slot.name[0]) { c = &slot; break; }
            // Drop unregistered opens once the bounded pending-channel pool is full.
            if (!c) break;
            for (unsigned i = 0; i < bytes - 8; ++i) c->name[i] = name[i];
        }
        if (c->remote && c->remote != id) return Status::corrupt;
        c->remote = id;
        break;
    }
    case OpenAck:
        if (local && local->openSent && !local->closeSent) local->openAck = true;
        break;
    case Close:
        result = transmit(CloseAck, id, 0);
        if (result != Status::ok) return result;
        if (remote) {
            if (!remote->local) *remote = {};
            else {
                remote->remote = 0;
                remote->remoteAck = false;
                remote->closing = true;
            }
        }
        break;
    case CloseAck:
        if (local && local->closeSent) {
            local->openSent = false;
            local->openAck = false;
        }
        break;
    case IntentOffer:
        if (rpm) return Status::corrupt;
        if (!remote || remote->closing) break;
        for (uint32_t i = 0; i < value; ++i) {
            copy(8 + 8 * i, header, sizeof header);
            const uint32_t size = le32(header), intentId = le32(header + 4);
            if (!size || !intentId) return Status::corrupt;
            Intent *free = nullptr, *smallest = nullptr;
            for (auto &intent : remote->intents) {
                if (intent.id == intentId) return Status::corrupt;
                if (!intent.id && !free) free = &intent;
                if (intent.id && !intent.busy && intent.size < size &&
                    (!smallest || intent.size < smallest->size)) smallest = &intent;
            }
            if (!free) free = smallest;
            if (free) {
                *free = {intentId, size, false};
                if (size >= remote->requested) remote->requested = 0;
            }
        }
        break;
    case RxDone:
    case RxDoneReuse:
        if (rpm || (cmd == RxDoneReuse && !(features_ & 1))) return Status::corrupt;
        if (remote) for (auto &intent : remote->intents) {
            if (intent.id != value || !intent.busy) continue;
            if (cmd == RxDoneReuse) {
                intent.busy = false;
                if (intent.size >= remote->requested) remote->requested = 0;
            } else intent = {};
            break;
        }
        break;
    case IntentReq:
        if (rpm) return Status::corrupt;
        if (remote && remote->local) {
            // A grant must include a new intent. The buffer already offered
            // to the peer cannot be promised a second time.
            if (remote->up() && !remote->advertised && !remote->doneDue &&
                !remote->remaining && value && value <= remote->capacity) {
                remote->grantDue = true;
                break;
            }
            result = transmit(IntentAck, remote->local, 0);
            if (result != Status::ok) return result;
        }
        break;
    case IntentAck:
        if (rpm || value > 1) return Status::corrupt;
        if (remote && !value) remote->requested = 0;
        break;
    case Data:
    case DataCont:
        if (!remote || !remote->up()) break;
        if ((rpm && value) || (!rpm && (!remote->advertised || remote->doneDue || value != 1)) ||
            (cmd == Data && remote->remaining) ||
            (cmd == DataCont && (!remote->remaining || uint64_t(chunk) + left != remote->remaining)) ||
            uint64_t(remote->filled) + chunk + left > remote->capacity) return Status::corrupt;
        copy(16, remote->buffer + remote->filled, chunk);
        remote->filled += chunk;
        remote->remaining = left;
        if (!left) {
            deliver = remote;
            delivered = remote->filled;
            remote->filled = 0;
            remote->doneDue = !rpm;
        }
        break;
    case ReadNotif:
    case Signals:
        break;
    default:
        return Status::corrupt;
    }
    deviceBarrier();
    *pipe.tail = advance(state.tail, padded, pipe.bytes);
    deviceBarrier();
    if (cmd == ReadNotif) kick_(context_);
    if (deliver) deliver->receive(deliver->context, deliver->buffer, delivered);
    return Status::ok;
}

Status Glink::poll(unsigned budget, unsigned &consumed) {
    if (!budget || budget > 4096) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    consumed = 0;
    if (!kick_) return Status::uninitialized;
    if (failed_) return Status::corrupt;
    if (!versionSent_) {
        const auto result = transmit(Version, 1, features_);
        if (result != Status::ok) return result;
        versionSent_ = true;
    }
    while (consumed < budget) {
        if (agreed_) for (auto &c : channels_) {
            const auto result = progress(c);
            if (result != Status::ok && result != Status::again && result != Status::noSpace) return result;
        }
        const auto result = receiveOne();
        if (result == Status::again) break;
        if (result != Status::ok) {
            failed_ = true;
            return result;
        }
        ++consumed;
    }
    return Status::ok;
}

} // namespace dodge::sm8750
