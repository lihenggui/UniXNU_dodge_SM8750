// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeSscQmi27.h"

namespace dodge::sensors {
namespace {

constexpr Suid lookup{0xabababababababab, 0xabababababababab};
constexpr uint64_t retryMilliseconds = 1000;
constexpr uint16_t clientRequest = 0x20;
constexpr uint16_t clientReport = 0x21;
constexpr uint32_t suidRequest = 512;
constexpr uint32_t suidEvent = 768;
constexpr uint32_t sensorConfig = 513;
constexpr uint32_t onChangeConfig = 514;
constexpr uint32_t disableRequest = 10;
constexpr uint32_t physicalConfig = 768;
constexpr uint32_t sensorEvent = 1025;
constexpr uint32_t proximityEvent = 769;
constexpr uint32_t proximityRecurrent = 1031;
constexpr uint32_t hallEvent = 770;
constexpr SensorProfile defaults[sensorCount] = {
    {"accel", false}, {"gyro", false}, {"mag", false}, {"ambient_light", true},
    {"color", true}, {"proximity", true}, {"pressure", false}, {"hall", true},
};

struct Bytes {
    const uint8_t *data = nullptr;
    size_t size = 0;
};

uint64_t little(const uint8_t *p, unsigned size)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < size; ++i)
        value |= uint64_t(p[i]) << (8 * i);
    return value;
}

void put(uint8_t *p, uint64_t value, unsigned size)
{
    for (unsigned i = 0; i < size; ++i)
        p[i] = uint8_t(value >> (8 * i));
}

unsigned textLength(const char *text)
{
    unsigned n = 0;
    if (text)
        while (n < 32 && text[n])
            ++n;
    return n;
}

bool matches(Bytes b, const char *text)
{
    if (b.size != textLength(text))
        return false;
    for (size_t i = 0; i < b.size; ++i)
        if (b.data[i] != uint8_t(text[i]))
            return false;
    return true;
}

struct Writer {
    uint8_t data[112];
    unsigned used = 0;
    bool valid = true;

    void byte(uint8_t v)
    {
        if (used < sizeof(data))
            data[used++] = v;
        else
            valid = false;
    }

    void varint(uint64_t v)
    {
        while (v >= 128) {
            byte(uint8_t(v) | 0x80);
            v >>= 7;
        }
        byte(uint8_t(v));
    }

    void number(unsigned id, uint64_t v)
    {
        varint(id << 3);
        varint(v);
    }

    void fixed(unsigned id, uint64_t value, unsigned width)
    {
        varint(id << 3 | (width == 4 ? 5 : 1));
        for (unsigned i = 0; i < width; ++i)
            byte(uint8_t(value >> (8 * i)));
    }

    void bytes(unsigned id, const uint8_t *p, size_t n)
    {
        varint(id << 3 | 2);
        varint(n);
        for (size_t i = 0; i < n; ++i)
            byte(p[i]);
    }

    void message(unsigned id, const Writer &child)
    {
        valid = valid && child.valid;
        bytes(id, child.data, child.used);
    }
};

struct Field {
    uint32_t id;
    unsigned wire;
    uint64_t value;
    Bytes bytes;
};

class Reader {
public:
    explicit Reader(Bytes bytes) : rest_(bytes) {}
    bool next(Field &f)
    {
        if (!rest_.size || !valid_)
            return false;
        f = {};
        const auto key = varint();
        if (!key || key > UINT32_MAX || !(key >> 3))
            return fail();
        f.id = uint32_t(key >> 3);
        f.wire = unsigned(key & 7);
        switch (f.wire) {
        case 0:
            f.value = varint();
            break;
        case 1:
        case 5: {
            const auto fixed = take(f.wire == 1 ? 8 : 4);
            if (fixed.data)
                f.value = little(fixed.data, unsigned(fixed.size));
            break;
        }
        case 2: {
            const auto size = varint();
            f.bytes = take(size);
            break;
        }
        default:
            return fail();
        }
        return valid_;
    }

    bool valid() const { return valid_; }

private:
    bool fail()
    {
        valid_ = false;
        return false;
    }

    Bytes take(uint64_t size)
    {
        if (size > rest_.size) {
            fail();
            return {};
        }
        Bytes result{rest_.data, size_t(size)};
        rest_.data += size;
        rest_.size -= size;
        return result;
    }

    uint64_t varint()
    {
        uint64_t value = 0;
        for (unsigned shift = 0; shift < 64 && rest_.size; shift += 7) {
            const auto byte = *rest_.data++;
            --rest_.size;
            if (shift == 63 && byte > 1)
                break;
            value |= uint64_t(byte & 127) << shift;
            if (!(byte & 128))
                return value;
        }
        fail();
        return 0;
    }

    Bytes rest_;
    bool valid_ = true;
};

bool readSuid(Bytes bytes, Suid &uid)
{
    Reader reader(bytes);
    Field field{};
    unsigned seen = 0;
    while (reader.next(field)) {
        if ((field.id == 1 || field.id == 2) && field.wire == 1) {
            const unsigned bit = 1u << field.id;
            if (seen & bit)
                return false;
            seen |= bit;
            (field.id == 1 ? uid.low : uid.high) = field.value;
        }
    }
    return reader.valid() && seen == 6 && uid.valid();
}

bool tlvs(Bytes bytes, Bytes (&out)[4], const uint8_t (&ids)[4])
{
    while (bytes.size) {
        if (bytes.size < 3)
            return false;
        const auto size = size_t(little(bytes.data + 1, 2));
        if (size > bytes.size - 3)
            return false;
        for (unsigned i = 0; i < 4; ++i) {
            if (ids[i] && bytes.data[0] == ids[i]) {
                if (out[i].data)
                    return false;
                out[i] = {bytes.data + 3, size};
            }
        }
        bytes.data += 3 + size;
        bytes.size -= 3 + size;
    }
    return true;
}

bool readEvent(Bytes bytes, uint32_t &id, uint64_t &time, Bytes &payload)
{
    Reader reader(bytes);
    Field f{};
    bool timestamp = false;
    while (reader.next(f)) {
        if (f.id == 1 && f.wire == 5 && !id)
            id = uint32_t(f.value);
        else if (f.id == 2 && f.wire == 1 && !timestamp) {
            timestamp = true;
            time = f.value;
        } else if (f.id == 3 && f.wire == 2 && !payload.data)
            payload = f.bytes;
        else if (f.id <= 3)
            return false;
    }
    return reader.valid() && id && timestamp && payload.data;
}

bool samples(Bytes bytes, RawSample &sample)
{
    Reader reader(bytes);
    Field f{};
    bool accuracy = false;
    while (reader.next(f)) {
        if (f.id == 1 && f.wire == 5) {
            if (sample.count < 8)
                sample.data[sample.count++] = uint32_t(f.value);
        } else if (f.id == 1 && f.wire == 2) {
            if (f.bytes.size % 4)
                return false;
            for (size_t i = 0; i < f.bytes.size && sample.count < 8; i += 4)
                sample.data[sample.count++] = uint32_t(little(f.bytes.data + i, 4));
        } else if (f.id == 2 && f.wire == 0 && f.value <= 3 && !accuracy) {
            accuracy = true;
            sample.accuracy = uint8_t(f.value);
        } else if (f.id <= 2) {
            return false;
        }
    }
    return reader.valid() && accuracy && sample.count;
}

bool switchSample(Bytes bytes, RawSample &sample)
{
    Reader reader(bytes);
    Field f{};
    unsigned seen = 0;
    const bool hall = sample.kind == SensorKind::Hall;
    const unsigned statusField = hall ? 2 : 3;
    while (reader.next(f)) {
        if (f.id > statusField)
            continue;
        const unsigned bit = 1u << f.id;
        if (f.wire != 0 || (seen & bit))
            return false;
        seen |= bit;
        if (f.id == 1) {
            if (f.value > 1)
                return false;
            sample.data[0] = uint32_t(f.value);
            sample.count = 1;
        } else if (f.id == statusField) {
            if (f.value > 3)
                return false;
            sample.accuracy = uint8_t(f.value);
        } else {
            sample.auxiliary = f.value > UINT32_MAX ? UINT32_MAX : uint32_t(f.value);
        }
    }
    return reader.valid() && sample.count && (seen & (1u << statusField));
}

// Convert 1,000,000 / intervalUs to binary32 Hz using integer arithmetic.
uint32_t rateBits(uint32_t intervalUs)
{
    uint64_t numerator = 1000000;
    uint64_t denominator = intervalUs;
    int exponent = 127;
    while (numerator >= 2 * denominator) {
        denominator *= 2;
        ++exponent;
    }
    while (numerator < denominator) {
        numerator *= 2;
        --exponent;
    }
    const auto mantissa = ((numerator << 23) + denominator / 2) / denominator;
    return uint32_t((uint64_t(exponent - 1) << 23) + mantissa);
}

uint64_t deadline(uint64_t now)
{
    return now > UINT64_MAX - retryMilliseconds ? UINT64_MAX : now + retryMilliseconds;
}

} // namespace

DodgeSscQmi27::DodgeSscQmi27(SscQrtrIo io, bool localHall) : io_(io), localHall_(localHall)
{
    for (unsigned i = 0; i < sensorCount; ++i)
        entries_[i].profile = defaults[i];
}

bool DodgeSscQmi27::setProfile(SensorKind kind, SensorProfile profile)
{
    const auto i = unsigned(kind);
    const auto n = textLength(profile.dataType);
    if (online_ || i >= sensorCount || !n || n == 32)
        return false;
    for (unsigned j = 0; j < sensorCount; ++j)
        if (i != j && matches({reinterpret_cast<const uint8_t *>(profile.dataType), n}, entries_[j].profile.dataType))
            return false;
    entries_[i].profile = profile;
    return true;
}

bool DodgeSscQmi27::serviceArrived(uint32_t serviceId, uint32_t version, QrtrAddress address)
{
    if (serviceId != sscService || version != 1 || !io_.send || !address.node || !address.port ||
        address.node == UINT32_MAX || address.port >= 0xfffffffeu)
        return false;
    if (online_ && remote_ == address)
        return true;
    if (online_)
        subsystemRestart();
    online_ = true;
    remote_ = address;
    return true;
}

void DodgeSscQmi27::serviceRemoved(QrtrAddress address)
{
    if (online_ && remote_ == address)
        subsystemRestart();
}

void DodgeSscQmi27::subsystemRestart()
{
    online_ = false;
    remote_ = {};
    clientId_ = 0;
    ++generation_;
    for (unsigned i = 0; i < sensorCount; ++i) {
        auto &e = entries_[i];
        e.uid = {};
        e.lookupTxn = e.configTxn = 0;
        e.lookupDeadline = e.configDeadline = 0;
        e.streaming = false;
        e.sentRevision = e.appliedRevision = e.hardwareWatermark = 0;
        if (!localHall_ || i != unsigned(SensorKind::Hall))
            discard(SensorKind(i));
    }
}

bool DodgeSscQmi27::configure(SensorKind kind, uint32_t intervalUs, unsigned batchSamples)
{
    const auto i = unsigned(kind);
    if (i >= sensorCount || (intervalUs && (intervalUs < 1000 || intervalUs > 10000000)) ||
        !batchSamples || batchSamples > fifoCapacity)
        return false;
    auto &entry = entries_[i];
    if (entry.interval == intervalUs && entry.batch == batchSamples)
        return true;
    if (!intervalUs || !entry.interval)
        discard(kind);
    entry.interval = intervalUs;
    entry.batch = batchSamples;
    if (!++entry.revision)
        ++entry.revision;
    return true;
}

uint16_t DodgeSscQmi27::send(Suid id, uint32_t message, bool wake, const uint8_t *p, size_t n, uint32_t batchUs)
{
    Writer uid, suspend, request, envelope;
    uid.fixed(1, id.low, 8);
    uid.fixed(2, id.high, 8);
    suspend.number(1, 1);
    suspend.number(2, wake ? 0 : 1);
    if (batchUs) {
        Writer batch;
        batch.number(1, batchUs);
        request.message(1, batch);
    }
    if (n)
        request.bytes(2, p, n);
    envelope.message(1, uid);
    envelope.fixed(2, message, 4);
    envelope.message(3, suspend);
    envelope.message(4, request);
    if (!envelope.valid)
        return 0;

    if (!++transaction_)
        ++transaction_;
    uint8_t out[12 + sizeof(envelope.data)];
    out[0] = 0;
    put(out + 1, transaction_, 2);
    put(out + 3, clientRequest, 2);
    put(out + 5, envelope.used + 5, 2);
    out[7] = 1;
    put(out + 8, envelope.used + 2, 2);
    put(out + 10, envelope.used, 2);
    for (unsigned i = 0; i < envelope.used; ++i)
        out[12 + i] = envelope.data[i];
    return io_.send(io_.context, remote_, out, envelope.used + 12) ? transaction_ : 0;
}

bool DodgeSscQmi27::service(uint64_t now)
{
    if (!online_)
        return false;
    bool ok = true;
    for (unsigned i = 0; i < sensorCount; ++i) {
        auto &e = entries_[i];
        if (localHall_ && i == unsigned(SensorKind::Hall))
            continue;
        if (!e.uid.valid()) {
            if (now < e.lookupDeadline)
                continue;
            Writer payload;
            const auto *name = e.profile.dataType;
            payload.bytes(1, reinterpret_cast<const uint8_t *>(name), textLength(name));
            payload.number(2, 1);
            payload.number(3, 1);
            e.lookupTxn = send(lookup, suidRequest, true, payload.data, payload.used, 0);
            e.lookupDeadline = deadline(now);
            ok = e.lookupTxn && ok;
            continue;
        }
        if (e.appliedRevision == e.revision || now < e.configDeadline)
            continue;
        if (!e.interval && !e.streaming && !e.configTxn && !e.sentRevision) {
            e.appliedRevision = e.revision;
            continue;
        }
        Writer config;
        const bool streaming = e.interval && !e.profile.onChange;
        if (streaming)
            config.fixed(1, rateBits(e.interval), 4);
        const auto msg = e.interval ? (streaming ? sensorConfig : onChangeConfig) : disableRequest;
        const bool wake = i == unsigned(SensorKind::Hall) || i == unsigned(SensorKind::Proximity);
        const uint32_t batchUs = streaming && e.batch > 1 ? e.interval * e.batch : 0;
        e.configTxn = send(e.uid, msg, wake, config.data, config.used, batchUs);
        e.configDeadline = deadline(now);
        if (e.configTxn)
            e.sentRevision = e.revision;
        else
            ok = false;
    }
    return ok;
}

bool DodgeSscQmi27::receive(QrtrAddress source, uint64_t generation, const uint8_t *p, size_t n)
{
    if (!online_ || !(source == remote_) || generation != generation_ || !p || n < 7 ||
        n - 7 != little(p + 5, 2))
        return false;
    const auto id = little(p + 3, 2);
    if (p[0] == 2 && id == clientRequest)
        return response(uint16_t(little(p + 1, 2)), p + 7, n - 7);
    return p[0] == 4 && id == clientReport && indication(p + 7, n - 7);
}

bool DodgeSscQmi27::response(uint16_t txn, const uint8_t *p, size_t n)
{
    Bytes out[4]{};
    if (!txn || !tlvs({p, n}, out, {2, 0x10, 0x11, 0}) || out[0].size != 4 ||
        (out[1].data && out[1].size != 8) || (out[2].data && out[2].size != 4))
        return false;
    const auto client = out[1].data ? little(out[1].data, 8) : 0;
    if (client && clientId_ && client != clientId_)
        return false;
    const bool ok = !little(out[0].data, 4) && (!out[2].data || !little(out[2].data, 4));
    for (auto &e : entries_) {
        if (e.lookupTxn == txn) {
            e.lookupTxn = 0;
        } else if (e.configTxn == txn) {
            e.configTxn = 0;
            if (ok) {
                e.appliedRevision = e.sentRevision;
                if (e.revision == e.sentRevision)
                    e.streaming = e.interval != 0;
                e.configDeadline = 0;
            }
        } else {
            continue;
        }
        if (ok && client)
            clientId_ = client;
        return ok;
    }
    return false;
}

bool DodgeSscQmi27::indication(const uint8_t *p, size_t n)
{
    Bytes out[4]{};
    if (!tlvs({p, n}, out, {1, 2, 0, 0}) || (out[0].data && out[0].size != 8) ||
        (clientId_ && out[0].data && clientId_ != little(out[0].data, 8)) ||
        out[1].size <= 2 || out[1].size > 1002 || little(out[1].data, 2) != out[1].size - 2)
        return false;

    const Bytes envelope{out[1].data + 2, out[1].size - 2};
    Reader reader(envelope);
    Field f{};
    Suid id{};
    while (reader.next(f)) {
        if (f.id == 1 && (f.wire != 2 || id.valid() || !readSuid(f.bytes, id)))
            return false;
    }
    if (!reader.valid() || !id.valid())
        return false;
    for (unsigned pass = 0; pass < 2; ++pass) {
        Reader events(envelope);
        bool seen = false;
        while (events.next(f)) {
            if (f.id != 2)
                continue;
            seen = true;
            Bytes payload{};
            uint32_t msg = 0;
            uint64_t time = 0;
            if (f.wire != 2 || !readEvent(f.bytes, msg, time, payload) ||
                !event(id, msg, time, payload.data, payload.size, pass != 0))
                return false;
        }
        if (!seen || !events.valid())
            return false;
    }
    return true;
}

bool DodgeSscQmi27::event(Suid uid, uint32_t id, uint64_t time, const uint8_t *p, size_t n, bool apply)
{
    if (uid == lookup) {
        if (id != suidEvent)
            return true;
        Reader reader({p, n});
        Field f{};
        Bytes name{};
        Suid first{};
        while (reader.next(f)) {
            if (f.id == 1 && f.wire == 2 && !name.data)
                name = f.bytes;
            else if (f.id == 2 && f.wire == 2) {
                Suid candidate{};
                if (!readSuid(f.bytes, candidate) || candidate == lookup)
                    return false;
                if (!first.valid())
                    first = candidate;
            } else if (f.id <= 2)
                return false;
        }
        if (!reader.valid() || !name.size)
            return false;
        if (apply) {
            for (unsigned i = 0; i < sensorCount; ++i) {
                auto &e = entries_[i];
                if ((localHall_ && i == unsigned(SensorKind::Hall)) || !matches(name, e.profile.dataType))
                    continue;
                if (!(e.uid == first)) {
                    discard(SensorKind(i));
                    e.uid = first;
                    e.configTxn = 0;
                    e.configDeadline = 0;
                    e.streaming = false;
                    e.sentRevision = e.appliedRevision = e.hardwareWatermark = 0;
                }
                break;
            }
        }
        return true;
    }

    for (unsigned i = 0; i < sensorCount; ++i) {
        auto &e = entries_[i];
        if (!(uid == e.uid))
            continue;
        const auto kind = SensorKind(i);
        if (id == physicalConfig) {
            Reader reader({p, n});
            Field f{};
            uint32_t watermark = 0;
            while (reader.next(f))
                if (f.id == 2 && f.wire == 0 && f.value <= UINT32_MAX)
                    watermark = uint32_t(f.value);
            if (reader.valid() && apply)
                e.hardwareWatermark = watermark;
            return reader.valid();
        }
        const bool stateSample = ((id == proximityEvent || id == proximityRecurrent) && kind == SensorKind::Proximity) ||
                                 (id == hallEvent && kind == SensorKind::Hall);
        if (!stateSample && (id != sensorEvent || kind == SensorKind::Hall || kind == SensorKind::Proximity))
            return true;
        RawSample sample{kind, 0, 0, time, {}, 0};
        if (!(stateSample ? switchSample({p, n}, sample) : samples({p, n}, sample)))
            return false;
        if (apply && e.interval && (e.streaming || e.configTxn))
            enqueue(sample);
        return true;
    }
    return true;
}

bool DodgeSscQmi27::pushLocalHall(bool closed, uint64_t hostNanoseconds)
{
    if (!localHall_ || !entries_[unsigned(SensorKind::Hall)].interval)
        return false;
    enqueue({SensorKind::Hall, 3, 1, hostNanoseconds, {uint32_t(closed)}, 0, true});
    return true;
}

void DodgeSscQmi27::enqueue(const RawSample &sample)
{
    if (used_ == fifoCapacity) {
        head_ = (head_ + 1) % fifoCapacity;
        --used_;
        ++dropped_;
    }
    fifo_[(head_ + used_) % fifoCapacity] = sample;
    ++used_;
}

void DodgeSscQmi27::discard(SensorKind kind)
{
    unsigned retained = 0;
    for (unsigned i = 0; i < used_; ++i) {
        const auto &item = fifo_[(head_ + i) % fifoCapacity];
        if (item.kind != kind)
            fifo_[(head_ + retained++) % fifoCapacity] = item;
    }
    used_ = retained;
}

bool DodgeSscQmi27::pop(RawSample &sample)
{
    if (!used_)
        return false;
    sample = fifo_[head_];
    head_ = (head_ + 1) % fifoCapacity;
    --used_;
    return true;
}

bool DodgeSscQmi27::setWatermark(unsigned watermark)
{
    if (!watermark || watermark > fifoCapacity)
        return false;
    watermark_ = watermark;
    return true;
}

bool DodgeSscQmi27::hasWakeEvent() const
{
    for (unsigned i = 0; i < used_; ++i) {
        const auto &sample = fifo_[(head_ + i) % fifoCapacity];
        if (sample.accuracy && (sample.kind == SensorKind::Hall || sample.kind == SensorKind::Proximity))
            return true;
    }
    return false;
}

Suid DodgeSscQmi27::suid(SensorKind kind) const
{
    return unsigned(kind) < sensorCount ? entries_[unsigned(kind)].uid : Suid{};
}

bool DodgeSscQmi27::configured(SensorKind kind) const
{
    if (unsigned(kind) >= sensorCount)
        return false;
    const auto &entry = entries_[unsigned(kind)];
    return entry.interval && ((localHall_ && kind == SensorKind::Hall) ||
                             (entry.streaming && entry.revision == entry.appliedRevision));
}

uint32_t DodgeSscQmi27::hardwareWatermark(SensorKind kind) const
{
    return unsigned(kind) < sensorCount ? entries_[unsigned(kind)].hardwareWatermark : 0;
}

} // namespace dodge::sensors
