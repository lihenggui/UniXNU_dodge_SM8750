// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeCoreMotionHid27.h"
#include "DodgeSensorsFusion27.h"
#include "DodgeSscQmi27.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace dodge::sensors;

namespace {

using Bytes = std::vector<uint8_t>;
constexpr QrtrAddress server{9, 53};
constexpr uint64_t client = 0x18273645abcdef01;
constexpr Suid lookup{0xabababababababab, 0xabababababababab};
constexpr const char *names[] = {"accel", "gyro", "mag", "ambient_light", "color", "proximity", "pressure", "hall"};
constexpr Suid uid(unsigned kind) { return {kind + 1, 0x150012932723}; }

void le(Bytes &out, uint64_t n, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        out.push_back(uint8_t(n >> (i * 8)));
}

uint64_t read(const uint8_t *bytes, unsigned width)
{
    uint64_t n = 0;
    for (unsigned i = 0; i < width; ++i)
        n |= uint64_t(bytes[i]) << (i * 8);
    return n;
}

void append(Bytes &out, const Bytes &bytes)
{
    out.insert(out.end(), bytes.begin(), bytes.end());
}

void varint(Bytes &out, uint64_t n)
{
    do {
        const auto part = uint8_t(n & 127);
        n >>= 7;
        out.push_back(part | (n ? 128 : 0));
    } while (n);
}

void varField(Bytes &out, unsigned tag, uint64_t n)
{
    varint(out, tag * 8);
    varint(out, n);
}

void bytesField(Bytes &out, unsigned tag, const Bytes &bytes)
{
    varint(out, tag * 8 + 2);
    varint(out, bytes.size());
    append(out, bytes);
}

Bytes encodeUid(Suid id)
{
    Bytes bytes{9};
    le(bytes, id.low, 8);
    bytes.push_back(17);
    le(bytes, id.high, 8);
    return bytes;
}

Bytes event(uint32_t id, uint64_t timestamp, const Bytes &payload)
{
    Bytes bytes{0x0d};
    le(bytes, id, 4);
    bytes.push_back(0x11);
    le(bytes, timestamp, 8);
    bytesField(bytes, 3, payload);
    return bytes;
}

Bytes qmi(unsigned type, uint16_t txn, uint16_t id, const Bytes &tlvs)
{
    Bytes bytes{uint8_t(type)};
    le(bytes, txn, 2);
    le(bytes, id, 2);
    le(bytes, tlvs.size(), 2);
    append(bytes, tlvs);
    return bytes;
}

Bytes report(Suid id, const std::vector<Bytes> &events, uint64_t clientId = client)
{
    Bytes message;
    bytesField(message, 1, encodeUid(id));
    for (const auto &ev : events)
        bytesField(message, 2, ev);
    Bytes tlv{1, 8, 0};
    le(tlv, clientId, 8);
    tlv.push_back(2);
    le(tlv, message.size() + 2, 2);
    le(tlv, message.size(), 2);
    append(tlv, message);
    return qmi(4, 0, 0x21, tlv);
}

Bytes suidReport(unsigned kind, Suid id, const char *name)
{
    Bytes payload;
    bytesField(payload, 1, Bytes(name, name + std::strlen(name)));
    if (id.valid()) {
        bytesField(payload, 2, encodeUid(id));
        bytesField(payload, 2, encodeUid({kind + 100, 900}));
    }
    return report(lookup, {event(768, 1, payload)});
}

uint32_t bits(float x)
{
    uint32_t raw;
    std::memcpy(&raw, &x, sizeof(raw));
    return raw;
}

Bytes values(std::initializer_list<float> floats, bool packed, unsigned accuracy = 3)
{
    Bytes samples, data;
    for (float f : floats) {
        if (!packed)
            samples.push_back(0x0d);
        le(packed ? data : samples, bits(f), 4);
    }
    if (packed)
        bytesField(samples, 1, data);
    varField(samples, 2, accuracy);
    return samples;
}

struct Wire {
    std::vector<Bytes> sent;
    bool fail = false;
    SscQrtrIo io{this, send};

    static bool send(void *ctx, QrtrAddress address, const uint8_t *data, size_t size)
    {
        auto &w = *static_cast<Wire *>(ctx);
        assert(address == server && size >= 45 && data[0] == 0);
        assert(read(data + 3, 2) == 0x20 && read(data + 5, 2) == size - 7);
        assert(data[7] == 1 && read(data + 8, 2) == size - 10 && read(data + 10, 2) == size - 12);
        assert(data[12] == 0x0a && data[13] == 18 && data[32] == 0x15);
        if (!w.fail)
            w.sent.emplace_back(data, data + size);
        return !w.fail;
    }

    uint32_t message(unsigned i) const
    {
        return uint32_t(read(sent.at(i).data() + 33, 4));
    }

    bool ack(DodgeSscQmi27 &ssc, unsigned index, bool ok = true)
    {
        const auto &request = sent.at(index);
        Bytes tlvs{2, 4, 0, uint8_t(!ok), 0, uint8_t(!ok), 0, 0x10, 8, 0};
        le(tlvs, client, 8);
        const auto response = qmi(2, uint16_t(read(request.data() + 1, 2)), 0x20, tlvs);
        return receive(ssc, response);
    }

    static bool receive(DodgeSscQmi27 &ssc, const Bytes &packet)
    {
        return ssc.receive(server, ssc.generation(), packet.data(), packet.size());
    }

    void discover(DodgeSscQmi27 &ssc, unsigned count = sensorCount, uint64_t now = 0)
    {
        const unsigned first = sent.size();
        assert(ssc.serviceArrived(400, 1, server) && ssc.service(now));
        assert(sent.size() == first + count);
        for (unsigned i = 0; i < count; ++i) {
            assert(message(first + i) == 512);
            assert(read(sent[first + i].data() + 15, 8) == lookup.low);
            assert(ack(ssc, first + i));
            assert(receive(ssc, suidReport(i, uid(i), names[i])));
            assert(ssc.suid(SensorKind(i)) == uid(i));
        }
    }
};

struct HidSink {
    bool blocked = false;
    std::vector<SensorSample> samples;
    std::vector<HidReport> reports;
    HidEventSink io{this, publish};

    static bool publish(void *ctx, const SensorSample &sample, HidUsage usage, const HidReport &report)
    {
        auto &sink = *static_cast<HidSink *>(ctx);
        if (sink.blocked)
            return false;
        if (!sink.samples.empty())
            assert(sample.timestampNs > sink.samples.back().timestampNs);
        assert(read(report.data + 4, 2) == usage.page);
        assert(read(report.data + 6, 2) == usage.usage);
        assert(read(report.data + 8, 8) == sample.timestampNs);
        assert(report.data[0] == unsigned(sample.kind) + 1);
        assert(report.data[1] == sample.count && report.data[2] == sample.accuracy &&
               report.data[3] == sample.flags);
        for (unsigned i = 0; i < sample.count; ++i)
            assert(read(report.data + 16 + i * 4, 4) == uint32_t(sample.values[i]));
        sink.samples.push_back(sample);
        sink.reports.push_back(report);
        return true;
    }
};

void discoveryAndBatchConfiguration()
{
    Wire wire;
    DodgeSscQmi27 ssc(wire.io, false);
    assert(!ssc.serviceArrived(401, 1, server) && !ssc.serviceArrived(400, 2, server));
    assert(!ssc.service(0));
    assert(ssc.configure(SensorKind::Accel, 10000, 4));
    assert(ssc.configure(SensorKind::Proximity, 50000, 1));
    assert(!ssc.configure(SensorKind::Gyro, 100, 1));
    assert(!ssc.configure(SensorKind::Gyro, 1000, 65));
    wire.discover(ssc);
    assert(ssc.service(1));
    assert(wire.sent.size() == 10 && wire.message(8) == 513 && wire.message(9) == 514);
    const auto &tx = wire.sent[8];
    const Bytes requestTail{0x1a, 0x04, 0x08, 0x01, 0x10, 0x01, 0x22, 0x0d,
                            0x0a, 0x04, 0x08, 0xc0, 0xb8, 0x02,
                            0x12, 0x05, 0x0d, 0, 0, 0xc8, 0x42};
    assert(Bytes(tx.begin() + 37, tx.end()) == requestTail);
    assert(!ssc.configured(SensorKind::Accel) && wire.ack(ssc, 8) && wire.ack(ssc, 9));
    assert(ssc.configured(SensorKind::Accel) && ssc.configured(SensorKind::Proximity));
    assert(!wire.ack(ssc, 8));
    assert(Wire::receive(ssc, report(uid(0), {event(768, 10, {0x10, 0x04})})));
    assert(ssc.hardwareWatermark(SensorKind::Accel) == 4);
    assert(ssc.configure(SensorKind::Accel, 0, 1) && ssc.service(2));
    assert(wire.message(10) == 10 && wire.ack(ssc, 10) && !ssc.configured(SensorKind::Accel));
}

void restartAndRetry()
{
    Wire wire;
    DodgeSscQmi27 ssc(wire.io);
    assert(ssc.configure(SensorKind::Accel, 5000, 2));
    assert(ssc.configure(SensorKind::Hall, 10000, 1));
    wire.discover(ssc, 7);
    assert(ssc.service(1) && wire.message(7) == 513 && !wire.ack(ssc, 7, false));
    assert(ssc.service(1000) && wire.sent.size() == 8);
    assert(ssc.service(1001) && wire.sent.size() == 9 && wire.ack(ssc, 8));
    const auto first = report(uid(0), {event(1025, 20, values({1, 2, 3}, true))});
    assert(Wire::receive(ssc, first) && ssc.pushLocalHall(true, 50) && ssc.queued() == 2);
    const auto generation = ssc.generation();
    ssc.serviceRemoved({server.node + 1, server.port});
    assert(ssc.generation() == generation);
    ssc.serviceRemoved(server);
    assert(ssc.generation() == generation + 1 && !ssc.suid(SensorKind::Accel).valid());
    RawSample hall{};
    assert(ssc.queued() == 1 && ssc.pop(hall) && hall.hostClock && hall.kind == SensorKind::Hall);
    assert(!ssc.configured(SensorKind::Accel) && ssc.configured(SensorKind::Hall));
    assert(ssc.serviceArrived(400, 1, server));
    assert(!ssc.receive(server, generation, first.data(), first.size()));
    wire.fail = true;
    assert(!ssc.service(1100) && wire.sent.size() == 9);
    wire.fail = false;
    assert(ssc.service(2099) && wire.sent.size() == 9);
    wire.discover(ssc, 7, 2100);
    assert(Wire::receive(ssc, suidReport(0, {900, 901}, "accel")));
    assert(ssc.service(2101) && wire.ack(ssc, 16));
    assert(ssc.configured(SensorKind::Accel) && ssc.suid(SensorKind::Accel) == (Suid{900, 901}));
    assert(Wire::receive(ssc, suidReport(0, {}, "accel")) && !ssc.configured(SensorKind::Accel));
}

void malformedAndOverflow()
{
    Wire wire;
    DodgeSscQmi27 ssc(wire.io);
    assert(ssc.configure(SensorKind::Accel, 5000, 4));
    wire.discover(ssc, 7);
    assert(ssc.service(1) && wire.ack(ssc, 7));
    assert(ssc.setWatermark(4) && !ssc.setWatermark(65));
    const auto good = event(1025, 10, values({100, 0, 0}, true));
    const auto bad = event(1025, 11, {0x0a, 0x02, 0, 0, 0x10, 0x03});
    const auto malformed = report(uid(0), {good, bad});
    assert(!Wire::receive(ssc, malformed) && !ssc.queued());
    const auto packet = report(uid(0), {good});
    for (size_t i = 0; i < packet.size(); ++i)
        assert(!ssc.receive(server, ssc.generation(), packet.data(), i));
    assert(!Wire::receive(ssc, report(uid(0), {good}, client + 1)));
    const auto missingTimestamp = report(uid(0), {{0x0d, 1, 4, 0, 0, 0x1a, 0}});
    assert(!Wire::receive(ssc, missingTimestamp));
    assert(!ssc.receive({9, 54}, ssc.generation(), packet.data(), packet.size()));
    for (unsigned n = 0; n < 80; ++n) {
        assert(Wire::receive(ssc, report(uid(0), {event(1025, n, values({1, 2, 3}, n % 2))})));
        assert(ssc.batchReady() == (n >= 3));
    }
    assert(ssc.queued() == fifoCapacity && ssc.dropped() == 16);
    for (unsigned n = 16; n < 80; ++n) {
        RawSample sample{};
        assert(ssc.pop(sample) && sample.timestamp == n && sample.data[2] == bits(3));
    }
    assert(!ssc.batchReady());
}

void axisCalibrationAndClock()
{
    DodgeSensorsFusion27 fusion;
    RawSample raw{SensorKind::Accel, 3, 3, qtimerHz + 1, {0, bits(9.80665f), 0}, 0};
    SensorSample sample{};
    assert(!fusion.convert(raw, sample));
    fusion.setClockAnchor(1, 1000);
    assert(fusion.convert(raw, sample));
    assert(sample.timestampNs == 1000001000 && sample.values[0] == 0 && sample.values[1] == -fixedOne);
    raw.kind = SensorKind::Gyro;
    raw.timestamp = 0;
    raw.data[0] = bits(1.5f);
    raw.data[1] = bits(2.0f);
    raw.data[2] = bits(-3.0f);
    AxisCalibration calibration{{{0, -1, 0}, {1, 0, 0}, {0, 0, 1}},
                                {fixedOne / 2, 0, 0}, {2 * fixedOne, fixedOne, fixedOne}};
    assert(fusion.setCalibration(raw.kind, calibration));
    assert(fusion.convert(raw, sample) && sample.timestampNs == 948 &&
           sample.values[0] == -2 * fixedOne && sample.values[1] == 2 * fixedOne &&
           sample.values[2] == -3 * fixedOne);
    calibration.portrait[2][0] = 1;
    assert(!fusion.setCalibration(raw.kind, calibration));
    raw.kind = SensorKind::Mag;
    assert(fusion.convert(raw, sample) && sample.values[0] == 98304 && sample.values[2] == -196608);
    raw.data[0] = 0x7fc00000;
    assert(!fusion.convert(raw, sample));
    raw.timestamp = UINT64_MAX;
    raw.data[0] = 0;
    assert(!fusion.convert(raw, sample));
    fusion.resetClock();
    raw.timestamp = 1;
    assert(!fusion.convert(raw, sample));
}

void allSensorsThroughHid()
{
    Wire wire;
    HidSink sink;
    DodgeSscQmi27 ssc(wire.io, false);
    DodgeCoreMotionHid27 hid(SensorMode::Device, sink.io, &ssc);
    for (unsigned i = 0; i < sensorCount; ++i)
        assert(hid.setReportInterval(SensorKind(i), 50000, 1));
    wire.discover(ssc);
    assert(ssc.service(1));
    for (unsigned i = 0; i < sensorCount; ++i)
        assert(wire.ack(ssc, sensorCount + i));
    assert(!hid.setClockAnchor(0, 0, 0) && hid.setClockAnchor(ssc.generation(), 0, 1000000000));
    assert(hid.setFlicker(120000, 1000000000));
    assert(!hid.setFlicker(90000, 999999999));
    const std::array<Bytes, sensorCount> payloads{
        values({0, 9.80665f, 0}, true), values({-1, 2, 3}, false),
        values({20, -30, 40}, true), values({123.5f}, false),
        values({123.5f, 6500, 0.3125, 0.328125, 1, 2, 3}, true),
        {8, 1, 16, 0x81, 0x02, 24, 3}, values({1013.25f}, false), {8, 1, 16, 3},
    };
    assert(ssc.setWatermark(8));
    for (unsigned i = 0; i < sensorCount; ++i) {
        const unsigned id = i == unsigned(SensorKind::Proximity) ? 769 :
                            i == unsigned(SensorKind::Hall) ? 770 : 1025;
        assert(Wire::receive(ssc, report(uid(i), {event(id, qtimerHz / 2, payloads[i])})));
        if (i < unsigned(SensorKind::Proximity))
            assert(hid.drain() == 0);
    }
    sink.blocked = true;
    assert(hid.drain() == 0);
    sink.blocked = false;
    assert(hid.drain() == sensorCount && sink.samples.size() == sensorCount);
    assert(sink.samples[0].timestampNs == 1500000000 && sink.samples[7].timestampNs == 1500000007);
    assert(sink.samples[0].values[1] == -fixedOne && sink.samples[1].values[0] == -fixedOne);
    assert(sink.samples[2].values[1] == -30 * fixedOne && sink.samples[3].values[0] == 123500);
    assert(sink.samples[4].values[0] == 6500 && sink.samples[4].values[1] == 20480 &&
           sink.samples[4].values[2] == 21504 && sink.samples[4].values[3] == 120000 &&
           sink.samples[4].flags == flickerValidFlag);
    assert(sink.samples[5].values[0] == 1 && sink.samples[5].values[1] == 0x0440 &&
           sink.samples[5].values[2] == 257);
    assert(sink.samples[6].values[0] == 101325 && sink.samples[7].values[0] == 1);
    assert(read(sink.reports[6].data + 4, 4) == 0x00310020);
    assert(read(sink.reports[7].data + 4, 4) == 0x0001ff09);
    assert(hid.setFlicker(100000, 1600000000));
    assert(hid.drain() == 1 && sink.samples.back().values[3] == 100000);
    assert(Wire::receive(ssc, report(uid(7), {event(770, qtimerHz, payloads[7]),
                                             event(770, qtimerHz + 1, {8, 0, 16, 3})})));
    assert(hid.drain(true) == 1 && sink.samples.back().values[0] == 0);
    assert(Wire::receive(ssc, report(uid(4), {event(1025, 2 * qtimerHz, payloads[4])})));
    assert(hid.drain(true) == 1 && sink.samples.back().flags == 0);
}

void localHallWakeAndTimestampRecovery()
{
    Wire wire;
    HidSink sink;
    DodgeSscQmi27 ssc(wire.io);
    DodgeCoreMotionHid27 hid(SensorMode::Device, sink.io, &ssc);
    assert(hid.setReportInterval(SensorKind::Accel, 1) && hid.setReportInterval(SensorKind::Hall, 1));
    wire.discover(ssc, 7);
    assert(ssc.service(1) && wire.ack(ssc, 7));
    const auto msg = report(uid(0), {event(1025, qtimerHz, values({0, 1, 0}, true)),
                                    event(1025, qtimerHz + 1, values({0, 1, 0}, true))});
    assert(hid.setClockAnchor(ssc.generation(), 0, 0) && Wire::receive(ssc, msg) && hid.drain() == 1);
    assert(ssc.setWatermark(fifoCapacity));
    assert(ssc.pushLocalHall(true, 1000000001));
    ssc.subsystemRestart();
    assert(hid.drain() == 1 && sink.samples.back().values[0] == 1);
    assert(ssc.pushLocalHall(true, 1000000002) && ssc.pushLocalHall(false, 1000000003));
    assert(hid.drain() == 1 && sink.samples.back().values[0] == 0);
    wire.discover(ssc, 7);
    assert(ssc.service(1) && wire.ack(ssc, 15));
    assert(Wire::receive(ssc, msg) && hid.drain(true) == 0);
    assert(hid.setClockAnchor(ssc.generation(), qtimerHz, 20));
    assert(Wire::receive(ssc, msg) && hid.drain(true) == 1);
    assert(sink.samples.back().timestampNs == 1000000004);
}

void qemuIdleAndSynthetic()
{
    HidSink sink;
    DodgeCoreMotionHid27 idle(SensorMode::QemuIdle, sink.io);
    assert(idle.setReportInterval(SensorKind::Accel, 1000));
    assert(idle.tick(1) == 0 && idle.drain(true) == 0);
    DodgeCoreMotionHid27 qemu(SensorMode::QemuSynthetic, sink.io);
    for (unsigned i = 0; i < sensorCount; ++i)
        assert(qemu.setReportInterval(SensorKind(i), 1));
    assert(!qemu.setClockAnchor(1, 0, 0) && !qemu.setFlicker(120000, 0));
    assert(qemu.tick(0) == 6 && qemu.tick(4999999) == 0 && qemu.tick(5000000) == 2);
    assert(qemu.setReportInterval(SensorKind::Accel, 0) && qemu.tick(10000000) == 1);
    for (const auto &sample : sink.samples)
        assert((sample.flags & syntheticFlag) && sample.kind != SensorKind::Proximity && sample.kind != SensorKind::Hall);
    assert(qemu.clampInterval(SensorKind::Mag, 4) == 20000 &&
           qemu.clampInterval(SensorKind::Als, UINT32_MAX) == 1000000 &&
           qemu.clampInterval(SensorKind::Accel, 0) == 0);
    HidReport report{};
    assert(!qemu.serialize({SensorKind::Hall, 3, 1, syntheticFlag, 0, {1}}, report));
    assert(!qemu.serialize({SensorKind::Gyro, 3, 4, 0, 0, {}}, report));
}

} // namespace

int main()
{
    constexpr struct { const char *name; void (*run)(); } cases[] = {
        {"QRTR service and SUID discovery, QMI config and hardware watermark", discoveryAndBatchConfiguration},
        {"SLPI SSR, late-generation rejection, retries and SUID replacement", restartAndRetry},
        {"Malformed QMI and protobuf rejection and FIFO overflow", malformedAndOverflow},
        {"Apple portrait matrix, per-axis calibration and QTimer conversion", axisCalibrationAndClock},
        {"All eight sensor types through CoreMotion HID serialization", allSensorsThroughHid},
        {"Local Hall sleep/wake, rate clamping and monotonic SSR timestamps", localHallWakeAndTimestampRecovery},
        {"QEMU idle and flagged synthetic reports without cover or proximity", qemuIdleAndSynthetic},
    };
    unsigned passed = 0;
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
        ++passed;
    }
    std::printf("RESULT %u/%zu\n", passed, sizeof(cases) / sizeof(*cases));
}
