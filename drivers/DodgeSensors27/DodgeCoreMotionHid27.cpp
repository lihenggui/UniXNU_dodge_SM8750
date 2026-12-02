// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeCoreMotionHid27.h"

namespace dodge::sensors {
namespace {

constexpr uint16_t appleVendor = 0xff00;
constexpr uint16_t smartCover = 0xff09;
constexpr uint16_t sensorsPage = 0x0020;
constexpr HidUsage usages[] = {
    {appleVendor, 0x0003}, {appleVendor, 0x0009}, {appleVendor, 0x000a},
    {appleVendor, 0x0004}, {appleVendor, 0x0004}, {appleVendor, 0x0008},
    {sensorsPage, 0x0031}, {smartCover, 0x0001},
};

struct ReportPolicy {
    uint32_t minimumUs;
    uint32_t maximumUs;
    uint8_t values;
    bool onChange;
};

constexpr ReportPolicy policy[] = {
    {5000, 100000, 3, false}, {5000, 100000, 3, false}, {20000, 100000, 3, false},
    {100000, 1000000, 1, false}, {100000, 1000000, 4, false}, {10000, 1000000, 3, true},
    {20000, 1000000, 1, false}, {10000, 1000000, 1, true},
};
static_assert(sizeof(usages) / sizeof(*usages) == sensorCount);
static_assert(sizeof(policy) / sizeof(*policy) == sensorCount);

void put(uint8_t *out, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        out[i] = uint8_t(value >> (i * 8));
}

SensorSample synthetic(SensorKind kind, uint64_t now)
{
    SensorSample sample{kind, 0, policy[unsigned(kind)].values, syntheticFlag, now, {}};
    if (kind == SensorKind::Accel)
        sample.values[1] = -fixedOne;
    else if (kind == SensorKind::Als)
        sample.values[0] = 100000;
    else if (kind == SensorKind::ColorFlicker) {
        sample.values[0] = 6500;
        sample.values[1] = 20493;
        sample.values[2] = 21561;
    } else if (kind == SensorKind::Barometer)
        sample.values[0] = 101325;
    return sample;
}

} // namespace

DodgeCoreMotionHid27::DodgeCoreMotionHid27(SensorMode mode, HidEventSink sink, DodgeSscQmi27 *transport)
    : mode_(mode), sink_(sink), transport_(transport) {}

HidUsage DodgeCoreMotionHid27::usage(SensorKind kind)
{
    return unsigned(kind) < sensorCount ? usages[unsigned(kind)] : HidUsage{};
}

uint32_t DodgeCoreMotionHid27::clampInterval(SensorKind kind, uint32_t us)
{
    if (!us || unsigned(kind) >= sensorCount)
        return 0;
    const auto &p = policy[unsigned(kind)];
    if (us < p.minimumUs)
        return p.minimumUs;
    return us > p.maximumUs ? p.maximumUs : us;
}

bool DodgeCoreMotionHid27::serialize(const SensorSample &sample, HidReport &out)
{
    const auto i = unsigned(sample.kind);
    if (i >= sensorCount || sample.count != policy[i].values || sample.accuracy > 3 ||
        (sample.flags & ~(syntheticFlag | flickerValidFlag)) ||
        ((sample.flags & flickerValidFlag) && sample.kind != SensorKind::ColorFlicker) ||
        (policy[i].onChange && (!sample.accuracy || sample.flags || unsigned(sample.values[0]) > 1)))
        return false;

    out = {};
    out.data[0] = uint8_t(i + 1);
    out.data[1] = sample.count;
    out.data[2] = sample.accuracy;
    out.data[3] = sample.flags;
    put(out.data + 4, usages[i].page, 2);
    put(out.data + 6, usages[i].usage, 2);
    put(out.data + 8, sample.timestampNs, 8);
    for (unsigned j = 0; j < sample.count; ++j)
        put(out.data + 16 + j * 4, uint32_t(sample.values[j]), 4);
    return true;
}

bool DodgeCoreMotionHid27::setReportInterval(SensorKind kind, uint32_t us, unsigned batchSamples)
{
    const unsigned i = unsigned(kind);
    if (i >= sensorCount || !batchSamples || batchSamples > fifoCapacity)
        return false;
    const auto interval = clampInterval(kind, us);
    if (mode_ == SensorMode::Device && (!transport_ || !transport_->configure(kind, interval, batchSamples)))
        return false;
    if (interval != streams_[i].interval) {
        streams_[i] = {};
        streams_[i].interval = interval;
        if (hasPending_ && pending_.kind == kind)
            hasPending_ = false;
        if (kind == SensorKind::ColorFlicker)
            hasColor_ = hasPendingFlicker_ = false;
    }
    return true;
}

void DodgeCoreMotionHid27::syncGeneration()
{
    if (!transport_ || generation_ == transport_->generation())
        return;
    generation_ = transport_->generation();
    anchored_ = false;
    fusion_.resetClock();
    hasPending_ = false;
    hasColor_ = hasPendingFlicker_ = false;
    for (auto &stream : streams_)
        stream.sent = false;
}

bool DodgeCoreMotionHid27::setClockAnchor(uint64_t generation, uint64_t ticks, uint64_t ns)
{
    syncGeneration();
    if (mode_ != SensorMode::Device || !transport_ || generation != generation_)
        return false;
    fusion_.setClockAnchor(ticks, ns);
    anchored_ = true;
    return true;
}

bool DodgeCoreMotionHid27::setFlicker(uint32_t milliHz, uint64_t hostNanoseconds)
{
    syncGeneration();
    if (mode_ != SensorMode::Device || !fusion_.setFlicker(milliHz, hostNanoseconds))
        return false;
    if (hasColor_ && hostNanoseconds >= lastColor_.timestampNs &&
        hostNanoseconds - lastColor_.timestampNs <= colorCorrelationWindowNs) {
        pendingFlicker_ = lastColor_;
        pendingFlicker_.timestampNs = hostNanoseconds;
        pendingFlicker_.values[3] = int32_t(milliHz);
        pendingFlicker_.flags |= flickerValidFlag;
        hasPendingFlicker_ = true;
    }
    return true;
}

bool DodgeCoreMotionHid27::setCalibration(SensorKind kind, const AxisCalibration &calibration)
{
    return fusion_.setCalibration(kind, calibration);
}

bool DodgeCoreMotionHid27::publish(SensorSample sample, bool &sent)
{
    sent = false;
    const auto i = unsigned(sample.kind);
    auto &stream = streams_[i];
    const auto sourceTime = sample.timestampNs;
    if (!stream.interval || (stream.sent && sourceTime <= stream.lastSource))
        return true;
    if (policy[i].onChange ? stream.stateKnown && sample.values[0] == stream.state :
        stream.sent && sourceTime - stream.lastSource < uint64_t(stream.interval) * 1000)
        return true;
    if (timestampValid_ && sourceTime <= lastTimestamp_) {
        if (lastTimestamp_ == UINT64_MAX)
            return true;
        sample.timestampNs = lastTimestamp_ + 1;
    }
    HidReport report{};
    const auto id = usage(sample.kind);
    if (!sink_.publish || !serialize(sample, report) || !sink_.publish(sink_.context, sample, id, report))
        return false;
    stream.lastSource = sourceTime;
    stream.state = sample.values[0];
    stream.stateKnown = true;
    stream.sent = true;
    lastTimestamp_ = sample.timestampNs;
    timestampValid_ = sent = true;
    return true;
}

unsigned DodgeCoreMotionHid27::drain(bool flush)
{
    if (mode_ != SensorMode::Device || !transport_)
        return 0;
    syncGeneration();
    const bool drainFifo = hasPending_ || flush || transport_->batchReady() || transport_->hasWakeEvent();
    if (!drainFifo && !hasPendingFlicker_)
        return 0;
    unsigned delivered = 0;
    if (hasPending_) {
        bool sent;
        if (!publish(pending_, sent))
            return delivered;
        hasPending_ = false;
        delivered += sent;
    }
    RawSample raw{};
    while (drainFifo && transport_->pop(raw)) {
        if (!anchored_ && !raw.hostClock)
            continue;
        SensorSample sample{};
        if (!fusion_.convert(raw, sample))
            continue;
        if (sample.kind == SensorKind::ColorFlicker &&
            (!hasColor_ || sample.timestampNs >= lastColor_.timestampNs)) {
            lastColor_ = sample;
            hasColor_ = true;
        }
        bool sent;
        if (!publish(sample, sent)) {
            pending_ = sample;
            hasPending_ = true;
            break;
        }
        delivered += sent;
    }
    if (!hasPending_ && hasPendingFlicker_) {
        bool sent;
        if (publish(pendingFlicker_, sent)) {
            hasPendingFlicker_ = false;
            delivered += sent;
        }
    }
    return delivered;
}

unsigned DodgeCoreMotionHid27::tick(uint64_t now)
{
    if (mode_ != SensorMode::QemuSynthetic)
        return 0;
    unsigned delivered = 0;
    for (unsigned i = 0; i < sensorCount; ++i) {
        if (policy[i].onChange)
            continue;
        bool sent;
        if (!publish(synthetic(SensorKind(i), now), sent))
            break;
        delivered += sent;
    }
    return delivered;
}

} // namespace dodge::sensors
