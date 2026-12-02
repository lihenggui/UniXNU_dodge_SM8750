// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeSoundWireAwinic27.h"

namespace dodge::audio {
namespace {

constexpr uint8_t addresses[] = {0x34, 0x35};
constexpr uint64_t wcd939xRx = 0x0e01170224;
constexpr uint64_t wcd939xTx = 0x0e01170223;
constexpr uint32_t rampStep = (unityGain + gainRampFrames - 1) / gainRampFrames;

uint32_t minimum(uint32_t a, uint32_t b)
{
    return a < b ? a : b;
}

uint32_t ramp(uint32_t current, uint32_t target)
{
    if (current < target)
        return current + minimum(target - current, rampStep);
    return current - minimum(current - target, rampStep);
}

} // namespace

DodgeSoundWireAwinic27::DodgeSoundWireAwinic27(SoundWireIo io, uint8_t earpieceChannel)
    : io_(io), earpieceChannel_(earpieceChannel) {}

bool DodgeSoundWireAwinic27::start()
{
    if (powered_)
        return true;
    if (earpieceChannel_ >= playbackChannels || !io_.power || !io_.enumerate || !io_.routePorts ||
        !io_.ampEnable || !io_.micBias)
        return false;
    if (!io_.power(io_.context, true)) {
        (void)io_.power(io_.context, false);
        return false;
    }
    powered_ = true;
    uint8_t txDevNum = 0;
    if (io_.enumerate(io_.context, SoundWireMaster::Rx, wcd939xRx, rxDevNum_) &&
        rxDevNum_ && rxDevNum_ <= 11 &&
        io_.enumerate(io_.context, SoundWireMaster::Va, wcd939xTx, txDevNum) &&
        txDevNum && txDevNum <= 11 && io_.micBias(io_.context, matrix_.biasMask) &&
        serviceOutput())
        return true;
    shutdown();
    return false;
}

void DodgeSoundWireAwinic27::shutdown()
{
    if (powered_) {
        for (const auto address : addresses)
            (void)io_.ampEnable(io_.context, address, false);
        if (rxDevNum_ && rxDevNum_ <= 11)
            (void)io_.routePorts(io_.context, rxDevNum_, OutputRoute::Off);
        (void)io_.micBias(io_.context, 0);
        (void)io_.power(io_.context, false);
    }
    powered_ = false;
    rxDevNum_ = 0;
    output_ = OutputRoute::Off;
    gain_ = {};
    invalidateTelemetry();
    clearHistory();
}

bool DodgeSoundWireAwinic27::calibrate(unsigned channel, AmpCalibration c)
{
    if (powered_ || channel >= playbackChannels || !c.trimQ16 || c.trimQ16 > 2 * unityGain ||
        !c.ceilingQ16 || c.ceilingQ16 > unityGain || !c.excursionLimitMicrometers ||
        c.thermalStartMilliC < 0 || c.thermalStopMilliC > 200000 ||
        c.thermalStartMilliC >= c.thermalStopMilliC)
        return false;
    calibration_[channel] = c;
    return true;
}

bool DodgeSoundWireAwinic27::setTelemetry(unsigned channel, AmpTelemetry telemetry)
{
    if (channel >= playbackChannels)
        return false;
    if (telemetry_[channel].valid && telemetry.hostNanoseconds < telemetry_[channel].hostNanoseconds)
        return false;
    if (telemetry.temperatureMilliC < -60000 || telemetry.temperatureMilliC > 200000)
        telemetry.valid = false;
    telemetry_[channel] = telemetry;
    return telemetry.valid;
}

void DodgeSoundWireAwinic27::invalidateTelemetry()
{
    for (auto &sample : telemetry_)
        sample.valid = false;
}

void DodgeSoundWireAwinic27::expireTelemetry(uint64_t now)
{
    constexpr uint64_t telemetryTimeoutNs = 250000000;
    for (auto &sample : telemetry_)
        if (now < sample.hostNanoseconds || now - sample.hostNanoseconds > telemetryTimeoutNs)
            sample.valid = false;
}

uint8_t DodgeSoundWireAwinic27::channelMask(OutputRoute output) const
{
    if (output == OutputRoute::Stereo)
        return 3;
    if (output == OutputRoute::Earpiece && earpieceChannel_ < playbackChannels)
        return uint8_t(1u << earpieceChannel_);
    return 0;
}

bool DodgeSoundWireAwinic27::applyOutput(OutputRoute output)
{
    const uint8_t mask = channelMask(output);
    for (const auto address : addresses)
        if (!io_.ampEnable(io_.context, address, false))
            return false;
    if (!io_.routePorts(io_.context, rxDevNum_, output))
        return false;
    for (unsigned c = 0; c < playbackChannels; ++c) {
        if ((mask & (1u << c)) && (!calibration_[c].trimQ16 ||
                                   !io_.ampEnable(io_.context, addresses[c], true)))
            return false;
    }
    output_ = output;
    return true;
}

bool DodgeSoundWireAwinic27::setOutput(OutputRoute output)
{
    if (output != OutputRoute::Off && output != OutputRoute::Stereo && output != OutputRoute::Earpiece)
        return false;
    requested_ = output;
    return true;
}

bool DodgeSoundWireAwinic27::serviceOutput()
{
    if (!powered_ || requested_ == output_ || !quiet())
        return true;
    if (applyOutput(requested_))
        return true;
    shutdown();
    return false;
}

void DodgeSoundWireAwinic27::clearHistory()
{
    for (auto &frame : history_)
        for (auto &sample : frame)
            sample = 0;
    cursor_ = 0;
}

bool DodgeSoundWireAwinic27::setCapture(const MicrophoneMatrix &matrix)
{
    if ((matrix.biasMask & ~0x0fu) ||
        (matrix.route != CaptureRoute::Raw && matrix.route != CaptureRoute::VoiceBeam))
        return false;
    unsigned weights = 0;
    for (unsigned i = 0; i < captureChannels; ++i) {
        const auto w = matrix.beamWeightQ16[i];
        if (matrix.gainQ16[i] > 4 * unityGain || matrix.delayFrames[i] >= historyFrames ||
            w < -int32_t(unityGain) || w > int32_t(unityGain))
            return false;
        if (matrix.biasMask & (1u << i))
            weights += unsigned(w < 0 ? -w : w);
    }
    if (matrix.route == CaptureRoute::VoiceBeam && (!weights || weights > unityGain))
        return false;
    if (powered_ && !io_.micBias(io_.context, matrix.biasMask)) {
        if (!io_.micBias(io_.context, matrix_.biasMask))
            shutdown();
        return false;
    }
    matrix_ = matrix;
    clearHistory();
    return true;
}

bool DodgeSoundWireAwinic27::setVolume(uint32_t q16)
{
    if (q16 > unityGain)
        return false;
    volume_ = q16;
    return true;
}

uint32_t DodgeSoundWireAwinic27::protection(unsigned channel) const
{
    const auto &c = calibration_[channel];
    const auto &t = telemetry_[channel];
    if (!c.trimQ16 || !t.valid || t.temperatureMilliC >= c.thermalStopMilliC)
        return 0;
    uint32_t ceiling = c.ceilingQ16;
    if (t.temperatureMilliC > c.thermalStartMilliC)
        ceiling = uint32_t(uint64_t(ceiling) * (c.thermalStopMilliC - t.temperatureMilliC) /
                           (c.thermalStopMilliC - c.thermalStartMilliC));
    if (t.excursionMicrometers > c.excursionLimitMicrometers)
        ceiling = uint32_t(uint64_t(ceiling) * c.excursionLimitMicrometers / t.excursionMicrometers);
    return ceiling;
}

int32_t DodgeSoundWireAwinic27::clampPcm(int64_t pcm)
{
    if (pcm < pcm24Min)
        return pcm24Min;
    if (pcm > pcm24Max)
        return pcm24Max;
    return int32_t(pcm);
}

void DodgeSoundWireAwinic27::render(const int32_t *pcm, int32_t *out, unsigned frames)
{
    gain_ = renderPending(pcm, out, frames);
}

DodgeSoundWireAwinic27::OutputGain
DodgeSoundWireAwinic27::renderPending(const int32_t *pcm, int32_t *out, unsigned frames) const
{
    auto gain = gain_;
    if (!pcm || !out)
        return gain;
    const auto mask = channelMask(output_);
    uint32_t ceilings[playbackChannels]{}, targets[playbackChannels]{};
    for (unsigned c = 0; c < playbackChannels; ++c) {
        if (mask & (1u << c))
            ceilings[c] = protection(c);
        if (!muted_ && !hold_ && output_ == requested_)
            targets[c] = minimum(ceilings[c], uint32_t(uint64_t(volume_) * calibration_[c].trimQ16 / unityGain));
    }
    for (unsigned i = 0; i < frames; ++i) {
        const size_t offset = size_t(i) * playbackChannels;
        const auto left = clampPcm(pcm[offset]);
        const auto right = clampPcm(pcm[offset + 1]);
        const int32_t mono = (left + right) / 2;
        for (unsigned c = 0; c < playbackChannels; ++c) {
            const auto sample = output_ == OutputRoute::Earpiece ? mono : (c ? right : left);
            auto &channelGain = gain.channels[c];
            channelGain = minimum(ceilings[c], ramp(channelGain, targets[c]));
            out[offset + c] = int32_t(int64_t(sample) * channelGain / unityGain);
        }
    }
    return gain;
}

void DodgeSoundWireAwinic27::capture(int32_t *pcm, unsigned frames)
{
    if (!pcm)
        return;
    for (unsigned frame = 0; frame < frames; ++frame) {
        auto *p = pcm + size_t(frame) * captureChannels;
        int64_t beam = 0;
        for (unsigned i = 0; i < captureChannels; ++i) {
            const bool enabled = matrix_.biasMask & (1u << i);
            p[i] = enabled ? clampPcm(int64_t(p[i]) * matrix_.gainQ16[i] / unityGain) : 0;
            history_[cursor_][i] = p[i];
            if (matrix_.route == CaptureRoute::VoiceBeam && enabled) {
                const unsigned tap = (cursor_ + historyFrames - matrix_.delayFrames[i]) % historyFrames;
                beam += int64_t(history_[tap][i]) * matrix_.beamWeightQ16[i];
            }
        }
        if (matrix_.route == CaptureRoute::VoiceBeam) {
            p[0] = clampPcm(beam / unityGain);
            p[1] = p[2] = p[3] = 0;
        }
        cursor_ = (cursor_ + 1) % historyFrames;
    }
}

} // namespace dodge::audio
