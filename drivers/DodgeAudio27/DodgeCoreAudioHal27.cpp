// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeCoreAudioHal27.h"

namespace dodge::audio {
namespace {

constexpr uint64_t nanosPerSecond = 1000000000;
constexpr unsigned maxIoFrames = 8192;
constexpr uint32_t gainStep = (unityGain + gainRampFrames - 1) / gainRampFrames;

template <typename T>
T minimum(T a, T b)
{
    return a < b ? a : b;
}

} // namespace

template <unsigned C>
unsigned DodgeCoreAudioHal27::Ring<C>::push(const int32_t *pcm, unsigned frames, bool overwrite)
{
    const unsigned written = overwrite ? frames : minimum(frames, ringFrames - count);
    const unsigned lost = count + written > ringFrames ? count + written - ringFrames : 0;
    const unsigned tail = (head + count) % ringFrames;
    for (unsigned i = 0; i < written; ++i)
        for (unsigned c = 0; c < C; ++c)
            data[(tail + i) % ringFrames][c] = pcm[size_t(i) * C + c];
    head = (head + lost) % ringFrames;
    count += written - lost;
    return overwrite ? lost : frames - written;
}

template <unsigned C>
unsigned DodgeCoreAudioHal27::Ring<C>::peek(int32_t *pcm, unsigned frames) const
{
    const unsigned copied = minimum(count, frames);
    for (unsigned i = 0; i < copied; ++i)
        for (unsigned c = 0; c < C; ++c)
            pcm[size_t(i) * C + c] = data[(head + i) % ringFrames][c];
    return copied;
}

template <unsigned C>
void DodgeCoreAudioHal27::Ring<C>::consume(unsigned frames)
{
    head = (head + frames) % ringFrames;
    count -= frames;
}

DodgeCoreAudioHal27::DodgeCoreAudioHal27(AudioMode mode, DodgeAdspAudioReach27 *adsp,
                                       DodgeSoundWireAwinic27 *codec, UsbAudioIo usb)
    : mode_(mode), adsp_(adsp), codec_(codec), usb_(usb) {}

PcmFormat DodgeCoreAudioHal27::format(Direction direction)
{
    const unsigned channels = direction == Direction::Playback ? playbackChannels : captureChannels;
    return {sampleRate, sampleBits, channels, channels * unsigned(sizeof(int32_t))};
}

bool DodgeCoreAudioHal27::willDoIOOperation(IOOperation operation, bool &inPlace)
{
    inPlace = operation == IOOperation::WriteMix || operation == IOOperation::ReadInput;
    return inPlace;
}

bool DodgeCoreAudioHal27::startInternal()
{
    if (!adsp_ || !codec_)
        return false;
    if (adsp_->open() && adsp_->prepare() && adsp_->start() && codec_->start()) {
        codec_->holdOutput(false);
        internalActive_ = true;
        return true;
    }
    codec_->shutdown();
    adsp_->close();
    return false;
}

bool DodgeCoreAudioHal27::startIO(uint64_t now)
{
    if (clients_) {
        if (clients_ == UINT32_MAX)
            return false;
        ++clients_;
        return true;
    }
    if (usbRequested_)
        usbActive_ = usb_.start(usb_.context, format(Direction::Playback), format(Direction::Capture));
    if (!usbActive_ && mode_ != AudioMode::QemuSilent && !startInternal())
        return false;
    epoch_ = now;
    ++seed_;
    clients_ = 1;
    return true;
}

bool DodgeCoreAudioHal27::stopIO()
{
    if (!clients_)
        return false;
    if (--clients_)
        return true;
    if (usbActive_)
        usb_.stop(usb_.context);
    if (internalActive_) {
        codec_->shutdown();
        adsp_->close();
    }
    usbActive_ = internalActive_ = false;
    clearRings();
    return true;
}

bool DodgeCoreAudioHal27::getZeroTimeStamp(uint64_t now, AudioTimestamp &timestamp) const
{
    if (!clients_ || now < epoch_)
        return false;
    const auto elapsed = now - epoch_;
    const auto frames = elapsed / nanosPerSecond * sampleRate +
                        elapsed % nanosPerSecond * sampleRate / nanosPerSecond;
    const auto boundary = frames - frames % ringFrames;
    timestamp = {boundary, epoch_ + (boundary / sampleRate) * nanosPerSecond +
                          (boundary % sampleRate) * nanosPerSecond / sampleRate, seed_};
    return true;
}

bool DodgeCoreAudioHal27::setVolume(uint32_t q16)
{
    if (q16 > unityGain)
        return false;
    volume_ = q16;
    return !codec_ || codec_->setVolume(q16);
}

void DodgeCoreAudioHal27::setMuted(bool muted)
{
    muted_ = muted;
    if (codec_)
        codec_->setMuted(muted);
}

bool DodgeCoreAudioHal27::setUsbAttached(bool attached)
{
    if (attached && (!usb_.start || !usb_.stop || !usb_.write || !usb_.read))
        return false;
    usbRequested_ = attached;
    if (internalActive_)
        codec_->holdOutput(attached);
    return true;
}

IOResult DodgeCoreAudioHal27::doIOOperation(IOOperation operation, void *buffer, unsigned frames)
{
    bool inPlace;
    if (!willDoIOOperation(operation, inPlace) || (!buffer && frames) ||
        uintptr_t(buffer) % alignof(int32_t) || frames > maxIoFrames)
        return IOResult::Invalid;
    if (!clients_)
        return IOResult::NotRunning;
    auto *pcm = static_cast<int32_t *>(buffer);
    if (operation == IOOperation::WriteMix) {
        if (internalActive_ || usbActive_)
            stats_.playbackDropped += output_.push(pcm, frames, false);
    } else {
        const unsigned available = input_.peek(pcm, frames);
        input_.consume(available);
        for (size_t i = size_t(available) * captureChannels; i < size_t(frames) * captureChannels; ++i)
            pcm[i] = 0;
        stats_.silentCapture += frames - available;
    }
    return IOResult::Ok;
}

void DodgeCoreAudioHal27::clearRings()
{
    output_.clear();
    input_.clear();
    usbGain_ = 0;
}

void DodgeCoreAudioHal27::subsystemRestart()
{
    if (!internalActive_)
        return;
    codec_->shutdown();
    adsp_->subsystemRestart();
    clearRings();
    ++seed_;
}

bool DodgeCoreAudioHal27::switchPath()
{
    if (usbActive_ == usbRequested_)
        return true;
    if (usbRequested_) {
        if (internalActive_ && (!codec_->quiet() || !adsp_->playbackDrained()))
            return true;
        if (!usb_.start(usb_.context, format(Direction::Playback), format(Direction::Capture))) {
            if (internalActive_)
                codec_->holdOutput(false);
            usbRequested_ = false;
            return false;
        }
        if (internalActive_) {
            codec_->shutdown();
            adsp_->close();
        }
        internalActive_ = false;
        usbActive_ = true;
    } else {
        usb_.stop(usb_.context);
        usbActive_ = false;
        if (mode_ == AudioMode::Device && !startInternal()) {
            clearRings();
            ++seed_;
            return false;
        }
    }
    clearRings();
    ++seed_;
    return true;
}

bool DodgeCoreAudioHal27::submitInternal(unsigned frames)
{
    const auto gain = codec_->renderPending(scratch_, rendered_, frames);
    if (!adsp_->submitPlayback(rendered_, frames))
        return false;
    codec_->gain_ = gain;
    return true;
}

void DodgeCoreAudioHal27::play()
{
    for (unsigned period = 0; period < dmaSlots; ++period) {
        if (!usbActive_ && !adsp_->playbackAvailable())
            return;
        const auto frames = output_.peek(scratch_, periodFrames);
        if (!frames) {
            if (!usbActive_ && !codec_->quiet() && (usbRequested_ || codec_->outputPending())) {
                for (unsigned i = 0; i < periodFrames * playbackChannels; ++i)
                    scratch_[i] = 0;
                (void)submitInternal(periodFrames);
            }
            return;
        }

        unsigned written = 0;
        if (usbActive_) {
            const auto target = muted_ ? 0u : volume_;
            auto gain = usbGain_;
            for (unsigned i = 0; i < frames; ++i) {
                gain = gain < target ? gain + minimum(target - gain, gainStep) :
                                       gain - minimum(gain - target, gainStep);
                for (unsigned c = 0; c < playbackChannels; ++c) {
                    const auto index = i * playbackChannels + c;
                    rendered_[index] = int32_t(int64_t(DodgeSoundWireAwinic27::clampPcm(scratch_[index])) *
                                               gain / unityGain);
                }
            }
            written = minimum(usb_.write(usb_.context, rendered_, frames), frames);
            const auto change = gainStep * written;
            usbGain_ = usbGain_ < target ? usbGain_ + minimum(target - usbGain_, change) :
                                          usbGain_ - minimum(usbGain_ - target, change);
        } else if (submitInternal(frames))
            written = frames;
        output_.consume(written);
        if (written < frames || (!usbActive_ && codec_->quiet() &&
                                 (usbRequested_ || codec_->outputPending())))
            return;
    }
}

void DodgeCoreAudioHal27::record()
{
    for (unsigned period = 0; period < dmaSlots; ++period) {
        const auto frames = usbActive_ ? minimum(usb_.read(usb_.context, scratch_, periodFrames), periodFrames) :
                                         adsp_->readCapture(scratch_, periodFrames);
        if (!frames)
            break;
        if (!usbActive_)
            codec_->capture(scratch_, frames);
        else
            for (unsigned i = 0; i < frames * captureChannels; ++i)
                scratch_[i] = DodgeSoundWireAwinic27::clampPcm(scratch_[i]);
        stats_.captureDropped += input_.push(scratch_, frames, true);
    }
    if (!usbActive_)
        for (unsigned i = 0; i < dmaSlots && adsp_->requestCapture(); ++i) {}
}

bool DodgeCoreAudioHal27::service(uint64_t now)
{
    if (!clients_)
        return false;
    if (internalActive_ && !adsp_->checkDmaTimeout(now))
        subsystemRestart();
    if (internalActive_ && adsp_->needsRecovery()) {
        codec_->shutdown();
        clearRings();
        if (!adsp_->recover() || !codec_->start()) {
            adsp_->subsystemRestart();
            return false;
        }
    }
    if (!switchPath())
        return false;
    if (!usbActive_ && !internalActive_) {
        if (mode_ == AudioMode::QemuSilent)
            return true;
        if (!startInternal())
            return false;
    }
    if (internalActive_) {
        codec_->expireTelemetry(now);
        if (adsp_->playbackDrained() && !codec_->serviceOutput()) {
            subsystemRestart();
            return false;
        }
    }
    play();
    record();
    return true;
}

} // namespace dodge::audio
