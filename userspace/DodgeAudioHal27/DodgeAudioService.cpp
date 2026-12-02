// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeAudioPlugIn.h"
#include "DodgeAudioWire27.h"
#include "IOServiceLink.h"

namespace dodge::hal {
namespace {
struct Link {
    IOServiceLink service;
    Format format{};
    Controls settings{};
    bool configured = false;
};
Link link;

bool open(void *context, Format format) {
    auto &state = *static_cast<Link *>(context);
    if (!state.service.open(wire::service))
        return false;
    const uint64_t fields[] = {wire::version, format.rate, format.bits, format.output, format.input};
    if (state.service.call(wire::Start, fields, 5) != kIOReturnSuccess) {
        state.service.close();
        return false;
    }
    state.format = format;
    state.configured = false;
    return true;
}
void close(void *context) {
    auto &state = *static_cast<Link *>(context);
    state.service.call(wire::Stop);
    state.service.close();
}

bool exchange(void *context, Controls settings, const void *playback, unsigned frames,
              void *capture, unsigned capacity, unsigned &received) {
    auto &state = *static_cast<Link *>(context);
    received = 0;
    if (!state.configured || state.settings.volumeQ16 != settings.volumeQ16 || state.settings.mute != settings.mute) {
        const uint64_t values[] = {settings.volumeQ16, settings.mute};
        if (state.service.call(wire::SetPlaybackControls, values, 2) != kIOReturnSuccess)
            return false;
    }
    if (!state.configured || state.settings.usb != settings.usb) {
        const uint64_t route = settings.usb;
        if (state.service.call(wire::SetUsbRoute, &route, 1) != kIOReturnSuccess)
            return false;
    }
    state.settings = settings;
    state.configured = true;

    if (frames) {
        const size_t bytes = frames * state.format.output * state.format.sampleBytes();
        const auto result = state.service.call(wire::WriteMix, nullptr, 0, playback, bytes);
        if (result != kIOReturnSuccess && result != kIOReturnNoSpace && result != kIOReturnBusy)
            return false;
    }
    if (capacity) {
        const auto stride = state.format.input * state.format.sampleBytes();
        size_t size = capacity * stride;
        const auto result = state.service.call(wire::ReadInput, nullptr, 0, nullptr, 0, capture, &size);
        if (result == kIOReturnNotReady || result == kIOReturnBusy)
            return true;
        if (result != kIOReturnSuccess || size % stride || size > capacity * stride)
            return false;
        received = size / stride;
    }
    return true;
}
} // namespace

AudioLink audioLink(unsigned) { return {&link, open, close, exchange}; }
}
