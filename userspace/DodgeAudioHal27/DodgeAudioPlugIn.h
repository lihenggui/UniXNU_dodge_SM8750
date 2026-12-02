// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <CoreAudio/AudioServerPlugIn.h>
#include <cstddef>
#include <cstdint>

namespace dodge::hal {
constexpr UInt32 usbRoute = 'dusb';
constexpr unsigned chunkFrames = 240;
constexpr unsigned maxCallbackFrames = 4096;

struct Format {
    unsigned rate, bits, output, input, profile;
    unsigned sampleBytes() const { return bits == 24 ? 4 : 2; }
};

struct Controls {
    uint32_t volumeQ16;
    bool mute, usb;
};

struct AudioLink {
    void *context;
    bool (*open)(void *, Format);
    void (*close)(void *);
    // Operates on the native PCM rings. A false return invalidates the link.
    bool (*exchange)(void *, Controls, const void *playback, unsigned frames,
                     void *capture, unsigned capacity, unsigned &received);
};

AudioLink audioLink(unsigned profile);
}

extern "C" void *DodgeAudioPlugInFactory(CFAllocatorRef, CFUUIDRef);
extern "C" void *DodgeBTAudioPlugInFactory(CFAllocatorRef, CFUUIDRef);
