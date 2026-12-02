// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <cstdint>

namespace dodge::hal::wire {
constexpr const char service[] = "DodgeAudio27";
constexpr uint32_t version = 1;

// Type-0 IOKit connection implemented by the board's DodgeAudio27UserClient.
// Run these selectors on the DodgeCoreAudioHal27 executor and close its IO
// client on port teardown. ReadInput and WriteMix carry interleaved S24
// low-aligned in 32-bit little-endian containers, up to one 240-frame period.
// Start: [version, rate, bits, output channels, input channels].
// Stop: no arguments. SetPlaybackControls: [volume Q16, mute 0/1].
// SetUsbRoute: [attached 0/1], forwarded to setUsbAttached.
// ReadInput returns whole frames within the supplied output buffer.
enum Selector : uint32_t { Start, Stop, SetPlaybackControls, SetUsbRoute, WriteMix, ReadInput };
}
