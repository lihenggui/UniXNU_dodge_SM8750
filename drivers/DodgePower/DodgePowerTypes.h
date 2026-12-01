// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::power {

enum class Result : uint8_t {
    Ok, Invalid, Unsupported, Busy, Io, Timeout, Unverified, Unsafe, Fault, RestoreFailed
};

constexpr uint32_t lowerOf(uint32_t a, uint32_t b) { return a < b ? a : b; }

inline uint32_t getLE(const uint8_t *bytes, unsigned count)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < count; ++i)
        value |= uint32_t(bytes[i]) << (8 * i);
    return value;
}

inline void putLE(uint8_t *bytes, uint32_t value, unsigned count)
{
    for (unsigned i = 0; i < count; ++i)
        bytes[i] = static_cast<uint8_t>(value >> (8 * i));
}

constexpr int32_t signedWord(uint32_t value)
{
    return value <= INT32_MAX ? static_cast<int32_t>(value) : -1 - static_cast<int32_t>(~value);
}

} // namespace dodge::power
