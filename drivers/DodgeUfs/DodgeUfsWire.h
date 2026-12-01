// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::ufs::wire {

inline uint16_t be16(const uint8_t *p) { return uint16_t((unsigned(p[0]) << 8) | p[1]); }
inline uint32_t be32(const uint8_t *p) { return (uint32_t(be16(p)) << 16) | be16(p + 2); }
inline uint64_t be64(const uint8_t *p) { return (uint64_t(be32(p)) << 32) | be32(p + 4); }
inline uint16_t le16(const uint8_t *p) { return uint16_t(p[0] | (unsigned(p[1]) << 8)); }
inline uint32_t le32(const uint8_t *p) { return le16(p) | (uint32_t(le16(p + 2)) << 16); }
inline uint64_t le64(const uint8_t *p) { return le32(p) | (uint64_t(le32(p + 4)) << 32); }
inline void putBe16(uint8_t *p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
inline void putBe32(uint8_t *p, uint32_t v) { putBe16(p, uint16_t(v >> 16)); putBe16(p + 2, uint16_t(v)); }

inline void copy(void *dst, const void *src, size_t bytes) {
    __builtin_memcpy(dst, src, bytes);
}
inline void clear(void *dst, size_t bytes) { __builtin_memset(dst, 0, bytes); }
inline bool equal(const uint8_t *a, const uint8_t *b, size_t bytes) {
    uint8_t diff = 0;
    for (size_t i = 0; i < bytes; ++i) diff |= a[i] ^ b[i];
    return diff == 0;
}
inline bool zero(const uint8_t *p, size_t bytes) {
    uint8_t bits = 0;
    for (size_t i = 0; i < bytes; ++i) bits |= p[i];
    return bits == 0;
}

constexpr uint8_t NopOut = 0x00, Command = 0x01, Query = 0x16;
constexpr uint8_t NopIn = 0x20, Response = 0x21, QueryResponse = 0x36;
constexpr uint8_t ReadDescriptor = 1, ReadFlag = 5, SetFlag = 6, DeviceInit = 1;

} // namespace dodge::ufs::wire
