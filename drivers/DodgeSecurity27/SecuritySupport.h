// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::security27 {

using Sha256 = bool (*)(const void *data, size_t bytes, uint8_t digest[32]);

namespace detail {

inline void erase(void *data, size_t bytes) {
    auto *out = static_cast<volatile uint8_t *>(data);
    for (size_t i = 0; i < bytes; ++i) out[i] = 0;
}

template <class T>
class ScrubOnExit {
public:
    explicit ScrubOnExit(T &value) : value_(value) {}
    ~ScrubOnExit() { erase(&value_, sizeof(value_)); }
    ScrubOnExit(const ScrubOnExit &) = delete;
    ScrubOnExit &operator=(const ScrubOnExit &) = delete;

private:
    T &value_;
};

inline bool equal(const uint8_t *a, const uint8_t *b, size_t bytes) {
    uint8_t difference = 0;
    for (size_t i = 0; i < bytes; ++i) difference |= a[i] ^ b[i];
    return difference == 0;
}

inline bool filled(const uint8_t *data, size_t bytes, uint8_t value) {
    uint8_t difference = 0;
    for (size_t i = 0; i < bytes; ++i) difference |= data[i] ^ value;
    return difference == 0;
}

inline void copy(uint8_t *out, const uint8_t *in, size_t bytes) {
    for (size_t i = 0; i < bytes; ++i) out[i] = in[i];
}

template <class UInt>
inline UInt loadBE(const uint8_t *in) {
    UInt value = 0;
    for (size_t i = 0; i < sizeof(value); ++i) value = UInt((value << 8) | in[i]);
    return value;
}

template <class UInt>
inline void storeBE(uint8_t *out, UInt value) {
    for (size_t i = sizeof(value); i > 0; --i) {
        out[i - 1] = uint8_t(value);
        value >>= 8;
    }
}

// Callers can retry Busy without sleeping or spinning inside a kernel primitive.
class Operation {
public:
    explicit Operation(bool &busy)
        : busy_(busy), held_(!__atomic_exchange_n(&busy_, true, __ATOMIC_ACQUIRE)) {}
    ~Operation() {
        if (held_) __atomic_store_n(&busy_, false, __ATOMIC_RELEASE);
    }
    explicit operator bool() const { return held_; }
    Operation(const Operation &) = delete;
    Operation &operator=(const Operation &) = delete;

private:
    bool &busy_;
    bool held_;
};

} // namespace detail
} // namespace dodge::security27
