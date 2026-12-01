#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::sm8750 {

enum class Status {
    ok, invalid, unsupported, corrupt, missing, busy, noSpace, timeout, ioError,
    denied, conflict, again, uninitialized
};

// Callbacks act on offsets within a mapped window. MMIO reads/writes use native
// little-endian words. Delay is a non-sleeping wait; each polling step is 1 us.
struct Mmio {
    void *context;
    uint32_t bytes;
    uint32_t (*read)(void *, uint32_t);
    void (*write)(void *, uint32_t, uint32_t);
    void (*delay)(void *, unsigned);
    uint64_t (*read64)(void *, uint32_t) = nullptr;
    void (*write64)(void *, uint32_t, uint64_t) = nullptr;

    bool has(uint32_t at, uint32_t length = 4) const {
        return !(at & 3) && at <= bytes && length <= bytes - at && read && write;
    }
    uint32_t get(uint32_t at) const { return read(context, at); }
    void put(uint32_t at, uint32_t value) const { write(context, at, value); }
    void wait() const { delay(context, 1); }
    void update(uint32_t at, uint32_t mask, uint32_t value) const {
        put(at, (get(at) & ~mask) | (value & mask));
    }
};

inline void deviceBarrier() {
#if defined(__aarch64__)
    __asm__ volatile("dsb osh" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

// One controller instance per physical device. Reentrant IRQ calls and
// concurrent callers get busy and can retry from their work loop.
class TryLock {
public:
    TryLock() = default;
    TryLock(const TryLock &) = delete;
    TryLock &operator=(const TryLock &) = delete;
    bool take() { return !__atomic_exchange_n(&held_, 1u, __ATOMIC_ACQUIRE); }
    void drop() { __atomic_store_n(&held_, 0u, __ATOMIC_RELEASE); }

private:
    unsigned held_ = 0;
};

class Hold {
public:
    explicit Hold(TryLock &lock) : lock_(lock), held_(lock.take()) {}
    ~Hold() { if (held_) lock_.drop(); }
    Hold(const Hold &) = delete;
    Hold &operator=(const Hold &) = delete;
    explicit operator bool() const { return held_; }

private:
    TryLock &lock_;
    bool held_;
};

inline uint32_t le16(const volatile uint8_t *p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8;
}

inline uint32_t le32(const volatile uint8_t *p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}

inline void put32(uint8_t *p, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) p[i] = uint8_t(value >> (8 * i));
}

constexpr bool fits(uint64_t offset, uint64_t length, uint64_t limit) {
    return offset <= limit && length <= limit - offset;
}

constexpr unsigned MaxPolls = 1000000;

} // namespace dodge::sm8750
