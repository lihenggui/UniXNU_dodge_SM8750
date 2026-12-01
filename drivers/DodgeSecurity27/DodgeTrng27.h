// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "SecuritySupport.h"

namespace dodge::security27 {

inline constexpr uintptr_t TrngPhysical = 0x10c3000;
inline constexpr size_t TrngRegisterBytes = 4096;
inline constexpr size_t TrngSampleBytes = 32;

enum class TrngResult { Ok, Invalid, NotPrivileged, Busy, Timeout, IoError, HealthFailure };

struct TrngIo {
    void *context;
    bool (*read32)(void *, unsigned offset, uint32_t &value);
    void (*delayMicros)(void *, unsigned);
};

struct TrngMapping {
    // Pass a pinned, uncached device mapping of TrngPhysical, owned by the caller.
    const volatile uint32_t *registers;
    size_t bytes;
    void (*delayMicros)(unsigned);
};

TrngIo trngMmio(TrngMapping &mapping);

class DodgeTrng27 {
public:
    class Session {
    public:
        Session() = default;
        Session(const Session &) = delete;
        Session &operator=(const Session &) = delete;
        void close() { device_ = nullptr; }

    private:
        friend class DodgeTrng27;
        DodgeTrng27 *device_ = nullptr;
    };

    explicit DodgeTrng27(TrngIo io) : io_(io) {}
    DodgeTrng27(const DodgeTrng27 &) = delete;
    DodgeTrng27 &operator=(const DodgeTrng27 &) = delete;

    // Only trusted kernel code supplies the effective UID from the opener's
    // credentials. The caller owns and serializes the session's open/use/close.
    TrngResult open(uint32_t effectiveUid, unsigned type, Session &session);
    TrngResult read(const Session &session, void *destination, size_t bytes);

private:
    TrngResult nextWord(uint32_t &word);

    const TrngIo io_;
    uint32_t previous_ = 0;
    bool havePrevious_ = false;
    bool healthFailed_ = false;
    bool busy_ = false;
};

} // namespace dodge::security27
