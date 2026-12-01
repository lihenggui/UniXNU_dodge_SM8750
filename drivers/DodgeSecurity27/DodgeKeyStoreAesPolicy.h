// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "SecuritySupport.h"

namespace dodge::security27 {

inline constexpr uint32_t SoftwareAes899 = 0x899;
inline constexpr uint32_t AksDeviceState = 17;
inline constexpr uint32_t AksExtendedDeviceState = 35;
inline constexpr int32_t IoSuccess = 0;
inline constexpr int32_t IoBadArgument = int32_t(0xe00002c2u);
inline constexpr int32_t IoUnsupported = int32_t(0xe00002c7u);
inline constexpr int32_t IoNotReady = int32_t(0xe00002d8u);
inline constexpr int32_t IoNotFound = int32_t(0xe00002f0u); // XNU kIOReturnNotFound
inline constexpr int32_t IoError = int32_t(0xe00002bcu);

// Layout matches SoftwareAES IOAESKeyData, including selector zero for a raw key.
struct SoftwareAesKey {
    uint32_t bits;
    uint8_t bytes[32];
    uint32_t selector;
};
static_assert(sizeof(SoftwareAesKey) == 40 && offsetof(SoftwareAesKey, selector) == 36);

struct SoftwareAesPost {
    uint32_t registered, knownAnswer, interface;
};

struct KeyStoreAesIo {
    void *context;
    // Read immutable OSData from the boot device tree. The count is the actual
    // property length, and at most capacity bytes may be copied.
    size_t (*readProperty)(void *, const char *path, const char *property, uint8_t *, size_t capacity);
    bool (*cryptoPostPassed)(void *);
    // Read native_aes_registered, native_aes_kat_status and native_aes_interface_status.
    SoftwareAesPost (*softwareAesPost)(void *);
    Sha256 sha256;
    // Forward the device/system request to the actual AppleKeyStoreState service.
    int32_t (*deviceState)(void *, uint32_t selector, int32_t handle, void *output, size_t &bytes);
};

class DodgeKeyStoreAesPolicy {
public:
    explicit DodgeKeyStoreAesPolicy(KeyStoreAesIo io) : io_(io) {}

    bool aesKeySupported(uint32_t selector) const;
    // Synchronous raw-key adapter for SoftwareAES. The request owns scratch
    // storage and the operation must finish all uses before returning.
    int32_t withAes899Key(uint32_t selector, uint32_t bits, SoftwareAesKey &scratch,
                          int32_t (*perform)(void *, const SoftwareAesKey &), void *request) const;
    // The state selectors accept no handle (system) or one 32-bit handle.
    int32_t keyStoreState(uint32_t selector, const uint64_t *scalars, size_t scalarCount,
                           void *output, size_t &bytes) const;
    int32_t startBootSchedulers(int32_t (*start)(void *), void *argument) const;

private:
    bool readIdentity(uint8_t identity[8]) const;
    bool postsPassed() const;
    bool ready() const;

    const KeyStoreAesIo io_;
};

} // namespace dodge::security27
