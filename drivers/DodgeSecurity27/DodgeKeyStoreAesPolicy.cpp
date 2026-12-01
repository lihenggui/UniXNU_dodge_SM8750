// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeKeyStoreAesPolicy.h"

namespace dodge::security27 {
namespace {
// Match the input bytes and terminating NUL in SoftwareAES e060206f.
constexpr uint8_t Aes899Label[] = "UniXNU software AES key 0x899";
constexpr size_t IdentityBytes = 8;
} // namespace

bool DodgeKeyStoreAesPolicy::readIdentity(uint8_t identity[IdentityBytes]) const {
    return io_.readProperty &&
           io_.readProperty(io_.context, "/chosen", "unique-chip-id", identity, IdentityBytes) == IdentityBytes &&
           !detail::filled(identity, IdentityBytes, 0);
}

bool DodgeKeyStoreAesPolicy::postsPassed() const {
    if (!io_.cryptoPostPassed || !io_.softwareAesPost || !io_.cryptoPostPassed(io_.context)) return false;
    const SoftwareAesPost aes = io_.softwareAesPost(io_.context);
    return aes.registered == 1 && aes.knownAnswer == 1 && aes.interface == 1;
}

bool DodgeKeyStoreAesPolicy::ready() const {
    uint8_t identity[IdentityBytes] = {};
    const detail::ScrubOnExit clearIdentity(identity);
    return readIdentity(identity) && postsPassed();
}

bool DodgeKeyStoreAesPolicy::aesKeySupported(uint32_t selector) const {
    return selector == SoftwareAes899 && io_.sha256 && ready();
}

int32_t DodgeKeyStoreAesPolicy::withAes899Key(uint32_t selector, uint32_t bits, SoftwareAesKey &scratch,
                                             int32_t (*perform)(void *, const SoftwareAesKey &), void *request) const {
    detail::erase(&scratch, sizeof(scratch));
    const detail::ScrubOnExit clearKey(scratch);
    if (selector != SoftwareAes899) return IoUnsupported;
    if (bits != 128 || !perform) return IoBadArgument;
    if (!io_.sha256 || !postsPassed()) return IoNotReady;

    uint8_t input[sizeof(Aes899Label) + IdentityBytes] = {};
    const detail::ScrubOnExit clearInput(input);
    if (!readIdentity(input + sizeof(Aes899Label))) return IoNotReady;
    detail::copy(input, Aes899Label, sizeof(Aes899Label));
    uint8_t digest[32] = {};
    const detail::ScrubOnExit clearDigest(digest);
    if (!io_.sha256(input, sizeof(input), digest)) return IoError;

    scratch.bits = 128;
    detail::copy(scratch.bytes, digest, 16);
    return perform(request, scratch);
}

int32_t DodgeKeyStoreAesPolicy::keyStoreState(uint32_t selector, const uint64_t *scalars, size_t scalarCount,
                                               void *output, size_t &bytes) const {
    const size_t capacity = bytes;
    bytes = 0;
    if (selector != AksDeviceState && selector != AksExtendedDeviceState) return IoUnsupported;
    if (scalarCount > 1 || (scalarCount && !scalars)) return IoBadArgument;

    const uint64_t scalar = scalarCount ? scalars[0] : 0;
    const int32_t handle = int32_t(uint32_t(scalar));
    if (scalar != uint32_t(scalar) && scalar != uint64_t(int64_t(handle))) return IoBadArgument;
    if (handle < -3) return IoNotFound;
    if ((handle != 0 && handle != -3) || !output || !capacity) return IoBadArgument;
    if (!io_.deviceState || !ready()) return IoNotReady;

    size_t written = capacity;
    const int32_t result = io_.deviceState(io_.context, selector, handle, output, written);
    if (result != IoSuccess) return result;
    if (written > capacity) return IoError;
    bytes = written;
    return IoSuccess;
}

int32_t DodgeKeyStoreAesPolicy::startBootSchedulers(int32_t (*start)(void *), void *argument) const {
    if (!start) return IoBadArgument;
    if (!ready()) return IoNotReady;
    return start(argument);
}

} // namespace dodge::security27
