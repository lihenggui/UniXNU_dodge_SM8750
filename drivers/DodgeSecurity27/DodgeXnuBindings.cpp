// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeXnuBindings.h"
#include "DodgeSeedAtomicSync.h"

#include <IOKit/IOReturn.h>
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wextern-c-compat"
#include <libkern/crypto/crypto_internal.h>
#pragma clang diagnostic pop
#include <mach/vm_types.h>
#include <pexpert/device_tree.h>
#include <sys/fcntl.h>
#include <sys/kauth.h>
#include <sys/mount.h>
#include <sys/vnode.h>
#include <sys/vnode_if.h>

extern "C" {
extern volatile uint32_t native_aes_registered, native_aes_kat_status, native_aes_interface_status;
bool native_aks_state_enabled();
uint32_t native_aks_lock_state();
size_t native_aks_encode_state(uint8_t *, size_t capacity, uint32_t lockState);
}

namespace dodge::security27 {
namespace {

static_assert(SeedFullSyncCommand == F_FULLFSYNC);
static_assert(IoNotFound == kIOReturnNotFound && IoNotReady == kIOReturnNotReady &&
              IoBadArgument == kIOReturnBadArgument && IoUnsupported == kIOReturnUnsupported &&
              IoSuccess == kIOReturnSuccess && IoError == kIOReturnError);

size_t readBootProperty(void *, const char *path, const char *name, uint8_t *out, size_t capacity) {
    DTEntry entry = nullptr;
    const void *value = nullptr;
    unsigned bytes = 0;
    if (SecureDTLookupEntry(nullptr, path, &entry) != kSuccess ||
        SecureDTGetProperty(entry, name, &value, &bytes) != kSuccess || !value) return 0;
    if (bytes <= capacity) detail::copy(out, static_cast<const uint8_t *>(value), bytes);
    return bytes;
}

SoftwareAesPost softwareAesPost(void *) {
    return {
        __atomic_load_n(&native_aes_registered, __ATOMIC_ACQUIRE),
        __atomic_load_n(&native_aes_kat_status, __ATOMIC_RELAXED),
        __atomic_load_n(&native_aes_interface_status, __ATOMIC_RELAXED),
    };
}

int32_t encodeKeyStoreState(void *, uint32_t, int32_t, void *out, size_t &bytes) {
    if (!native_aks_state_enabled()) return kIOReturnNotReady;
    // Use Apple's board-facing component encoder and the configured lock
    // state. The policy has already restricted selectors and keybag handles.
    uint8_t der[160] = {};
    const detail::ScrubOnExit clearDer(der);
    const size_t length = native_aks_encode_state(der, sizeof(der), native_aks_lock_state());
    if (!length || length > sizeof(der) || length > bytes) return kIOReturnNoSpace;
    detail::copy(static_cast<uint8_t *>(out), der, length);
    bytes = length;
    return kIOReturnSuccess;
}

} // namespace

KeyStoreAesIo xnuKeyStoreAesIo(void *context, bool (*cryptoPostPassed)(void *)) {
    return {context, readBootProperty, cryptoPostPassed, softwareAesPost, xnuSha256, encodeKeyStoreState};
}

bool xnuSha256(const void *data, size_t bytes, uint8_t digest[32]) {
    const auto *crypto = g_crypto_funcs;
    if (!crypto || !crypto->ccsha256_di || !crypto->ccdigest_fn) return false;
    crypto->ccdigest_fn(crypto->ccsha256_di, bytes, data, digest);
    return true;
}

bool xnuRpmbHmacSha256(const uint8_t (&key)[32], const void *data, size_t bytes, uint8_t mac[32]) {
    const auto *crypto = g_crypto_funcs;
    if (!crypto || !crypto->ccsha256_di || !crypto->cchmac_fn) return false;
    crypto->cchmac_fn(crypto->ccsha256_di, sizeof(key), key, bytes, data, mac);
    return true;
}

TrngResult xnuOpenTrng(DodgeTrng27 &device, ucred *opener, unsigned type, DodgeTrng27::Session &session) {
    return device.open(opener && opener != FSCRED ? kauth_cred_getuid(opener) : UINT32_MAX, type, session);
}

bool xnuFullSyncSeed(vnode *file, vfs_context *context, unsigned long command) {
    return file && context && command == F_FULLFSYNC && vnode_vtype(file) == VREG &&
           VNOP_FSYNC(file, MNT_WAIT, context) == 0 &&
           VNOP_IOCTL(file, F_FULLFSYNC, nullptr, 0, context) == 0;
}

bool xnuSyncSeedDirectory(vnode *directory, vfs_context *context) {
    return directory && context && vnode_vtype(directory) == VDIR &&
           VNOP_FSYNC(directory, MNT_WAIT, context) == 0;
}

} // namespace dodge::security27
