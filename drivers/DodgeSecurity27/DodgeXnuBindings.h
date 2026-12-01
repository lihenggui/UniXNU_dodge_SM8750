// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeKeyStoreAesPolicy.h"
#include "DodgeTrng27.h"

struct ucred;
struct vnode;
struct vfs_context;

namespace dodge::security27 {

KeyStoreAesIo xnuKeyStoreAesIo(void *context, bool (*cryptoPostPassed)(void *));
bool xnuSha256(const void *data, size_t bytes, uint8_t digest[32]);
bool xnuRpmbHmacSha256(const uint8_t (&key)[32], const void *data, size_t bytes, uint8_t mac[32]);

// The caller holds a referenced credential from the actual IOKit opener.
TrngResult xnuOpenTrng(DodgeTrng27 &, ucred *, unsigned type, DodgeTrng27::Session &);

// Use with the still-open exclusive temp and the pinned Data directory.
bool xnuFullSyncSeed(vnode *, vfs_context *, unsigned long command);
bool xnuSyncSeedDirectory(vnode *, vfs_context *);

} // namespace dodge::security27
