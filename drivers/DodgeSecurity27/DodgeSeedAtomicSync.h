// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "SecuritySupport.h"

namespace dodge::security27 {

inline constexpr size_t PrngSeedBytes = 32;
inline constexpr const char SeedDirectory[] = "/private/var/db";
inline constexpr const char PrimarySeed[] = "prng.seed";
inline constexpr const char FallbackSeed[] = "prng.seed.last-good";
inline constexpr const char TemporarySeed[] = ".prng.seed.dodge27.tmp";
inline constexpr unsigned long SeedFullSyncCommand = 51; // Darwin F_FULLFSYNC

enum class SeedRead { Ok, Missing, Invalid, IoError };

struct SeedFileInfo {
    bool regular;
    uint32_t uid, gid, mode, links;
    uint64_t length;
    size_t bytesRead;
};

struct SeedFileIo {
    void *context;
    Sha256 sha256;
    // All names resolve relative to the same pinned, verified, root-owned
    // Data directory. Use no-follow opens and get attributes from the opened
    // file. Treat unsafe objects as Invalid and propagate read errors.
    SeedRead (*read)(void *, const char *, uint8_t *, size_t, SeedFileInfo &);
    // The temp slot belongs exclusively to this writer. Remove only that
    // directory entry (a missing entry succeeds), and create with O_EXCL,
    // O_NOFOLLOW and root:wheel 0600.
    bool (*removeTemp)(void *, const char *);
    bool (*createTemp)(void *, const char *, uint32_t mode);
    // These operate on the still-open temp vnode. closeTemp drops the handle
    // even on failure. The backend must propagate unsupported F_FULLFSYNC.
    size_t (*writeTemp)(void *, const uint8_t *, size_t);
    bool (*syncTemp)(void *, unsigned long command);
    bool (*closeTemp)(void *);
    bool (*renameTemp)(void *, const char *temporary, const char *destination);
    bool (*syncDirectory)(void *);
};

enum class SeedResult {
    Ok, Invalid, Busy, NoValidSeed, ReadError, HashError, CreateError,
    WriteError, FullSyncError, CloseError, RenameError, DirectorySyncError,
};

struct SeedDiagnostics {
    uint64_t attempts, completed, failed, fallbackRecoveries;
    SeedResult lastPersistResult;
};

class DodgeSeedAtomicSync {
public:
    // Use one instance for all writers to the directory. Supply freshly
    // generated PRNG state to persist; recover supplies supplemental input.
    explicit DodgeSeedAtomicSync(SeedFileIo io) : io_(io) {}
    DodgeSeedAtomicSync(const DodgeSeedAtomicSync &) = delete;
    DodgeSeedAtomicSync &operator=(const DodgeSeedAtomicSync &) = delete;

    SeedResult persist(const uint8_t *seed, size_t bytes);
    SeedResult recover(uint8_t *seed, size_t bytes);
    SeedDiagnostics diagnostics() const;

private:
    SeedRead readFile(const char *name, uint8_t *data, size_t bytes) const;
    SeedRead readFallback(uint8_t seed[PrngSeedBytes]) const;
    SeedResult publish(const char *name, const uint8_t *data, size_t bytes);
    SeedResult persistLocked(const uint8_t *seed, size_t bytes);

    const SeedFileIo io_;
    bool busy_ = false;
    uint64_t attempts_ = 0, completed_ = 0, failed_ = 0, fallbackRecoveries_ = 0;
    unsigned lastPersistResult_ = unsigned(SeedResult::Ok);
};

} // namespace dodge::security27
