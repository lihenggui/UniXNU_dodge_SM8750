// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeSeedAtomicSync.h"

namespace dodge::security27 {
namespace {

constexpr uint32_t PrivateMode = 0600;
constexpr uint8_t FallbackMagic[] = {'D', 'O', 'D', 'G', 'E', 'S', 'D', 1};
constexpr size_t DigestOffset = sizeof(FallbackMagic) + PrngSeedBytes;
constexpr size_t FallbackBytes = DigestOffset + 32;

bool usableSeed(const uint8_t *seed) {
    return !detail::filled(seed, PrngSeedBytes, 0) && !detail::filled(seed, PrngSeedBytes, 0xff);
}

} // namespace

SeedRead DodgeSeedAtomicSync::readFile(const char *name, uint8_t *data, size_t bytes) const {
    SeedFileInfo info{};
    const SeedRead result = io_.read(io_.context, name, data, bytes, info);
    if (result != SeedRead::Ok) return result;
    if (!info.regular || info.uid != 0 || info.gid != 0 || info.mode != PrivateMode ||
        info.links != 1 || info.length != bytes || info.bytesRead != bytes) return SeedRead::Invalid;
    return SeedRead::Ok;
}

SeedRead DodgeSeedAtomicSync::readFallback(uint8_t seed[PrngSeedBytes]) const {
    uint8_t backup[FallbackBytes] = {};
    const detail::ScrubOnExit clearBackup(backup);
    const SeedRead result = readFile(FallbackSeed, backup, sizeof(backup));
    if (result != SeedRead::Ok) return result;

    uint8_t digest[32] = {};
    const detail::ScrubOnExit clearDigest(digest);
    if (!detail::equal(backup, FallbackMagic, sizeof(FallbackMagic)) ||
        !usableSeed(backup + sizeof(FallbackMagic))) return SeedRead::Invalid;
    if (!io_.sha256(backup, DigestOffset, digest)) return SeedRead::IoError;
    if (!detail::equal(backup + DigestOffset, digest, sizeof(digest))) return SeedRead::Invalid;
    detail::copy(seed, backup + sizeof(FallbackMagic), PrngSeedBytes);
    return SeedRead::Ok;
}

SeedResult DodgeSeedAtomicSync::recover(uint8_t *seed, size_t bytes) {
    if (!seed || bytes != PrngSeedBytes) return SeedResult::Invalid;
    detail::erase(seed, bytes);
    if (!io_.read || !io_.sha256) return SeedResult::Invalid;
    detail::Operation operation(busy_);
    if (!operation) return SeedResult::Busy;

    uint8_t recovered[PrngSeedBytes] = {};
    const detail::ScrubOnExit clearRecovered(recovered);
    const SeedRead primary = readFile(PrimarySeed, recovered, sizeof(recovered));
    if (primary != SeedRead::Ok || !usableSeed(recovered)) {
        const SeedRead fallback = readFallback(recovered);
        if (fallback != SeedRead::Ok) {
            return primary == SeedRead::IoError || fallback == SeedRead::IoError
                ? SeedResult::ReadError : SeedResult::NoValidSeed;
        }
        __atomic_fetch_add(&fallbackRecoveries_, uint64_t(1), __ATOMIC_RELAXED);
    }
    detail::copy(seed, recovered, bytes);
    return SeedResult::Ok;
}

SeedResult DodgeSeedAtomicSync::publish(const char *name, const uint8_t *data, size_t bytes) {
    if (!io_.removeTemp(io_.context, TemporarySeed) ||
        !io_.createTemp(io_.context, TemporarySeed, PrivateMode)) return SeedResult::CreateError;

    SeedResult result = SeedResult::Ok;
    if (io_.writeTemp(io_.context, data, bytes) != bytes) {
        result = SeedResult::WriteError;
    } else if (!io_.syncTemp(io_.context, SeedFullSyncCommand)) {
        result = SeedResult::FullSyncError;
    }
    const bool closed = io_.closeTemp(io_.context);
    if (result == SeedResult::Ok && !closed) result = SeedResult::CloseError;
    if (result == SeedResult::Ok) {
        if (io_.renameTemp(io_.context, TemporarySeed, name)) {
            return io_.syncDirectory(io_.context) ? SeedResult::Ok : SeedResult::DirectorySyncError;
        }
        result = SeedResult::RenameError;
    }
    io_.removeTemp(io_.context, TemporarySeed);
    return result;
}

SeedResult DodgeSeedAtomicSync::persistLocked(const uint8_t *seed, size_t bytes) {
    if (!seed || bytes != PrngSeedBytes || !usableSeed(seed) || !io_.read ||
        !io_.sha256 || !io_.removeTemp || !io_.createTemp || !io_.writeTemp ||
        !io_.syncTemp || !io_.closeTemp || !io_.renameTemp || !io_.syncDirectory) return SeedResult::Invalid;

    uint8_t backup[FallbackBytes] = {};
    const detail::ScrubOnExit clearBackup(backup);
    uint8_t *oldSeed = backup + sizeof(FallbackMagic);
    const SeedRead primary = readFile(PrimarySeed, oldSeed, PrngSeedBytes);
    if (primary == SeedRead::IoError) return SeedResult::ReadError;
    if (primary == SeedRead::Ok && usableSeed(oldSeed)) {
        detail::copy(backup, FallbackMagic, sizeof(FallbackMagic));
        if (!io_.sha256(backup, DigestOffset, backup + DigestOffset)) return SeedResult::HashError;
        const SeedResult saved = publish(FallbackSeed, backup, sizeof(backup));
        if (saved != SeedResult::Ok) return saved;
    }
    // A missing or malformed primary leaves the existing fallback untouched.
    return publish(PrimarySeed, seed, bytes);
}

SeedResult DodgeSeedAtomicSync::persist(const uint8_t *seed, size_t bytes) {
    detail::Operation operation(busy_);
    if (!operation) return SeedResult::Busy;
    __atomic_fetch_add(&attempts_, uint64_t(1), __ATOMIC_RELAXED);
    const SeedResult result = persistLocked(seed, bytes);
    __atomic_store_n(&lastPersistResult_, unsigned(result), __ATOMIC_RELAXED);
    auto *count = result == SeedResult::Ok ? &completed_ : &failed_;
    __atomic_fetch_add(count, uint64_t(1), __ATOMIC_RELEASE);
    return result;
}

SeedDiagnostics DodgeSeedAtomicSync::diagnostics() const {
    return {
        __atomic_load_n(&attempts_, __ATOMIC_ACQUIRE),
        __atomic_load_n(&completed_, __ATOMIC_ACQUIRE),
        __atomic_load_n(&failed_, __ATOMIC_ACQUIRE),
        __atomic_load_n(&fallbackRecoveries_, __ATOMIC_RELAXED),
        SeedResult(__atomic_load_n(&lastPersistResult_, __ATOMIC_RELAXED)),
    };
}

} // namespace dodge::security27
