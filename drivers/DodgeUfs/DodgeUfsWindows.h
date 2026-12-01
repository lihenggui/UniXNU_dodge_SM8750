// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeUfsScsiRpmb.h"
#include <verified_root.h>

namespace dodge::ufs {

constexpr unsigned MaxGptEntries = 128, MaxGptEntryBytes = 512;
constexpr size_t GptScratchBytes = 2 * PageBytes + 2 * MaxGptEntries * MaxGptEntryBytes;
constexpr uint64_t RootGuardBlocks = (4U << 20) / PageBytes;
constexpr uint64_t LogReserveBlocks = (1U << 30) / PageBytes;

struct Guid { uint8_t bytes[16]; }; // GPT wire order
struct Partition {
    Guid type, id;
    uint64_t first, last, attributes;
    uint16_t name[36];
};

class Gpt {
public:
    // Parse an offline 4 KiB-block primary GPT (header at LBA 1). Offline
    // tables can be inspected. Window binding requires a live mirrored GPT.
    Status parsePrimary(const void *header, size_t headerBytes, const void *entries,
                        size_t entryBytes, uint64_t lunBlocks);
    Status read(Scsi &, uint8_t lun, void *scratch, size_t scratchBytes);
    unsigned count() const { return count_; }
    const Partition *partition(unsigned i) const { return i < count_ ? &entries_[i] : nullptr; }
    Guid diskId() const { return disk_; }

private:
    friend class Windows;
    Guid disk_{};
    unsigned count_ = 0;
    uint8_t lun_ = 0;
    Scsi *source_ = nullptr;
    Partition entries_[MaxGptEntries]{};
};

struct GptIdentity { Guid disk, partition; };

struct SignedWindow {
    uint64_t offsetBlocks;
    const uint8_t *manifest;
    size_t manifestBytes;
    uint8_t expectedUuid[16];
};
struct RootPolicy {
    GptIdentity location;
    uint64_t imageBlocks; // entire root installation, including policy/hash-table extents
    const uint8_t *ownerKey; // VR_KEY_BYTES from the boot trust configuration
    uint64_t minimumGeneration;
    SignedWindow os, systemOs;
};
struct OverlayPolicy {
    uint64_t seedPages;
    uint8_t seedSha256[32];
};
struct Extent { uint64_t first, blocks; };
Status overlayExtent(const Partition &, uint64_t imageBlocks, uint64_t seedPages, Extent &);

enum class Volume : uint8_t { Os, SystemOs, Data };

class Windows {
public:
    explicit Windows(Scsi &scsi) : scsi_(scsi) {}
    Windows(const Windows &) = delete;
    Windows &operator=(const Windows &) = delete;

    // Configure before publishing to clients. The trust configuration and
    // VerifiedRoot manifest buffers must remain immutable for the binding.
    Status bindRoot(const Gpt &, const RootPolicy &, const vr_crypto &);
    Status openOverlay(const OverlayPolicy &, void *scratch, size_t scratchBytes);

    uint64_t mediaBytes(Volume) const;
    bool authenticates(Volume, const uint8_t uuid[16]) const;
    // I/O uses full 4 KiB buffers. For verified media the incomplete final
    // block, if present, is authenticated to its signed size and zero padded.
    Status read(Volume, uint64_t block, uint32_t count, void *);
    Status write(Volume, uint64_t block, uint32_t count, const void *, bool fua = false);
    Status flush(Volume);

private:
    struct Binding {
        Extent extent;
        vr_view verified;
    };

    Scsi &scsi_;
    vr_crypto crypto_{};
    Partition partition_{};
    uint64_t imageBlocks_ = 0;
    uint8_t lun_ = 0;
    Binding os_{}, system_{};
    Extent data_{};
    OverlayPolicy overlay_{};

    const Binding *binding(Volume) const;
    Extent extent(Volume) const;
};

} // namespace dodge::ufs
