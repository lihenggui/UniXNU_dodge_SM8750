// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUfsWindows.h"
#include "DodgeUfsWire.h"

namespace dodge::ufs {
namespace {

constexpr unsigned GptHeaderBytes = 92, GptEntryBytes = 128;
constexpr unsigned BitmapBitsPerBlock = PageBytes * 8;
constexpr uint64_t GptReadOnly = UINT64_C(1) << 60;
static_assert(VR_BLOCK_BYTES == PageBytes);

struct Header {
    Guid disk;
    uint64_t first, last, entriesLba;
    uint32_t bytes, count, stride, entriesCrc;
};

uint32_t crc32(const uint8_t *p, size_t bytes, bool gptHeader = false) {
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < bytes; ++i) {
        crc ^= gptHeader && i >= 16 && i < 20 ? 0 : p[i];
        for (unsigned bit = 0; bit < 8; ++bit)
            crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1)));
    }
    return ~crc;
}

uint64_t blocksFor(uint64_t bytes) {
    return bytes / PageBytes + (bytes % PageBytes != 0);
}

uint64_t bitmapBlocks(uint64_t pages) {
    return pages / BitmapBitsPerBlock + (pages % BitmapBitsPerBlock != 0);
}

bool guidEqual(Guid a, Guid b) {
    return wire::equal(a.bytes, b.bytes, sizeof(a.bytes));
}

bool header(const uint8_t *p, size_t bytes, uint64_t blocks, bool backup, Header &out) {
    if (!p || bytes < GptHeaderBytes || blocks < 6 ||
        !wire::equal(p, reinterpret_cast<const uint8_t *>("EFI PART"), 8) ||
        wire::le32(p + 8) != 0x00010000 || wire::le32(p + 20))
        return false;
    const uint32_t length = wire::le32(p + 12);
    if (length < GptHeaderBytes || length > PageBytes || length > bytes ||
        crc32(p, length, true) != wire::le32(p + 16)) return false;
    const uint64_t lastLba = blocks - 1;
    if (wire::le64(p + 24) != (backup ? lastLba : 1) ||
        wire::le64(p + 32) != (backup ? 1 : lastLba) || wire::zero(p + 56, 16))
        return false;

    wire::copy(out.disk.bytes, p + 56, 16);
    out.first = wire::le64(p + 40);
    out.last = wire::le64(p + 48);
    out.entriesLba = wire::le64(p + 72);
    out.count = wire::le32(p + 80);
    out.stride = wire::le32(p + 84);
    out.entriesCrc = wire::le32(p + 88);
    if (!out.count || out.count > MaxGptEntries || out.stride < GptEntryBytes ||
        out.stride > MaxGptEntryBytes || (out.stride & (out.stride - 1)) ||
        out.first < 3 || out.first > out.last || out.last >= lastLba)
        return false;
    out.bytes = out.count * out.stride;
    const uint64_t tableBlocks = blocksFor(out.bytes);
    if (lastLba - out.last <= tableBlocks) return false;
    if (backup) return out.entriesLba > out.last && out.entriesLba < lastLba &&
                        tableBlocks <= lastLba - out.entriesLba;
    return out.entriesLba >= 2 && out.entriesLba < out.first &&
           tableBlocks <= out.first - out.entriesLba;
}

bool rootPartition(const Partition &p) {
    constexpr char name[] = "unixnu";
    for (unsigned i = 0; i < sizeof(name); ++i)
        if (p.name[i] != uint16_t(name[i])) return false;
    return true;
}

bool overlaps(uint64_t lo, uint64_t hi, uint64_t otherLo, uint64_t otherHi) {
    return lo <= otherHi && otherLo <= hi;
}

bool validIo(Extent region, uint64_t block, uint32_t count) {
    return count && count <= MaxTransfer / PageBytes && block < region.blocks && count <= region.blocks - block;
}

bool seedHeader(const void *buffer, const OverlayPolicy &policy) {
    const auto *p = static_cast<const uint8_t *>(buffer);
    return wire::equal(p, reinterpret_cast<const uint8_t *>("SHNGDATA"), 8) &&
           wire::le32(p + 8) == 1 && wire::le32(p + 12) == 64 &&
           wire::le64(p + 16) == policy.seedPages && wire::equal(p + 24, policy.seedSha256, 32) &&
           wire::le32(p + 60) == crc32(p, 60);
}

} // namespace

Status Gpt::parsePrimary(const void *rawHeader, size_t headerBytes, const void *array,
                         size_t entryBytes, uint64_t lunBlocks) {
    count_ = 0;
    source_ = nullptr;
    disk_ = {};
    Header primary{};
    const auto *bytes = static_cast<const uint8_t *>(array);
    if (!header(static_cast<const uint8_t *>(rawHeader), headerBytes, lunBlocks, false, primary) ||
        !bytes || entryBytes < primary.bytes || crc32(bytes, primary.bytes) != primary.entriesCrc)
        return Status::Protocol;
    unsigned used = 0;
    for (unsigned i = 0; i < primary.count; ++i) {
        const uint8_t *entry = bytes + i * primary.stride;
        if (wire::zero(entry, 16)) continue;
        auto &partition = entries_[used];
        wire::copy(partition.type.bytes, entry, 16);
        wire::copy(partition.id.bytes, entry + 16, 16);
        partition.first = wire::le64(entry + 32);
        partition.last = wire::le64(entry + 40);
        partition.attributes = wire::le64(entry + 48);
        if (partition.first < primary.first || partition.first > partition.last ||
            partition.last > primary.last || wire::zero(partition.id.bytes, 16))
            return Status::Protocol;
        for (unsigned j = 0; j < used; ++j) {
            const auto &other = entries_[j];
            if (overlaps(partition.first, partition.last, other.first, other.last) ||
                guidEqual(partition.id, other.id))
                return Status::Protocol;
        }
        for (unsigned ch = 0; ch < 36; ++ch) partition.name[ch] = wire::le16(entry + 56 + 2 * ch);
        ++used;
    }
    disk_ = primary.disk;
    count_ = used;
    return Status::Ok;
}

Status Gpt::read(Scsi &scsi, uint8_t lun, void *scratch, size_t scratchBytes) {
    count_ = 0;
    disk_ = {};
    source_ = nullptr;
    if (!scratch || scratchBytes < GptScratchBytes) return Status::Invalid;
    Capacity capacity{};
    Status status = scsi.readCapacity16(lun, capacity);
    if (status != Status::Ok) return status;
    if (capacity.blockBytes != PageBytes || capacity.blocks < 6 || capacity.blocks - 1 > UINT32_MAX)
        return Status::Unsupported;

    auto *primaryBlock = static_cast<uint8_t *>(scratch);
    auto *backupBlock = primaryBlock + PageBytes;
    auto *primaryEntries = backupBlock + PageBytes;
    auto *backupEntries = primaryEntries + MaxGptEntries * MaxGptEntryBytes;
    status = scsi.read10(lun, 1, 1, PageBytes, primaryBlock);
    if (status != Status::Ok) return status;
    status = scsi.read10(lun, capacity.blocks - 1, 1, PageBytes, backupBlock);
    if (status != Status::Ok) return status;
    Header primary{}, backup{};
    if (!header(primaryBlock, PageBytes, capacity.blocks, false, primary) ||
        !header(backupBlock, PageBytes, capacity.blocks, true, backup) ||
        !guidEqual(primary.disk, backup.disk) || primary.first != backup.first || primary.last != backup.last ||
        primary.count != backup.count || primary.stride != backup.stride || primary.entriesCrc != backup.entriesCrc)
        return Status::Protocol;
    const uint32_t blocks = uint32_t(blocksFor(primary.bytes));
    status = scsi.read10(lun, primary.entriesLba, blocks, PageBytes, primaryEntries);
    if (status != Status::Ok) return status;
    status = scsi.read10(lun, backup.entriesLba, blocks, PageBytes, backupEntries);
    if (status != Status::Ok) return status;
    if (!wire::equal(primaryEntries, backupEntries, primary.bytes)) return Status::Protocol;
    status = parsePrimary(primaryBlock, PageBytes, primaryEntries, primary.bytes, capacity.blocks);
    if (status != Status::Ok) return status;
    source_ = &scsi;
    lun_ = lun;
    return Status::Ok;
}

Status overlayExtent(const Partition &partition, uint64_t imageBlocks, uint64_t seedPages, Extent &out) {
    out = {};
    if (partition.first > partition.last || partition.last > UINT32_MAX || !imageBlocks ||
        !seedPages || seedPages > UINT32_MAX)
        return Status::Invalid;
    const uint64_t partitionBlocks = partition.last - partition.first + 1;
    const uint64_t overlayBlocks = 1 + bitmapBlocks(seedPages) + seedPages;
    if (overlayBlocks > partitionBlocks / 4 || partitionBlocks <= LogReserveBlocks ||
        overlayBlocks > partitionBlocks - LogReserveBlocks) return Status::Refused;
    const uint64_t start = partitionBlocks - LogReserveBlocks - overlayBlocks;
    if (start < RootGuardBlocks || imageBlocks > start - RootGuardBlocks) return Status::Refused;
    out = {partition.first + start, overlayBlocks};
    return Status::Ok;
}

Status Windows::bindRoot(const Gpt &gpt, const RootPolicy &policy, const vr_crypto &crypto) {
    if (imageBlocks_) return Status::Busy;
    if (gpt.source_ != &scsi_ || !guidEqual(gpt.disk_, policy.location.disk) || !policy.imageBlocks ||
        !policy.ownerKey || !policy.minimumGeneration)
        return Status::Refused;
    const Partition *part = nullptr;
    for (unsigned i = 0; i < gpt.count_; ++i) {
        const Partition &candidate = gpt.entries_[i];
        if (!guidEqual(candidate.id, policy.location.partition)) continue;
        part = &candidate;
        break;
    }
    if (!part || !rootPartition(*part) || policy.imageBlocks > part->last - part->first + 1)
        return Status::Refused;

    auto bind = [&](const SignedWindow &spec, Binding &out) {
        if (!spec.offsetBlocks || spec.offsetBlocks >= policy.imageBlocks ||
            wire::zero(spec.expectedUuid, 16) ||
            vr_open(spec.manifest, spec.manifestBytes, policy.ownerKey, policy.minimumGeneration,
                    &crypto, &out.verified) != VR_OK ||
            !wire::equal(out.verified.volume_uuid, spec.expectedUuid, 16) ||
            out.verified.block_count > policy.imageBlocks - spec.offsetBlocks)
            return false;
        out.extent = {part->first + spec.offsetBlocks, out.verified.block_count};
        return true;
    };
    Binding os{}, system{};
    if (!bind(policy.os, os) || !bind(policy.systemOs, system) ||
        wire::equal(os.verified.volume_uuid, system.verified.volume_uuid, 16) ||
        overlaps(os.extent.first, os.extent.first + os.extent.blocks - 1,
                 system.extent.first, system.extent.first + system.extent.blocks - 1))
        return Status::Refused;

    os_ = os;
    system_ = system;
    partition_ = *part;
    imageBlocks_ = policy.imageBlocks;
    crypto_ = crypto;
    lun_ = gpt.lun_;
    return Status::Ok;
}

Status Windows::openOverlay(const OverlayPolicy &policy, void *scratch, size_t scratchBytes) {
    if (!imageBlocks_) return Status::NotReady;
    if (data_.blocks) return Status::Busy;
    if (partition_.attributes & GptReadOnly) return Status::ReadOnly;
    if (!scratch || scratchBytes < PageBytes || wire::zero(policy.seedSha256, 32)) return Status::Invalid;
    Extent window{};
    Status status = overlayExtent(partition_, imageBlocks_, policy.seedPages, window);
    if (status != Status::Ok) return status;
    status = scsi_.read10(lun_, window.first, 1, PageBytes, scratch);
    if (status != Status::Ok) return status;
    if (!seedHeader(scratch, policy)) return Status::Refused;
    const unsigned usedBits = unsigned(policy.seedPages % BitmapBitsPerBlock);
    if (usedBits) {
        status = scsi_.read10(lun_, window.first + bitmapBlocks(policy.seedPages), 1, PageBytes, scratch);
        if (status != Status::Ok) return status;
        const auto *bitmap = static_cast<const uint8_t *>(scratch);
        const unsigned byte = usedBits / 8;
        if ((bitmap[byte] >> (usedBits % 8)) || !wire::zero(bitmap + byte + 1, PageBytes - byte - 1))
            return Status::Refused;
    }
    overlay_ = policy;
    data_ = window;
    return Status::Ok;
}

const Windows::Binding *Windows::binding(Volume volume) const {
    if (volume == Volume::Os) return &os_;
    if (volume == Volume::SystemOs) return &system_;
    return nullptr;
}

Extent Windows::extent(Volume volume) const {
    const auto *root = binding(volume);
    if (root) return root->extent;
    return volume == Volume::Data ? data_ : Extent{};
}

uint64_t Windows::mediaBytes(Volume volume) const {
    const auto *root = binding(volume);
    return root ? root->verified.image_bytes : extent(volume).blocks * PageBytes;
}

bool Windows::authenticates(Volume volume, const uint8_t uuid[16]) const {
    const auto *root = binding(volume);
    return root && root->extent.blocks && uuid && wire::equal(uuid, root->verified.volume_uuid, 16);
}

Status Windows::read(Volume volume, uint64_t block, uint32_t count, void *buffer) {
    const Extent region = extent(volume);
    if (!region.blocks) return Status::NotReady;
    if (!buffer || !validIo(region, block, count)) return Status::Invalid;
    Status status = scsi_.read10(lun_, region.first + block, count, PageBytes, buffer);
    const auto *root = binding(volume);
    if (status != Status::Ok || !root) return status;
    auto *p = static_cast<uint8_t *>(buffer);
    for (unsigned i = 0; i < count; ++i) {
        const uint64_t remaining = root->verified.image_bytes - (block + i) * PageBytes;
        const size_t bytes = remaining < PageBytes ? size_t(remaining) : PageBytes;
        if (vr_verify_block(&root->verified, block + i, p + i * PageBytes, bytes, &crypto_) != VR_OK) {
            wire::clear(buffer, count * PageBytes);
            return Status::Refused;
        }
        if (bytes < PageBytes) wire::clear(p + i * PageBytes + bytes, PageBytes - bytes);
    }
    return Status::Ok;
}

Status Windows::write(Volume volume, uint64_t block, uint32_t count, const void *buffer, bool fua) {
    if (binding(volume)) return Status::ReadOnly;
    if (volume != Volume::Data || !data_.blocks) return Status::NotReady;
    if (!buffer || !validIo(data_, block, count)) return Status::Invalid;
    if (!block && (count != 1 || !seedHeader(buffer, overlay_))) return Status::Refused;
    return scsi_.write10(lun_, data_.first + block, count, PageBytes, buffer, fua);
}

Status Windows::flush(Volume volume) {
    if (binding(volume)) return Status::ReadOnly;
    if (volume != Volume::Data || !data_.blocks) return Status::NotReady;
    return scsi_.synchronizeCache10(lun_);
}

} // namespace dodge::ufs
