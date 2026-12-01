// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUfsScsiRpmb.h"
#include "DodgeUfsWire.h"

namespace dodge::ufs {
namespace {

constexpr uint8_t Tur = 0x00, Inquiry = 0x12, Read10 = 0x28, Write10 = 0x2a;
constexpr uint8_t Sync10 = 0x35, ServiceActionIn16 = 0x9e, ReadCapacity16 = 0x10;
constexpr uint8_t SecurityIn = 0xa2, SecurityOut = 0xb5;
constexpr unsigned Nonce = 484, Counter = 500, Address = 504;
constexpr unsigned BlockCount = 506, Result = 508, RequestResponse = 510;
constexpr unsigned MaxFrames = MaxTransfer / RpmbFrameBytes;

Command scsiCommand(uint8_t lun, const uint8_t *cdb, unsigned length, Direction direction = Direction::None,
                    uint32_t bytes = 0, const void *out = nullptr) {
    Command cmd{};
    cmd.upiu[0] = wire::Command;
    cmd.upiu[1] = direction == Direction::Out ? 0x20 : direction == Direction::In ? 0x40 : 0;
    cmd.upiu[2] = lun;
    wire::putBe32(cmd.upiu + 12, bytes);
    wire::copy(cmd.upiu + 16, cdb, length);
    cmd.direction = direction;
    cmd.bytes = bytes;
    cmd.out = out;
    return cmd;
}

bool validBlocks(uint8_t lun, uint64_t lba, uint32_t blocks, uint32_t blockBytes) {
    return lun < 0x80 && blocks && blocks <= UINT16_MAX && blockBytes >= 512 &&
           !(blockBytes & (blockBytes - 1)) && blocks <= MaxTransfer / blockBytes &&
           lba <= UINT32_MAX && blocks - 1 <= UINT32_MAX - lba;
}

Command blockCommand(uint8_t lun, uint32_t lba, uint32_t blocks, uint32_t blockBytes,
                     Direction direction, const void *out, bool fua) {
    uint8_t cdb[10]{};
    cdb[0] = direction == Direction::In ? Read10 : Write10;
    cdb[1] = fua ? 8 : 0;
    wire::putBe32(cdb + 2, lba);
    wire::putBe16(cdb + 7, uint16_t(blocks));
    return scsiCommand(lun, cdb, sizeof(cdb), direction, blocks * blockBytes, out);
}

Command securityCommand(uint8_t region, Direction dir, uint32_t bytes, const void *out = nullptr) {
    uint8_t cdb[12]{};
    cdb[0] = dir == Direction::Out ? SecurityOut : SecurityIn;
    cdb[1] = RpmbProtocol;
    cdb[2] = region;
    cdb[3] = 1;
    wire::putBe32(cdb + 6, bytes); // INC_512 clear, length in bytes
    return scsiCommand(RpmbLun, cdb, sizeof(cdb), dir, bytes, out);
}

bool rpmbRange(uint16_t start, unsigned blocks) {
    return blocks && blocks - 1 <= unsigned(UINT16_MAX - start);
}

} // namespace

Status Scsi::read10(uint8_t lun, uint64_t lba, uint32_t blocks, uint32_t blockBytes, void *buffer) {
    if (!buffer || !validBlocks(lun, lba, blocks, blockBytes)) return Status::Invalid;
    return controller_.execute(blockCommand(lun, uint32_t(lba), blocks, blockBytes, Direction::In, nullptr, false), buffer);
}

Status Scsi::write10(uint8_t lun, uint64_t lba, uint32_t blocks, uint32_t blockBytes,
                     const void *buffer, bool fua) {
    if (!buffer || !validBlocks(lun, lba, blocks, blockBytes)) return Status::Invalid;
    return controller_.execute(blockCommand(lun, uint32_t(lba), blocks, blockBytes, Direction::Out, buffer, fua), nullptr);
}

Status Scsi::synchronizeCache10(uint8_t lun) {
    if (lun >= 0x80) return Status::Invalid;
    const uint8_t cdb[10]{Sync10};
    // IMMED clear. The command completes only when cached writes are durable.
    return controller_.execute(scsiCommand(lun, cdb, sizeof(cdb)), nullptr, nullptr, 10000000);
}

Status Scsi::testUnitReady(uint8_t lun, Reply *reply) {
    if (lun >= 0x80 && lun != RpmbLun) return Status::Invalid;
    const uint8_t cdb[6]{Tur};
    return controller_.execute(scsiCommand(lun, cdb, sizeof(cdb)), nullptr, reply);
}

Status Scsi::inquiry(uint8_t lun, MediaIdentity &identity) {
    identity = {};
    if (lun >= 0x80) return Status::Invalid;
    uint8_t data[36]{};
    const uint8_t cdb[6]{Inquiry, 0, 0, 0, sizeof(data), 0};
    const Status status = controller_.execute(scsiCommand(lun, cdb, sizeof(cdb), Direction::In, sizeof(data)), data);
    if (status != Status::Ok) return status;
    if ((data[0] & 0x1f) || (data[0] >> 5) || (data[1] & 0x80) || data[4] < 31)
        return Status::Protocol;
    identity = {"Internal", "Virtual", "Solid State", "UFS", {}, {}, {}};
    wire::copy(identity.vendor, data + 8, 8);
    wire::copy(identity.product, data + 16, 16);
    wire::copy(identity.revision, data + 32, 4);
    return Status::Ok;
}

Status Scsi::readCapacity16(uint8_t lun, Capacity &capacity) {
    capacity = {};
    if (lun >= 0x80) return Status::Invalid;
    uint8_t reply[32]{};
    uint8_t cdb[16]{ServiceActionIn16, ReadCapacity16};
    wire::putBe32(cdb + 10, sizeof(reply));
    const Status status = controller_.execute(scsiCommand(lun, cdb, sizeof(cdb), Direction::In, sizeof(reply)), reply);
    if (status != Status::Ok) return status;
    const uint64_t last = wire::be64(reply);
    const uint32_t blockBytes = wire::be32(reply + 8);
    if (last == UINT64_MAX || blockBytes < 512 || blockBytes > MaxTransfer || (blockBytes & (blockBytes - 1)))
        return Status::Protocol;
    capacity = {last + 1, blockBytes};
    return Status::Ok;
}

Status Scsi::readDescriptor(uint8_t id, uint8_t index, void *buffer, uint16_t capacity, uint16_t &actual,
                            uint8_t selector) {
    actual = 0;
    if (!buffer || capacity < 2 || capacity > UINT8_MAX) return Status::Invalid;
    Command query{};
    query.upiu[0] = wire::Query;
    query.upiu[5] = 1;
    query.upiu[12] = wire::ReadDescriptor;
    query.upiu[13] = id;
    query.upiu[14] = index;
    query.upiu[15] = selector;
    wire::putBe16(query.upiu + 18, capacity);
    Reply reply{};
    const Status status = controller_.execute(query, nullptr, &reply);
    if (status != Status::Ok) return status;
    if (reply.upiu[6]) return Status::Device;
    const uint16_t length = wire::be16(reply.upiu + 10);
    if (!wire::equal(reply.upiu + 12, query.upiu + 12, 4) || length < 2 || length > capacity ||
        wire::be16(reply.upiu + 18) != length || reply.upiu[32] != length || reply.upiu[33] != id)
        return Status::Protocol;
    wire::copy(buffer, reply.upiu + 32, length);
    actual = length;
    return Status::Ok;
}

Status Scsi::rpmbScsi(const uint8_t *cdb, unsigned length, Direction dir, void *buffer,
                      uint32_t bytes, Reply *reply) {
    if (!cdb || !length) return Status::Invalid;
    if (cdb[0] == Tur) {
        if (length != 6 || dir != Direction::None || bytes || buffer || !wire::zero(cdb + 1, 5))
            return Status::Invalid;
        return testUnitReady(RpmbLun, reply);
    }
    if (cdb[0] != SecurityIn && cdb[0] != SecurityOut) return Status::Unsupported;
    const bool output = cdb[0] == SecurityOut;
    if (length != 12 || dir != (output ? Direction::Out : Direction::In) ||
        !buffer || !bytes || bytes > MaxTransfer || bytes % RpmbFrameBytes ||
        cdb[1] != RpmbProtocol || cdb[2] >= 4 || cdb[3] != 1 || cdb[4] || cdb[5] ||
        wire::be32(cdb + 6) != bytes || cdb[10] || cdb[11]) return Status::Invalid;
    return controller_.execute(scsiCommand(RpmbLun, cdb, length, dir, bytes, output ? buffer : nullptr),
                               output ? nullptr : buffer, reply);
}

Status Scsi::rpmbFrames(uint8_t region, const RpmbFrame *request, unsigned requestCount,
                        RpmbFrame *response, unsigned responseCount, const RpmbAuthenticator &auth,
                        uint16_t *deviceResult) {
    if (deviceResult) *deviceResult = 0;
    if (region >= 4 || !request || !requestCount || requestCount > MaxFrames ||
        !response || !responseCount || responseCount > MaxFrames || !auth.verify)
        return Status::Invalid;
    const uintptr_t req = reinterpret_cast<uintptr_t>(request), res = reinterpret_cast<uintptr_t>(response);
    const uint32_t requestBytes = requestCount * RpmbFrameBytes, responseBytes = responseCount * RpmbFrameBytes;
    if ((req <= res && res - req < requestBytes) || (res < req && req - res < responseBytes))
        return Status::Invalid;
    wire::clear(response, responseBytes);

    const auto *first = request->bytes;
    const uint16_t type = wire::be16(first + RequestResponse);
    const uint16_t address = wire::be16(first + Address);
    const uint32_t counter = wire::be32(first + Counter);
    const bool write = type == uint16_t(RpmbRequest::Write);
    switch (type) {
        case uint16_t(RpmbRequest::Counter):
            if (requestCount != 1 || responseCount != 1) return Status::Invalid;
            break;
        case uint16_t(RpmbRequest::Read):
            if (requestCount != 1 || !rpmbRange(address, responseCount) ||
                wire::be16(first + BlockCount) != responseCount) return Status::Invalid;
            break;
        case uint16_t(RpmbRequest::Write):
            if (responseCount != 1 || !rpmbRange(address, requestCount) || counter == UINT32_MAX)
                return Status::Invalid;
            for (unsigned i = 0; i < requestCount; ++i) {
                const auto *p = request[i].bytes;
                if (wire::be16(p + RequestResponse) != type || wire::be16(p + Address) != address ||
                    wire::be16(p + BlockCount) != requestCount || wire::be32(p + Counter) != counter ||
                    wire::be16(p + Result)) return Status::Invalid;
            }
            if (!auth.verify(auth.context, region, request, requestCount)) return Status::Refused;
            break;
        default:
            return Status::Unsupported;
    }
    if (!write && wire::zero(first + Nonce, 16)) return Status::Invalid;

    RpmbFrame result{};
    wire::putBe16(result.bytes + RequestResponse, 5);
    Exchange stages[3]{};
    unsigned count = 0;
    stages[count++].command = securityCommand(region, Direction::Out, requestBytes, request);
    if (write) stages[count++].command = securityCommand(region, Direction::Out, sizeof(result), &result);
    stages[count++] = {securityCommand(region, Direction::In, responseBytes), response, nullptr};
    Status status = controller_.executeBatch(stages, count);
    for (unsigned i = 0; status == Status::Ok && i < responseCount; ++i) {
        const auto *p = response[i].bytes;
        if (wire::be16(p + RequestResponse) != type << 8) status = Status::Protocol;
        else if (const uint16_t code = wire::be16(p + Result)) {
            if (deviceResult) *deviceResult = code;
            status = Status::Device;
        } else if (!write && !wire::equal(p + Nonce, first + Nonce, 16)) status = Status::Refused;
        else if (type == uint16_t(RpmbRequest::Read) &&
                 (wire::be16(p + Address) != address || wire::be16(p + BlockCount) != responseCount))
            status = Status::Protocol;
        else if (write && (wire::be16(p + Address) != address || wire::be32(p + Counter) != counter + 1))
            status = Status::Refused;
    }
    if (status == Status::Ok && !auth.verify(auth.context, region, response, responseCount))
        status = Status::Refused;
    if (status != Status::Ok) wire::clear(response, responseBytes);
    return status;
}

} // namespace dodge::ufs
