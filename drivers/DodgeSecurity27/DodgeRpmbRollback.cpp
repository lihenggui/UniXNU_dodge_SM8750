// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeRpmbRollback.h"

namespace dodge::security27 {
namespace {
using detail::loadBE;
using detail::storeBE;

enum Message : uint16_t {
    ReadCounter = 0x0002, WriteData = 0x0003, ReadData = 0x0004, ReadResult = 0x0005,
    CounterResponse = 0x0200, WriteResponse = 0x0300, DataResponse = 0x0400,
};

constexpr size_t AuthenticatedBytes = sizeof(RpmbFrame) - offsetof(RpmbFrame, data);
static_assert(AuthenticatedBytes == 284);
constexpr uint8_t RecordMagic[] = {'D', 'O', 'D', 'G', 'E', '2', '7', 1};
constexpr size_t GenerationOffset = sizeof(RecordMagic);
constexpr size_t CounterOffset = GenerationOffset + sizeof(uint64_t);
constexpr size_t BootNonceOffset = CounterOffset + sizeof(uint32_t);
constexpr size_t ReservedOffset = BootNonceOffset + RpmbNonceBytes;

class TransportLease {
public:
    explicit TransportLease(const RpmbIo &io) : io_(io) {}
    ~TransportLease() { io_.end(io_.context); }
    TransportLease(const TransportLease &) = delete;
    TransportLease &operator=(const TransportLease &) = delete;

private:
    const RpmbIo &io_;
};

bool validRecord(const uint8_t data[256], RpmbBootState &state) {
    if (!detail::equal(data, RecordMagic, sizeof(RecordMagic)) ||
        !detail::filled(data + ReservedOffset, 256 - ReservedOffset, 0)) return false;
    state.generation = loadBE<uint64_t>(data + GenerationOffset);
    state.writeCounter = loadBE<uint32_t>(data + CounterOffset);
    detail::copy(state.bootNonce, data + BootNonceOffset, sizeof(state.bootNonce));
    return state.generation != 0 && state.writeCounter != 0 &&
           loadBE<uint32_t>(state.bootNonce) == state.writeCounter;
}

} // namespace

bool DodgeRpmbRollback::transfer(bool input, RpmbFrame &frame) const {
    // SECURITY PROTOCOL IN/OUT, UFS protocol, region + legacy RPMB selector.
    uint8_t cdb[12] = {uint8_t(input ? 0xa2 : 0xb5), 0xec, region_, 0x01};
    storeBE<uint32_t>(cdb + 6, sizeof(frame));
    return io_.transfer(io_.context, RpmbWellKnownLun, cdb, frame);
}

RpmbResult DodgeRpmbRollback::verify(const RpmbFrame &frame, uint16_t expectedMessage) const {
    uint8_t expected[32] = {};
    const detail::ScrubOnExit clearMac(expected);
    const auto *payload = reinterpret_cast<const uint8_t *>(&frame) + offsetof(RpmbFrame, data);
    if (!io_.hmacSha256(io_.context, payload, AuthenticatedBytes, expected) ||
        !detail::equal(expected, frame.mac, sizeof(expected))) return RpmbResult::Authentication;
    if (loadBE<uint16_t>(frame.message) != expectedMessage) return RpmbResult::DeviceRejected;
    const uint16_t result = loadBE<uint16_t>(frame.result);
    if (result & 0x80) return RpmbResult::Counter;
    return result == 0 ? RpmbResult::Ok : RpmbResult::DeviceRejected;
}

RpmbResult DodgeRpmbRollback::readFrame(uint16_t message, const uint8_t nonce[RpmbNonceBytes], RpmbFrame &response) {
    const bool data = message == ReadData;
    RpmbFrame request{};
    detail::copy(request.nonce, nonce, RpmbNonceBytes);
    storeBE<uint16_t>(request.message, message);
    if (data) {
        storeBE<uint16_t>(request.address, address_);
        storeBE<uint16_t>(request.blockCount, 1);
    }
    if (!transfer(false, request) || !transfer(true, response)) return RpmbResult::IoError;
    const RpmbResult result = verify(response, data ? DataResponse : CounterResponse);
    if (result != RpmbResult::Ok) return result;
    if (!detail::equal(nonce, response.nonce, RpmbNonceBytes)) return RpmbResult::Replay;
    if (data && (loadBE<uint16_t>(response.address) != address_ ||
                 loadBE<uint16_t>(response.blockCount) != 1)) return RpmbResult::DeviceRejected;
    return RpmbResult::Ok;
}

RpmbResult DodgeRpmbRollback::writeRecord(const RpmbFrame &record, uint32_t counter) {
    RpmbFrame request = record;
    const detail::ScrubOnExit clearRequest(request);
    storeBE<uint16_t>(request.message, WriteData);
    storeBE<uint32_t>(request.writeCounter, counter);
    storeBE<uint16_t>(request.address, address_);
    storeBE<uint16_t>(request.blockCount, 1);
    const auto *payload = reinterpret_cast<const uint8_t *>(&request) + offsetof(RpmbFrame, data);
    if (!io_.hmacSha256(io_.context, payload, AuthenticatedBytes, request.mac)) return RpmbResult::Authentication;

    RpmbFrame resultRequest{}, response{};
    storeBE<uint16_t>(resultRequest.message, ReadResult);
    if (!transfer(false, request) || !transfer(false, resultRequest) ||
        !transfer(true, response)) return RpmbResult::IoError;

    const RpmbResult result = verify(response, WriteResponse);
    if (result != RpmbResult::Ok) return result;
    if (loadBE<uint16_t>(response.address) != address_) return RpmbResult::DeviceRejected;
    if (loadBE<uint32_t>(response.writeCounter) != counter + 1) return RpmbResult::Counter;
    highestCounter_ = counter + 1;
    return RpmbResult::Ok;
}

RpmbResult DodgeRpmbRollback::provision(uint64_t generation, RpmbBootState &out) {
    return commit(generation, out, true);
}

RpmbResult DodgeRpmbRollback::commitBoot(uint64_t generation, RpmbBootState &out) {
    return commit(generation, out, false);
}

RpmbResult DodgeRpmbRollback::commit(uint64_t generation, RpmbBootState &out, bool provisioning) {
    detail::erase(&out, sizeof(out));
    if (!generation || region_ > 3 || !io_.begin || !io_.end || !io_.transfer ||
        !io_.randomNonce || !io_.hmacSha256) return RpmbResult::Invalid;
    if (generation < minimumGeneration_) return RpmbResult::Rollback;
    detail::Operation operation(busy_);
    if (!operation || !io_.begin(io_.context)) return RpmbResult::Busy;
    const TransportLease lease(io_);

    uint8_t challenges[3][RpmbNonceBytes] = {};
    const detail::ScrubOnExit clearChallenges(challenges);
    for (size_t i = 0; i < 3; ++i) {
        if (!io_.randomNonce(io_.context, challenges[i]) ||
            detail::filled(challenges[i], RpmbNonceBytes, 0) ||
            detail::filled(challenges[i], RpmbNonceBytes, 0xff)) return RpmbResult::Authentication;
        for (size_t earlier = 0; earlier < i; ++earlier) {
            if (detail::equal(challenges[i], challenges[earlier], RpmbNonceBytes)) return RpmbResult::Replay;
        }
    }

    RpmbFrame response{};
    const detail::ScrubOnExit clearResponse(response);
    RpmbResult result = readFrame(ReadCounter, challenges[0], response);
    if (result != RpmbResult::Ok) return result;
    const uint32_t counter = loadBE<uint32_t>(response.writeCounter);
    if (counter < highestCounter_ || counter == UINT32_MAX) return RpmbResult::Counter;
    highestCounter_ = counter;

    result = readFrame(ReadData, challenges[1], response);
    if (result != RpmbResult::Ok) return result;
    if (detail::filled(response.data, sizeof(response.data), 0)) {
        if (lastRecordCounter_) return RpmbResult::Replay;
        if (!provisioning) return RpmbResult::Unprovisioned;
    } else {
        RpmbBootState saved{};
        const detail::ScrubOnExit clearSaved(saved);
        if (!validRecord(response.data, saved)) return RpmbResult::InvalidRecord;
        if (saved.writeCounter > counter) return RpmbResult::Counter;
        if (saved.writeCounter < lastRecordCounter_ || saved.generation < lastGeneration_) return RpmbResult::Replay;
        lastRecordCounter_ = saved.writeCounter;
        lastGeneration_ = saved.generation;
        if (provisioning) return RpmbResult::AlreadyProvisioned;
        if (generation < saved.generation) return RpmbResult::Rollback;
    }

    RpmbFrame record{};
    const detail::ScrubOnExit clearRecord(record);
    detail::copy(record.data, RecordMagic, sizeof(RecordMagic));
    storeBE<uint64_t>(record.data + GenerationOffset, generation);
    storeBE<uint32_t>(record.data + CounterOffset, counter + 1);
    storeBE<uint32_t>(record.data + BootNonceOffset, counter + 1);
    detail::copy(record.data + BootNonceOffset + sizeof(counter), challenges[1], RpmbNonceBytes - sizeof(counter));

    result = writeRecord(record, counter);
    if (result != RpmbResult::Ok) return result;
    // A result frame has no request nonce. Confirm the actual write with a
    // separate authenticated, challenged read of the reserved block.
    result = readFrame(ReadData, challenges[2], response);
    if (result != RpmbResult::Ok) return result;
    if (!detail::equal(response.data, record.data, sizeof(record.data))) return RpmbResult::Replay;
    if (!validRecord(response.data, out)) return RpmbResult::InvalidRecord;
    lastRecordCounter_ = out.writeCounter;
    lastGeneration_ = out.generation;
    return RpmbResult::Ok;
}

} // namespace dodge::security27
