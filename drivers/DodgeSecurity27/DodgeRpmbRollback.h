// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "SecuritySupport.h"

namespace dodge::security27 {

inline constexpr uint8_t RpmbWellKnownLun = 0xc4;
inline constexpr size_t RpmbNonceBytes = 16;

struct RpmbFrame {
    uint8_t stuff[196];
    uint8_t mac[32];
    uint8_t data[256];
    uint8_t nonce[RpmbNonceBytes];
    uint8_t writeCounter[4];
    uint8_t address[2];
    uint8_t blockCount[2];
    uint8_t result[2];
    uint8_t message[2];
};
static_assert(sizeof(RpmbFrame) == 512 && offsetof(RpmbFrame, data) == 228);

struct RpmbIo {
    void *context;
    // Serialize the whole exchange with other consumers of the same RPMB W-LUN.
    bool (*begin)(void *);
    void (*end)(void *);
    // Return true only for successful SCSI completion with zero residual bytes.
    bool (*transfer)(void *, uint8_t lun, const uint8_t cdb[12], RpmbFrame &);
    // Fresh unpredictable bytes from a healthy RNG, across devices and reboots.
    bool (*randomNonce)(void *, uint8_t nonce[RpmbNonceBytes]);
    // HMAC-SHA256 using the provisioned 256-bit key for the configured region.
    bool (*hmacSha256)(void *, const void *, size_t, uint8_t mac[32]);
};

enum class RpmbResult {
    Ok, Invalid, Busy, IoError, Authentication, DeviceRejected, Counter, Replay,
    Unprovisioned, AlreadyProvisioned, InvalidRecord, Rollback,
};

struct RpmbBootState {
    uint64_t generation;
    uint32_t writeCounter;
    uint8_t bootNonce[RpmbNonceBytes];
};

class DodgeRpmbRollback {
public:
    // The board must reserve this block for this policy. minimumGeneration is
    // an independent, trusted floor. Key programming is handled by provisioning.
    DodgeRpmbRollback(RpmbIo io, uint8_t region, uint16_t address, uint64_t minimumGeneration)
        : io_(io), region_(region), address_(address), minimumGeneration_(minimumGeneration) {}
    DodgeRpmbRollback(const DodgeRpmbRollback &) = delete;
    DodgeRpmbRollback &operator=(const DodgeRpmbRollback &) = delete;

    // Trusted enrollment entry point for an authenticated all-zero reserved block.
    RpmbResult provision(uint64_t verifiedGeneration, RpmbBootState &out);
    // Only pass the generation from an authenticated VerifiedRoot manifest.
    // Success authorizes this boot and returns its durably committed nonce.
    RpmbResult commitBoot(uint64_t verifiedGeneration, RpmbBootState &out);

private:
    RpmbResult commit(uint64_t, RpmbBootState &, bool provisioning);
    RpmbResult readFrame(uint16_t message, const uint8_t nonce[RpmbNonceBytes], RpmbFrame &response);
    RpmbResult verify(const RpmbFrame &, uint16_t expectedMessage) const;
    RpmbResult writeRecord(const RpmbFrame &record, uint32_t counter);
    bool transfer(bool input, RpmbFrame &frame) const;

    const RpmbIo io_;
    const uint8_t region_;
    const uint16_t address_;
    const uint64_t minimumGeneration_;
    uint32_t highestCounter_ = 0;
    uint32_t lastRecordCounter_ = 0;
    uint64_t lastGeneration_ = 0;
    bool busy_ = false;
};

} // namespace dodge::security27
