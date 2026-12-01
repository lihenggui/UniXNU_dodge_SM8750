// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeUfsController.h"

namespace dodge::ufs {

constexpr uint8_t RpmbLun = 0xc4, RpmbProtocol = 0xec;
constexpr unsigned RpmbFrameBytes = 512;
struct RpmbFrame { uint8_t bytes[RpmbFrameBytes]; };
enum class RpmbRequest : uint16_t { Counter = 2, Write = 3, Read = 4 };
struct RpmbAuthenticator {
    void *context;
    // Verify the JEDEC MAC over the authenticated fields of all supplied
    // frames using the key for this region. The key stays with the caller.
    bool (*verify)(void *, uint8_t region, const RpmbFrame *, unsigned);
};

struct Capacity {
    uint64_t blocks;
    uint32_t blockBytes;
};
struct MediaIdentity {
    const char *location;
    const char *interconnect;
    const char *medium;
    const char *bus;
    char vendor[9], product[17], revision[5];
};

class Scsi {
public:
    explicit Scsi(Controller &controller) : controller_(controller) {}

    Status read10(uint8_t lun, uint64_t lba, uint32_t blocks, uint32_t blockBytes, void *);
    Status write10(uint8_t lun, uint64_t lba, uint32_t blocks, uint32_t blockBytes, const void *,
                   bool fua = false);
    Status synchronizeCache10(uint8_t lun);
    Status testUnitReady(uint8_t lun, Reply * = nullptr);
    Status inquiry(uint8_t lun, MediaIdentity &);
    Status readCapacity16(uint8_t lun, Capacity &);
    Status readDescriptor(uint8_t id, uint8_t index, void *, uint16_t capacity, uint16_t &actual,
                          uint8_t selector = 0);

    // ShengUfs-style raw transport for a trusted RPMB owner. Buffers contain
    // JEDEC frames and their authentication material. Raw calls are individual
    // commands. Use rpmbFrames() to keep a complete exchange serialized.
    Status rpmbScsi(const uint8_t *cdb, unsigned length, Direction, void *buffer,
                    uint32_t bytes, Reply * = nullptr);
    // Normal RPMB regions 0..3. Request and response buffers are disjoint.
    // For writes, supply presigned frames and the current authenticated counter.
    // For reads and counter requests, supply a fresh nonce. Exchange errors
    // clear the response. An uncertain write is never replayed by the driver.
    Status rpmbFrames(uint8_t region, const RpmbFrame *request, unsigned requestCount,
                      RpmbFrame *response, unsigned responseCount, const RpmbAuthenticator &,
                      uint16_t *deviceResult = nullptr);

private:
    Controller &controller_;
};

} // namespace dodge::ufs
