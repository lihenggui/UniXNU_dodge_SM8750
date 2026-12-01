#pragma once

#include "Sm8750Io.h"

namespace dodge::sm8750 {

enum class CmdDbSlave : uint8_t { arc = 3, vrm = 4, bcm = 5 };
struct CmdDbResource {
    uint32_t address;
    const uint8_t *aux;
    uint16_t auxBytes;
};

// Caller owns an immutable snapshot for the life of the view and its results.
class CmdDb {
public:
    CmdDb(const void *data, size_t bytes) : data_(static_cast<const uint8_t *>(data)), bytes_(bytes) {}
    Status lookup(const char *name, CmdDbSlave slave, CmdDbResource &out) const;

private:
    const uint8_t *data_;
    size_t bytes_;
};

class Rpmh {
public:
    Rpmh(Mmio drv2, CmdDb db) : regs_(drv2), db_(db) {}
    // S7I disable and votes below its boot/live floor are rejected.
    Status voteRail(const char *name, unsigned millivolts, bool enable, unsigned polls);
    // Average/peak are in decimal kB/s, and busWidth is in bytes.
    Status voteBandwidth(const char *name, uint32_t average, uint32_t peak,
                         uint16_t busWidth, unsigned polls);

private:
    struct Command { uint32_t address, data; };
    struct Layout { uint32_t wait, control, status, enable, msg, stride; };
    struct Pending {
        uint32_t mask, base, commands;
        uint32_t saved[2][3];
        unsigned programmed;
        bool irqEnabled, observedInFlight;
    };
    Status transfer(const Command *commands, unsigned count, unsigned polls, uint32_t *response = nullptr);
    Status completion(Layout layout);
    Status cleanup(Layout layout, unsigned polls);

    Mmio regs_;
    CmdDb db_;
    TryLock lock_;
    Pending pending_{};
    unsigned s7iFloor_ = 0;
};

} // namespace dodge::sm8750
