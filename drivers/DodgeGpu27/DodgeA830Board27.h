// SPDX-License-Identifier: MIT
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace DodgeGpu27 {

enum class Result {
    Ok, NoHardware, Unsupported, Invalid, Denied, Busy, Capacity, Alias,
    Timeout, Fault, NotReady, Stale
};
using Task = uintptr_t; // Retained kernel task identity, never a Mach port name from the wire.

struct Window { uint64_t base, bytes; };
enum WindowId { Gpu, Rscc, CxDbgc, CxMisc, Gmu, GmuAo, Smmu, GpuCc, Gcc,
                CommandDb, Smem, Zap, Qfprom, RscDrv2, AossMsgram, Ipcc, Tsens, WindowCount };
struct BoardFacts {
    Window windows[WindowCount], llcc[6];
    uint32_t gpuIrq, cxHostIrq, hfiIrq, gmuIrq, smmuIrq, contextIrqs[4], scmWaitqIrq;
    uint16_t gpuSid, lpacSid, gmuSid;
    unsigned gpuSlot, lpacSlot, gmuSlot, gpuBank, gmuBank;
    uint32_t actlr, chipId, vendorId;
    uint8_t sensors[8];
    uint16_t speedFuseOffset, speedFuseMask;
    uint8_t ubwcMode, minAccessLength, highestBankBit;
    unsigned poolMiB;
};

struct Opp {
    uint32_t khz, corner, busMin, bus, busMax, acd;
};
struct Bin {
    int speedFuse;
    unsigned skuMask, initial, count;
    const Opp *levels;
};
struct OppTable {
    const Opp *levels;
    unsigned count, initial;
    int bin;
};
struct GmuOpp { uint32_t khz, corner; };
struct FirmwarePin { const char *name; size_t length; uint8_t sha256[32]; };
struct Firmware { const uint8_t *data; size_t length; };
constexpr unsigned FirmwareCount = 4;
constexpr unsigned BinCount = 6;
constexpr unsigned MaxPolls = 1024;

const BoardFacts &boardFacts();
const Bin *bins();
const GmuOpp *gmuOpps(); // Two frequencies.
const uint32_t *ddrVotes(); // Twelve entries, in kB/s.
const uint32_t *cnocVotes(); // Two entries.
OppTable selectOpps(int speedFuse, int sku);
const FirmwarePin *firmwarePins();
bool verifyFirmware(unsigned image, const Firmware &);

struct BoardOps {
    void *cookie;
    // Probe using the platform device tree/SoC service before touching accelerator MMIO.
    Result (*probe)(void *, uint32_t *soc, uint32_t *chip, int *speedFuse, int *sku);
    // Bring up the native A830 platform and program the HFI performance, bus
    // and ACD tables for the selected bin. Firmware is immutable and verified.
    Result (*start)(void *, const BoardFacts &, const Firmware *, const OppTable &);
    // Submit GX_BW_PERF_VOTE for this OPP and await its acknowledgment.
    // HFI reserves level 0 for XO, so the supplied level is one-based.
    Result (*vote)(void *, unsigned hfiLevel, const Opp &, unsigned pollBudget);
    bool (*temperature)(void *, unsigned sensor, int *milliCelsius);
    // Publish the pair together as 4-byte LE IOKit data properties.
    bool (*publishIds)(void *, const uint8_t vendor[4], const uint8_t device[4]);
    void (*stop)(void *); // Clean up a partial or complete start.
};

class DodgeA830Board27 {
public:
    Result start(const BoardOps &, const Firmware *);
    void stop();
    Result setLevel(unsigned index);
    Result scale(uint32_t minimumKHz, uint32_t requestedKHz);
    const OppTable &opps() const { return opps_; }
    unsigned level() const { return level_; }
    bool ready() const { return ready_; }
private:
    BoardOps ops_{};
    OppTable opps_{};
    unsigned level_{};
    bool ready_{};
};

} // namespace DodgeGpu27
