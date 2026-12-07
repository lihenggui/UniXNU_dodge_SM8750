// SPDX-License-Identifier: BSD-2-Clause-Patent
// OnePlus 13 (dodge, SM8750) USB Host controller bring-up behind AppleUSBXHCI (iPadOS 27.0.1 24A446).
// Configures SM8750 GCC USB30 clocks/GDSC (safety-gated), Apps SMMU SID 0x40 64 GiB WB identity map,
// eUSB2 repeater host clock (SPMI pmih0108@7/fd00), DWC3 host switch (UTMI-as-PIPE USB 2.0 HS for
// orientation-independent first bring-up), and attaches DodgeUsbXhci : AppleUSBXHCI on DodgeUsbXhciNub.
#include "OriginalUsbXhciABI.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>

extern "C" {
IOReturn armcpu_spi_attach(uint32_t intid, bool edge, void (*handler)(void *), void *context,
                           uint32_t *out, uint64_t *count);
IOReturn armcpu_spi_mask(uint32_t intid, bool masked);
}

namespace {

// SM8750 / OnePlus 13 hardware constants (verified against hardware/dodge-usb.json).
constexpr uint64_t kDwc3Base = 0x0a600000;
constexpr uint32_t kXhciBytes = 0x8000;
constexpr uint64_t kQscratchPage = 0x0a6f8000;
constexpr uint32_t kQscratchOff = 0x800;
constexpr uint64_t kGccBase = 0x00100000;
constexpr uint32_t kGccBytes = 0x100000;
constexpr uint64_t kSmmuBase = 0x15000000;
constexpr uint32_t kSmmuBytes = 0x100000;
constexpr uint16_t kUsbSid = 0x40;
constexpr uint32_t kUsbIrq = 133 + 32; // GIC SPI 133 -> INTID 165

// SM8750 GCC USB30 offsets.
constexpr uint32_t kGccGpll0Mode = 0x00000;
constexpr uint32_t kGccGpllVote = 0x52020;
constexpr uint32_t kGccUsb30Gdsc = 0x39004;
constexpr uint32_t kGccUsb30Master = 0x39018;
constexpr uint32_t kGccUsb30Sleep = 0x39028;
constexpr uint32_t kGccUsb30MockUtmi = 0x3902c;
constexpr uint32_t kGccUsb30MasterRcg = 0x39030;
constexpr uint32_t kGccUsb30MockUtmiRcg = 0x39048;
constexpr uint32_t kGccCfgNocUsb3Axi = 0x3908c;
constexpr uint32_t kGccAggreUsb3Axi = 0x39090;

// QSCRATCH offsets.
constexpr uint32_t kQsGeneralCfg = 0x08;
constexpr uint32_t kQsHsPhyCtrl = 0x10;
constexpr uint32_t kQsSsPhyCtrl = 0x30;
constexpr uint32_t kQsPipeUtmiClkSel = 1u << 0;
constexpr uint32_t kQsPipe3PhystatusSw = 1u << 3;
constexpr uint32_t kQsPipeUtmiClkDis = 1u << 8;
constexpr uint32_t kQsUtmiOtgVbusValid = 1u << 20;
constexpr uint32_t kQsSwSessvldSel = 1u << 28;
constexpr uint32_t kQsLane0PwrPresent = 1u << 24;

// DWC3 core offsets.
constexpr uint32_t kGctl = 0xc110;
constexpr uint32_t kGsts = 0xc118;
constexpr uint32_t kGsnpsid = 0xc120;
constexpr uint32_t kGuctl = 0xc12c;
constexpr uint32_t kGversion = 0xc1a0;
constexpr uint32_t kGusb2PhyCfg = 0xc200;
constexpr uint32_t kGusb3PipeCtl = 0xc2c0;
constexpr uint32_t kGevntSiz = 0xc408;
constexpr uint32_t kDctl = 0xc704;
constexpr uint32_t kDsts = 0xc70c;

constexpr uint32_t kGctlDsblClkGtng = 1u << 0;
constexpr uint32_t kGctlCoreSoftReset = 1u << 11;
constexpr uint32_t kGctlPrtcapMask = 3u << 12;
constexpr uint32_t kGctlPrtcapHost = 1u << 12;
constexpr uint32_t kGuctlHstInAutoRetry = 1u << 14;
constexpr uint32_t kDctlRunStop = 1u << 31;
constexpr uint32_t kDctlCsftrst = 1u << 30;
constexpr uint32_t kDctlUlstChngReqMask = 0xfu << 5;
constexpr uint32_t kDstsDevCtrlHlt = 1u << 22;
constexpr uint32_t kGevntSizIntMask = 1u << 31;
constexpr uint32_t kDwc31Version190a = 0x3139302a;

// SPMI v7 (pmih0108@7/eusb2-repeater@fd00).
constexpr uint64_t kSpmiCore = 0x0c400000;
constexpr uint64_t kSpmiCnfg = 0x0c42d000;
constexpr uint64_t kSpmiChnl = 0x0c500000;
constexpr uint16_t kRepeaterPpid = 0x7fd;
constexpr uint8_t kRptForceEn5 = 0xe8;
constexpr uint8_t kRptForceVal5 = 0xed;
constexpr uint8_t kRptClk19p2 = 1u << 6;

struct Region {
    IOMemoryMap *map = nullptr;
    volatile uint32_t *va = nullptr;
    bool open(uint64_t pa, uint64_t bytes) {
        IODeviceMemory *mem = IODeviceMemory::withRange(pa, bytes);
        map = mem ? mem->map(kIOMapAnywhere | kIOMapInhibitCache) : nullptr;
        OSSafeReleaseNULL(mem);
        va = map ? reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress()) : nullptr;
        return va != nullptr;
    }
    void close() {
        OSSafeReleaseNULL(map);
        va = nullptr;
    }
    uint32_t rd(uint32_t off) const { return va[off / 4]; }
    void wr(uint32_t off, uint32_t v) const {
        va[off / 4] = v;
        __asm__ volatile("dsb sy" ::: "memory");
    }
};

inline void barrier() { __asm__ volatile("dsb sy" ::: "memory"); }

Region gGcc, gDwc3, gQscratch, gSmmu;
IOBufferMemoryDescriptor *gSmmuTable = nullptr;
bool gBroughtUp = false;
uint32_t gSmmuCbOff = 0;

bool waitBits(const Region &r, uint32_t off, uint32_t mask, uint32_t want, uint32_t timeoutUs, uint32_t stepUs) {
    for (uint32_t t = 0;; t += stepUs) {
        if ((r.rd(off) & mask) == want) return true;
        if (t >= timeoutUs) return false;
        if (stepUs >= 1000) IOSleep(stepUs / 1000);
        else IODelay(stepUs);
    }
}

bool glueClocked() {
    if (!gGcc.va) return false;
    const bool gdscOn = (gGcc.rd(kGccUsb30Gdsc) & (1u << 31)) != 0;
    const bool masterOn = (gGcc.rd(kGccUsb30Master) & (1u << 31)) == 0;
    const bool sleepOn = (gGcc.rd(kGccUsb30Sleep) & (1u << 31)) == 0;
    const bool cfgOn = (gGcc.rd(kGccCfgNocUsb3Axi) & (1u << 31)) == 0;
    const bool aggreOn = (gGcc.rd(kGccAggreUsb3Axi) & (1u << 31)) == 0;
    return gdscOn && masterOn && sleepOn && cfgOn && aggreOn;
}

bool ensureClocks() {
    if (glueClocked()) {
        IOLog("DodgeUsbXhci: GCC USB30 GDSC and branch clocks already ON\n");
        return true;
    }
    IOLog("DodgeUsbXhci: GCC USB30 clocks cold (gdsc=%#x m=%#x s=%#x c=%#x a=%#x); enabling\n",
          gGcc.rd(kGccUsb30Gdsc), gGcc.rd(kGccUsb30Master), gGcc.rd(kGccUsb30Sleep),
          gGcc.rd(kGccCfgNocUsb3Axi), gGcc.rd(kGccAggreUsb3Axi));
    if (!(gGcc.rd(kGccGpll0Mode) & (1u << 31))) {
        gGcc.wr(kGccGpllVote, gGcc.rd(kGccGpllVote) | 1u);
        waitBits(gGcc, kGccGpll0Mode, 1u << 31, 1u << 31, 5000, 50);
    }
    gGcc.wr(kGccUsb30Gdsc, gGcc.rd(kGccUsb30Gdsc) & ~1u);
    if (!waitBits(gGcc, kGccUsb30Gdsc, 1u << 31, 1u << 31, 50000, 100)) return false;

    auto setRcg = [](uint32_t cmdOff, uint32_t cfgVal) {
        const uint32_t keep = gGcc.rd(cmdOff + 4) & ~0x371fu;
        gGcc.wr(cmdOff + 4, keep | cfgVal);
        gGcc.wr(cmdOff, gGcc.rd(cmdOff) | 1u);
        waitBits(gGcc, cmdOff, 1u, 0u, 5000, 50);
    };
    setRcg(kGccUsb30MasterRcg, 0x105);
    setRcg(kGccUsb30MockUtmiRcg, 0x001);

    const uint32_t branches[] = {
        kGccCfgNocUsb3Axi, kGccAggreUsb3Axi, kGccUsb30Master, kGccUsb30Sleep, kGccUsb30MockUtmi,
    };
    for (uint32_t off : branches) {
        gGcc.wr(off, gGcc.rd(off) | 1u);
        waitBits(gGcc, off, 1u << 31, 0u, 5000, 50);
    }
    return glueClocked();
}

void repeaterHostMode() {
    Region core, cnfg, chnl;
    if (!core.open(kSpmiCore, 0x3000) || !cnfg.open(kSpmiCnfg, 0x1000)) {
        core.close(); cnfg.close();
        return;
    }
    const uint32_t ver = core.rd(0), count = core.rd(4) & 0x7ffu;
    int apid = -1;
    if (ver >= 0x70000000u && ver < 0x80000000u && count && count <= 1024) {
        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t map = core.rd(0x2000 + 4 * i);
            if (map && ((map >> 8) & 0xfffu) == kRepeaterPpid) {
                const uint32_t owner = cnfg.rd(4 * i) & 7u;
                if (owner == 0) { apid = static_cast<int>(i); break; }
                if (apid < 0) apid = -2 - static_cast<int>(owner);
            }
        }
    }
    if (apid >= 0 && chnl.open(kSpmiChnl + static_cast<uint64_t>(apid) * 0x1000u, 0x1000)) {
        auto writeByte = [&](uint8_t reg, uint8_t val) {
            chnl.wr(0x10, val);
            chnl.wr(0x00, static_cast<uint32_t>(reg) << 4);
            return waitBits(chnl, 0x08, 1u, 1u, 2000, 10) && ((chnl.rd(0x08) & 0xeu) == 0);
        };
        const bool ok = writeByte(kRptForceEn5, kRptClk19p2) && writeByte(kRptForceVal5, kRptClk19p2);
        IOLog("DodgeUsbXhci: eUSB2 repeater APID=%d host-clk=%s\n", apid, ok ? "ok" : "err");
    } else {
        IOLog("DodgeUsbXhci: eUSB2 repeater SPMI skip (apid=%d)\n", apid);
    }
    chnl.close(); cnfg.close(); core.close();
}

bool setupSmmuIdentity() {
    if (!gSmmu.open(kSmmuBase, kSmmuBytes)) return false;
    const uint32_t scr0 = gSmmu.rd(0), idr0 = gSmmu.rd(0x20), idr1 = gSmmu.rd(0x24), idr2 = gSmmu.rd(0x28);
    unsigned groups = idr0 & 0xffu;
    if (groups > 128u) groups = 128u;
    const unsigned banks = idr1 & 0xffu;
    const unsigned pages = 1u << (((idr1 >> 28) & 7u) + 1u);
    const unsigned pageSize = (idr1 >> 31) ? 65536u : 4096u;
    IOLog("DodgeUsbXhci: SMMU scr0=%#x idr0=%#x idr1=%#x idr2=%#x g=%u b=%u p=%u ps=%u\n",
          scr0, idr0, idr1, idr2, groups, banks, pages, pageSize);
    if (!(idr0 & (1u << 30)) || !groups || banks < 2 || banks > 128 || pages > 128 ||
        pageSize != 4096u || static_cast<uint64_t>(pages + banks) * pageSize > kSmmuBytes) {
        IOLog("DodgeUsbXhci: unsupported SMMU geometry\n");
        return false;
    }

    // Find existing SID 0x40 slot or first free slot; record used context banks.
    uint64_t usedBanks[2] = {0, 0};
    unsigned slot = ~0u, freeSlot = ~0u;
    for (unsigned i = 0; i < groups; ++i) {
        const uint32_t smr = gSmmu.rd(0x800 + 4 * i);
        const uint32_t s2cr = gSmmu.rd(0xc00 + 4 * i);
        if (!(smr & 0x80000000u)) {
            if (freeSlot == ~0u) freeSlot = i;
            continue;
        }
        if (((s2cr >> 16) & 3u) == 0 && (s2cr & 0xffu) < banks) {
            usedBanks[(s2cr & 0xffu) / 64] |= 1ull << ((s2cr & 0xffu) % 64);
        }
        const uint32_t mask = (smr >> 16) & 0x7fffu;
        if (((smr ^ kUsbSid) & 0x7fffu & ~mask) == 0 && mask == 0) {
            slot = i;
        }
    }
    if (slot == ~0u) slot = freeSlot;
    if (slot == ~0u) {
        IOLog("DodgeUsbXhci: no free SMMU stream slot for SID 0x40\n");
        return false;
    }

    // Skip bank (banks - 1), which is Qualcomm's shared bypass bank; pick highest unused bank >= 1.
    unsigned bank = ~0u;
    for (unsigned b = banks - 1; b-- > 1;) {
        if ((usedBanks[b / 64] >> (b % 64)) & 1ull) continue;
        const uint32_t cb = (pages + b) * 4096u;
        if (gSmmu.rd(cb) & 1u) continue;
        bank = b;
        break;
    }
    if (bank == ~0u) {
        IOLog("DodgeUsbXhci: no free SMMU context bank\n");
        return false;
    }

    // Allocate 4 KiB-aligned stage-1 L1 page table inside 36-bit (64 GiB) identity space.
    gSmmuTable = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
        kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous, 4096, 0x0000000FFFFFF000ULL);
    if (!gSmmuTable || gSmmuTable->prepare() != kIOReturnSuccess) {
        IOLog("DodgeUsbXhci: failed to allocate SMMU L1 table\n");
        OSSafeReleaseNULL(gSmmuTable);
        return false;
    }
    const uint64_t ptPhys = gSmmuTable->getPhysicalAddress();
    uint64_t *entries = reinterpret_cast<uint64_t *>(gSmmuTable->getBytesNoCopy());
    if (!entries || (ptPhys & 4095u) || ptPhys < (2ull << 30) || ptPhys >= (1ull << 36)) {
        IOLog("DodgeUsbXhci: SMMU L1 table out of range phys=%#llx\n", ptPhys);
        return false;
    }
    bzero(entries, 4096);
    // Map 2 GiB .. 64 GiB (62 x 1 GiB blocks) as WBWA Inner-Shareable (attr index 0, AF=1, SH=3).
    for (uint64_t gib = 2; gib < 64; ++gib) {
        entries[gib] = (gib << 30) | 0x741ull;
    }
    for (uint32_t off = 0; off < 4096; off += 64) {
        __asm__ volatile("dc cvac, %0" :: "r"(reinterpret_cast<uintptr_t>(entries) + off) : "memory");
    }
    barrier();

    const uint32_t cb = (pages + bank) * 4096u;
    gSmmuCbOff = cb;
    const uint32_t asid = bank;
    uint32_t oas = (idr2 >> 4) & 7u;
    if (oas > 2u) oas = 2u;
    gSmmu.wr(0x1800 + 4 * bank, 1u);                  // CBA2R: AArch64
    gSmmu.wr(0x1000 + 4 * bank, 0x1f300u);            // CBAR: Stage-1, WBWA/IS
    gSmmu.wr(cb + 0x10, oas | (7u << 15));            // TCR2: SEP=7, PASize=oas (36/40b)
    gSmmu.wr(cb + 0x30, 0x80351cu);                   // TCR: T0SZ=28 (36b), EPD1=1, WBWA/IS, 4K
    gSmmu.wr(cb + 0x20, static_cast<uint32_t>(ptPhys));
    gSmmu.wr(cb + 0x24, static_cast<uint32_t>(ptPhys >> 32) | (asid << 16));
    gSmmu.wr(cb + 0x28, 0u);
    gSmmu.wr(cb + 0x2c, asid << 16);
    gSmmu.wr(cb + 0x34, 0u);                          // CONTEXTIDR
    gSmmu.wr(cb + 0x38, 0xffu);                       // MAIR0[0] = Normal WBWA
    gSmmu.wr(cb + 0x3c, 0u);
    gSmmu.wr(cb + 0x610, asid);                       // CB TLBIASID (non-secure safe)
    gSmmu.wr(cb + 0x7f0, 0u);                         // CB TLBSYNC
    waitBits(gSmmu, cb + 0x7f4, 1u, 0u, 5000, 10);
    gSmmu.wr(cb + 0x58, gSmmu.rd(cb + 0x58));         // Clear FSR
    gSmmu.wr(cb + 0x00, 0x1027u);                     // SCTLR: M=1, TRE=1, AFE=1, CFRE=1, ASIDPNE=1

    // Point SID 0x40 -> Stage-1 context bank.
    gSmmu.wr(0xc00 + 4 * slot, bank);                 // S2CR: TYPE=0 (Translation), CBNDX=bank
    gSmmu.wr(0x800 + 4 * slot, 0x80000000u | kUsbSid);// SMR: VALID=1, MASK=0, ID=0x40

    IOLog("DodgeUsbXhci: SMMU SID 0x40 -> slot=%u bank=%u sctlr=%#x pt=%#llx (2..64GiB WB-IS)\n",
          slot, bank, gSmmu.rd(cb), ptPhys);
    return (gSmmu.rd(cb) & 1u) != 0;
}

bool switchDwc3ToHost() {
    if (!glueClocked()) return false;
    const uint32_t gsnpsid = gDwc3.rd(kGsnpsid);
    const uint32_t gver = gDwc3.rd(kGversion);
    const uint32_t ip = gsnpsid >> 16;
    if (ip != 0x5533u && ip != 0x3331u && ip != 0x3332u) {
        IOLog("DodgeUsbXhci: unexpected GSNPSID=%#x\n", gsnpsid);
        return false;
    }
    const uint32_t gctlFound = gDwc3.rd(kGctl);
    const uint32_t modeFound = (gctlFound & kGctlPrtcapMask) >> 12;
    IOLog("DodgeUsbXhci: DWC3 GSNPSID=%#x GVER=%#x GCTL=%#x mode=%u\n", gsnpsid, gver, gctlFound, modeFound);

    if (modeFound != 1u) {
        gDwc3.wr(kGevntSiz, gDwc3.rd(kGevntSiz) | kGevntSizIntMask);
        const uint32_t dctl = gDwc3.rd(kDctl) & ~kDctlUlstChngReqMask;
        if (dctl & kDctlRunStop) {
            gDwc3.wr(kDctl, dctl & ~kDctlRunStop);
            waitBits(gDwc3, kDsts, kDstsDevCtrlHlt, kDstsDevCtrlHlt, 100000, 100);
        }
    }

    // QSCRATCH: clear device VBUS overrides and route UTMI clock as PIPE clock (HS 480 Mbps).
    if (!glueClocked()) return false;
    gQscratch.wr(kQscratchOff + kQsSsPhyCtrl, gQscratch.rd(kQscratchOff + kQsSsPhyCtrl) & ~kQsLane0PwrPresent);
    if (!glueClocked()) return false;
    gQscratch.wr(kQscratchOff + kQsHsPhyCtrl,
                 gQscratch.rd(kQscratchOff + kQsHsPhyCtrl) & ~(kQsUtmiOtgVbusValid | kQsSwSessvldSel));
    if (!glueClocked()) return false;
    gQscratch.wr(kQscratchOff + kQsGeneralCfg, gQscratch.rd(kQscratchOff + kQsGeneralCfg) | kQsPipeUtmiClkDis);
    IODelay(100);
    if (!glueClocked()) return false;
    gQscratch.wr(kQscratchOff + kQsGeneralCfg,
                 gQscratch.rd(kQscratchOff + kQsGeneralCfg) | kQsPipeUtmiClkSel | kQsPipe3PhystatusSw);
    IODelay(100);
    if (!glueClocked()) return false;
    gQscratch.wr(kQscratchOff + kQsGeneralCfg, gQscratch.rd(kQscratchOff + kQsGeneralCfg) & ~kQsPipeUtmiClkDis);

    // Core soft reset from non-host role.
    if (modeFound != 1u) {
        gDwc3.wr(kDctl, (gDwc3.rd(kDctl) & ~(kDctlRunStop | kDctlUlstChngReqMask)) | kDctlCsftrst);
        waitBits(gDwc3, kDctl, kDctlCsftrst, 0u, 250000, 1000);
        if (ip == 0x5533u || (ip == 0x3331u && gver < kDwc31Version190a)) {
            gDwc3.wr(kGctl, gDwc3.rd(kGctl) | kGctlCoreSoftReset);
            IOSleep(100);
            gDwc3.wr(kGctl, gDwc3.rd(kGctl) & ~kGctlCoreSoftReset);
        }
    }

    // snps,dis_u2_susphy_quirk, snps,dis_enblslpm_quirk, snps,dis_u3_susphy_quirk.
    gDwc3.wr(kGusb2PhyCfg, gDwc3.rd(kGusb2PhyCfg) & ~((1u << 6) | (1u << 8)));
    gDwc3.wr(kGusb3PipeCtl, gDwc3.rd(kGusb3PipeCtl) & ~(1u << 17));
    gDwc3.wr(kGctl, (gDwc3.rd(kGctl) & ~kGctlPrtcapMask) | kGctlPrtcapHost | kGctlDsblClkGtng);
    gDwc3.wr(kGuctl, gDwc3.rd(kGuctl) | kGuctlHstInAutoRetry);

    const bool isHost = waitBits(gDwc3, kGsts, 3u, 1u, 100000, 100);
    IOLog("DodgeUsbXhci: host switch %s (GCTL=%#x GSTS=%#x CAPLEN=%#x HCS1=%#x)\n",
          isHost ? "OK" : "TIMEOUT", gDwc3.rd(kGctl), gDwc3.rd(kGsts), gDwc3.rd(0), gDwc3.rd(4));
    return isHost;
}

} // namespace

class DodgeUsbXhciNub;
namespace {
DodgeUsbXhciNub *volatile gActiveNub = nullptr;
bool gIrqAttached = false;
volatile uint32_t gIrqCount = 0;
} // namespace

class DodgeUsbXhciNub : public IOService {
    OSDeclareDefaultStructors(DodgeUsbXhciNub)
    IOInterruptAction action_ = nullptr;
    OSObject *target_ = nullptr;
    void *refcon_ = nullptr;
    bool enabled_ = false;

    static void primary(void *) {
        DodgeUsbXhciNub *self = gActiveNub;
        __atomic_add_fetch(&gIrqCount, 1, __ATOMIC_RELAXED);
        if (self && self->action_) self->action_(self->target_, self->refcon_, self, 0);
    }
    void updateMask() {
        if (gActiveNub == this) armcpu_spi_mask(kUsbIrq, !enabled_);
    }

public:
    IOReturn getInterruptType(int source, int *type) override {
        if (source != 0 || !type) return kIOReturnNoInterrupt;
        *type = kIOInterruptTypeLevel;
        return kIOReturnSuccess;
    }
    IOReturn registerInterrupt(int source, OSObject *owner, IOInterruptAction handler, void *context) override {
        if (source != 0 || !handler) return kIOReturnNoInterrupt;
        if (action_) return kIOReturnNoResources;
        target_ = owner;
        refcon_ = context;
        action_ = handler;
        enabled_ = false;
        __asm__ volatile("dmb ish" ::: "memory");
        if (!gIrqAttached) {
            if (armcpu_spi_attach(kUsbIrq, false, primary, nullptr, nullptr, nullptr) != kIOReturnSuccess) {
                action_ = nullptr;
                return kIOReturnNoResources;
            }
            gIrqAttached = true;
        }
        updateMask();
        return kIOReturnSuccess;
    }
    IOReturn unregisterInterrupt(int source) override {
        if (source != 0) return kIOReturnNoInterrupt;
        enabled_ = false;
        updateMask();
        action_ = nullptr;
        target_ = nullptr;
        refcon_ = nullptr;
        return kIOReturnSuccess;
    }
    IOReturn enableInterrupt(int source) override {
        if (source != 0) return kIOReturnNoInterrupt;
        enabled_ = true;
        updateMask();
        return kIOReturnSuccess;
    }
    IOReturn disableInterrupt(int source) override {
        if (source != 0) return kIOReturnNoInterrupt;
        enabled_ = false;
        updateMask();
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(DodgeUsbXhciNub, IOService)

namespace {
volatile uint32_t gDesCalls = 0, gR64Calls = 0, gW64Calls = 0;
volatile uint32_t gSpCalls = 0, gSpLastState = 0, gSpLastRc = 0;
volatile uint32_t gMcCalls = 0, gMcLastDom = 0, gMcLastRet = 0;
volatile uint32_t gIpCalls = 0, gIpLastDom = 0, gIpLastRet = 0;
volatile uint32_t gResFound = 0, gPwrRc = 0, gUsableRc = 0;
} // namespace

class DodgeUsbXhci : public AppleUSBXHCI {
    OSDeclareDefaultStructors(DodgeUsbXhci)
public:
    uint32_t XHCI_DESIRED_POWER() override {
        __atomic_add_fetch(&gDesCalls, 1, __ATOMIC_RELAXED);
        return 3;
    }
    uint64_t XHCI_READ64(void *base, uint32_t offset) override {
        __atomic_add_fetch(&gR64Calls, 1, __ATOMIC_RELAXED);
        volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
        const uint64_t low = at[0];
        return low | (static_cast<uint64_t>(at[1]) << 32);
    }
    void XHCI_WRITE64(void *base, uint32_t offset, uint64_t value) override {
        __atomic_add_fetch(&gW64Calls, 1, __ATOMIC_RELAXED);
        volatile uint32_t *at = reinterpret_cast<volatile uint32_t *>(static_cast<uint8_t *>(base) + offset);
        at[1] = static_cast<uint32_t>(value >> 32);
        barrier();
        at[0] = static_cast<uint32_t>(value);
        barrier();
    }
    IOReturn setPowerState(unsigned long state, IOService *what) override {
        const IOReturn rc = AppleUSBXHCI::setPowerState(state, what);
        gSpLastState = static_cast<uint32_t>(state);
        gSpLastRc = static_cast<uint32_t>(rc);
        __atomic_add_fetch(&gSpCalls, 1, __ATOMIC_RELAXED);
        return rc;
    }
    unsigned long maxCapabilityForDomainState(IOPMPowerFlags dom) override {
        const unsigned long ret = AppleUSBXHCI::maxCapabilityForDomainState(dom);
        gMcLastDom = static_cast<uint32_t>(dom);
        gMcLastRet = static_cast<uint32_t>(ret);
        __atomic_add_fetch(&gMcCalls, 1, __ATOMIC_RELAXED);
        return ret;
    }
    unsigned long initialPowerStateForDomainState(IOPMPowerFlags dom) override {
        const unsigned long ret = AppleUSBXHCI::initialPowerStateForDomainState(dom);
        gIpLastDom = static_cast<uint32_t>(dom);
        gIpLastRet = static_cast<uint32_t>(ret);
        __atomic_add_fetch(&gIpCalls, 1, __ATOMIC_RELAXED);
        return ret;
    }
};
OSDefineMetaClassAndStructors(DodgeUsbXhci, AppleUSBXHCI)

namespace {
DodgeUsbXhci *gHostCtrl = nullptr;
} // namespace

extern "C" bool dodge_usb_xhci_bring_up(void) {
    if (!gGcc.open(kGccBase, kGccBytes) || !gDwc3.open(kDwc3Base, 0x10000) ||
        !gQscratch.open(kQscratchPage, 0x1000)) {
        IOLog("DodgeUsbXhci: MMIO map failed\n");
        return false;
    }
    if (!ensureClocks()) {
        IOLog("DodgeUsbXhci: GCC USB30 clocks failed\n");
        return false;
    }
    if (!setupSmmuIdentity()) {
        IOLog("DodgeUsbXhci: SMMU identity setup failed\n");
        return false;
    }
    repeaterHostMode();
    if (!switchDwc3ToHost()) {
        return false;
    }
    gBroughtUp = true;
    return true;
}

extern "C" bool dodge_usb_xhci_publish(void) {
    if (!gBroughtUp) return false;
    // Wait briefly for AppleUSBHostResources and IOPMrootDomain before starting AppleUSBXHCI.
    IOService *res = nullptr;
    if (OSDictionary *match = IOService::serviceMatching("AppleUSBHostResources")) {
        res = IOService::waitForMatchingService(match, 5ull * kSecondScale);
        match->release();
    }
    gResFound = res != nullptr ? 1u : 0u;
    const bool hasPmRoot = IOService::getPMRootDomain() != nullptr;
    IOLog("DodgeUsbXhci: stack res=%d pmRoot=%d\n", res != nullptr, hasPmRoot);
    OSSafeReleaseNULL(res);

    DodgeUsbXhciNub *nub = OSTypeAlloc(DodgeUsbXhciNub);
    IODeviceMemory *range = IODeviceMemory::withRange(kDwc3Base, kXhciBytes);
    const OSObject *rangeObj = range;
    OSArray *ranges = range ? OSArray::withObjects(&rangeObj, 1) : nullptr;
    OSData *zero = OSData::withBytes("\0\0\0\0", 4);
    OSDictionary *table = OSDictionary::withCapacity(4);
    if (table) {
        const char *const pairs[3][2] = {
            {"IOClass", "DodgeUsbXhci"},
            {"IOProviderClass", "DodgeUsbXhciNub"},
            {"CFBundleIdentifier", "com.apple.driver.usb.AppleUSBXHCI"},
        };
        for (const auto &pair : pairs) {
            if (const OSSymbol *val = OSSymbol::withCStringNoCopy(pair[1])) {
                table->setObject(pair[0], val);
                val->release();
            }
        }
    }
    bool started = false;
    if (nub && nub->init() && ranges && zero) {
        nub->setDeviceMemory(ranges);
        nub->setName("usb-host0");
        nub->setProperty("bus-number", zero);
        // IOUSBHostController::createPorts reads 4-byte LE OSData "port-count" and "ports" dictionary
        // from the provider/parent chain; without port-count it creates 0 root ports.
        const uint32_t portCountVal = 2u;
        if (OSData *pc = OSData::withBytes(&portCountVal, sizeof(portCountVal))) {
            nub->setProperty("port-count", pc);
            pc->release();
        }
        if (OSDictionary *ports = OSDictionary::withCapacity(2)) {
            auto makePort = [](uint32_t num, uint32_t type) -> OSDictionary * {
                OSDictionary *d = OSDictionary::withCapacity(4);
                if (!d) return nullptr;
                if (OSData *n = OSData::withBytes(&num, sizeof(num))) {
                    d->setObject("usb-port-number", n);
                    n->release();
                }
                if (OSData *ty = OSData::withBytes(&type, sizeof(type))) {
                    d->setObject("usb-port-type", ty);
                    ty->release();
                }
                if (OSNumber *lim = OSNumber::withNumber(1500ull, 32)) {
                    d->setObject("usb-port-current-limit", lim);
                    d->setObject("usb-port-current-wake-limit", lim);
                    d->setObject("usb-port-current-sleep-limit", lim);
                    lim->release();
                }
                return d;
            };
            if (OSDictionary *p1 = makePort(1u, 0u)) { ports->setObject("PRT1", p1); p1->release(); }
            if (OSDictionary *p2 = makePort(2u, 3u)) { ports->setObject("PRT2", p2); p2->release(); }
            nub->setProperty("ports", ports);
            ports->release();
        }
        nub->setProperty("usb-port-current-limit", 1500ull, 32);
        nub->setProperty("usb-port-current-wake-limit", 1500ull, 32);
        nub->setProperty("usb-port-current-sleep-limit", 1500ull, 32);
        nub->setProperty("kUSBWakePortCurrentLimit", 1500ull, 32);
        nub->setProperty("kUSBSleepPortCurrentLimit", 1500ull, 32);
        nub->setProperty("kUSBWakePowerSupply", 3000ull, 32);
        nub->setProperty("kUSBSleepPowerSupply", 3000ull, 32);
        IOService *platform = IOService::getPlatform();
        if (platform && nub->attach(platform)) {
            nub->registerService();
            gActiveNub = nub;
            __asm__ volatile("dmb ish" ::: "memory");
            DodgeUsbXhci *host = OSTypeAlloc(DodgeUsbXhci);
            if (host && host->init(table) && host->attach(nub)) {
                started = host->start(nub);
                if (!started) host->detach(nub);
                else {
                    gHostCtrl = host;
                    host->retain();
                    host->registerService();
                }
            }
            OSSafeReleaseNULL(host);
        }
    }
    OSSafeReleaseNULL(table);
    OSSafeReleaseNULL(ranges);
    OSSafeReleaseNULL(range);
    OSSafeReleaseNULL(zero);
    if (started) {
        IOSleep(250);
        unsigned long pwr = gHostCtrl->getPowerState();
        IOReturn pwrRc = kIOReturnSuccess;
        if (pwr < 3) {
            gUsableRc = static_cast<uint32_t>(gHostCtrl->makeUsable());
            pwrRc = gHostCtrl->changePowerStateTo(3);
            gPwrRc = static_cast<uint32_t>(pwrRc);
            IOSleep(250);
            pwr = gHostCtrl->getPowerState();
        }
        IOLog("DodgeUsbXhci: started+registered pwr=%lu pwrRc=%#x use=%#x (SPI 133 -> INTID 165)\n",
              pwr, static_cast<unsigned>(pwrRc), gUsableRc);
    } else {
        IOLog("DodgeUsbXhci: AppleUSBXHCI start FAILED\n");
        if (nub) {
            gActiveNub = nullptr;
            nub->terminate(kIOServiceSynchronous);
            nub->release();
        }
    }
    return started;
}

extern "C" void dodge_usb_xhci_log_status(void) {
    if (!gDwc3.va) return;
    const uint32_t cap = gDwc3.rd(0) & 0xffu;
    const uint32_t cmd = gDwc3.rd(cap + 0x00);
    const uint32_t sts = gDwc3.rd(cap + 0x04);
    const uint64_t dcbaap = static_cast<uint64_t>(gDwc3.rd(cap + 0x30)) |
                            (static_cast<uint64_t>(gDwc3.rd(cap + 0x34)) << 32);
    const uint32_t p1 = gDwc3.rd(cap + 0x400);
    const uint32_t p2 = gDwc3.rd(cap + 0x410);
    uint32_t usbDevs = 0, mediaCount = 0, lastVidPid = 0;
    if (OSDictionary *m = IOService::serviceMatching("IOUSBHostDevice")) {
        if (OSIterator *it = IOService::getMatchingServices(m)) {
            while (OSObject *o = it->getNextObject()) {
                ++usbDevs;
                if (IORegistryEntry *e = OSDynamicCast(IORegistryEntry, o)) {
                    OSNumber *vid = OSDynamicCast(OSNumber, e->getProperty("idVendor"));
                    OSNumber *pid = OSDynamicCast(OSNumber, e->getProperty("idProduct"));
                    if (vid && pid) lastVidPid = (vid->unsigned32BitValue() << 16) | (pid->unsigned32BitValue() & 0xffffu);
                }
            }
            it->release();
        }
        m->release();
    }
    if (OSDictionary *m = IOService::serviceMatching("IOMedia")) {
        if (OSIterator *it = IOService::getMatchingServices(m)) {
            while (it->getNextObject()) ++mediaCount;
            it->release();
        }
        m->release();
    }
    uint32_t portCount = 0;
    if (OSDictionary *m = IOService::serviceMatching("AppleUSBHostPort")) {
        if (OSIterator *it = IOService::getMatchingServices(m)) {
            while (it->getNextObject()) ++portCount;
            it->release();
        }
        m->release();
    }
    const uint32_t smmuFsr = (gSmmu.va && gSmmuCbOff) ? gSmmu.rd(gSmmuCbOff + 0x58) : 0u;
    const unsigned pwr = gHostCtrl ? static_cast<unsigned>(gHostCtrl->getPowerState()) : 0u;
    IOService *pmRoot = reinterpret_cast<IOService *>(IOService::getPMRootDomain());
    const unsigned pmSt = pmRoot ? static_cast<unsigned>(pmRoot->getPowerState()) : 99u;
    const unsigned nubOpen = (gActiveNub && gHostCtrl) ? (gActiveNub->isOpen(gHostCtrl) ? 1u : 0u) : 0u;
    IOLog("DodgeUsbXhci: pm=%u open=%u ports=%u fsr=%#x rw=%u/%u\n",
          pmSt, nubOpen, portCount, smmuFsr, gR64Calls, gW64Calls);
    IOLog("DodgeUsbXhci: pwr=%u cmd=%#x sts=%#x dcba=%#llx p1=%#x p2=%#x irq=%u usb=%u(%04x:%04x) med=%u\n",
          pwr, cmd, sts, dcbaap, p1, p2, gIrqCount, usbDevs, lastVidPid >> 16, lastVidPid & 0xffffu, mediaCount);
}
