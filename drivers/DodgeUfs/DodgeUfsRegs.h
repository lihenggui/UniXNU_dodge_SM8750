// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stdint.h>

namespace dodge::ufs::reg {

struct Window {
    uint64_t base;
    uint32_t bytes;
};

// Dodge runtime FDT, hardware/dodge-ufs.json.
constexpr Window Host{0x01d84000, 0x3000};
constexpr Window Ice{0x01d88000, 0x18000};
constexpr Window Phy{0x01d80000, 0x2000}; // qcom,ufs-phy-qmp-v4-sun
constexpr Window McqDoorbells{0x01da5000, 0x2000};
constexpr Window McqVendor{0x01da4000, 0x10};
constexpr uint64_t AppsSmmu = 0x15000000;
constexpr uint16_t StreamId = 0x60, StreamMask = 0;
constexpr uint32_t ReservedIovaBytes = 4096;
constexpr uint64_t Gcc = 0x100000, HbaGdsc = 0x177004, PhyGdsc = 0x19e000;
constexpr uint64_t Rpmh = 0x16500000;
constexpr unsigned HostSpi = 265, MsiDeviceId = 0x60, LanesPerDirection = 2;
constexpr unsigned GccHostReset = 23, HostPhyReset = 0, DeviceResetGpio = 215;
constexpr unsigned HostGccClockIds[]{138, 1, 137, 153, 141, 151, 147, 149};
constexpr unsigned PhyGccClockIds[]{144, 148, 150, 152, 147, 149, 151};
constexpr unsigned HostRpmhRefClockId = 4, PhyRpmhRefClockId = 27;
constexpr uint64_t PhyQrefClockProvider = 0x0f204008;
constexpr unsigned PhyQrefClockId = 1;
constexpr unsigned VccMicrovolt = 2504000, VccqMicrovolt = 1200000;
constexpr unsigned PhyAnalogMinMicrovolt = 912000;

// UFSHCI offsets from Host.base.
enum : uint32_t {
    Cap = 0x00, McqCap = 0x04, Version = 0x08, ExtCap = 0x0c,
    AutoHibernate = 0x18, InterruptStatus = 0x20, InterruptEnable = 0x24,
    HostStatus = 0x30, HostEnable = 0x34,
    UicErrorPa = 0x38, UicErrorDl = 0x3c, UicErrorNl = 0x40,
    UicErrorTl = 0x44, UicErrorDme = 0x48,
    TransferInterruptAggregation = 0x4c,
    TransferBase = 0x50, TransferBaseHigh = 0x54, TransferDoorbell = 0x58,
    TransferClear = 0x5c, TransferRun = 0x60,
    TaskBase = 0x70, TaskBaseHigh = 0x74, TaskDoorbell = 0x78,
    TaskClear = 0x7c, TaskRun = 0x80,
    UicCommand = 0x90, UicArg1 = 0x94, UicArg2 = 0x98, UicArg3 = 0x9c,
    MemConfig = 0x300, McqConfig = 0x380, EsiBase = 0x384, EsiBaseHigh = 0x388,
};
constexpr uint32_t Cap64 = 1U << 24, CapLegacy = 1U << 29, CapMcq = 1U << 30;
constexpr uint32_t DevicePresent = 1, TransferReady = 2, TaskReady = 4, UicReady = 8;
constexpr uint32_t TransferComplete = 1, UicError = 4, UicLinkLost = 0x80;
constexpr uint32_t UicLinkStartup = 0x100, UicComplete = 0x400;
constexpr uint32_t FatalInterrupts = UicLinkLost | 0x800 | 0x1000 | 0x70000;
constexpr uint32_t McqEvent = 1U << 20, McqAggregationEvent = 1U << 21;
constexpr uint32_t McqSelect = 1, EsiEnable = 2, McqMacMask = 0x1ff00;

// QCFGPTR in MCQCAP advertises the configuration aperture in 512-byte units.
// Qualcomm's SM8750 mapping places it immediately before mcq_vs and mcq_sqd.
constexpr uint32_t McqCapConfigOffset(uint32_t cap) { return ((cap >> 16) & 0xff) * 0x200; }
constexpr uint32_t McqCapQueueCount(uint32_t cap) { return (cap & 0xff) + 1; }
constexpr uint64_t McqConfigBase = 0x01da0000;
constexpr uint32_t McqConfigStride = 0x40, McqRuntimeStride = 0x100;
enum : uint32_t {
    SqAttr = 0x00, SqBase = 0x04, SqBaseHigh = 0x08, SqDao = 0x0c, SqIsao = 0x10,
    CqAttr = 0x20, CqBase = 0x24, CqBaseHigh = 0x28, CqDao = 0x2c, CqIsao = 0x30,
    SqDb = 0x00, SqIrq = 0x40, CqDb = 0x80, CqIrq = 0xc0,
    SqHead = 0x00, SqTail = 0x04, SqRtc = 0x08, SqCti = 0x0c, SqRts = 0x10,
    CqHead = 0x00, CqTail = 0x04, CqStatus = 0x00, CqEnable = 0x04, CqIac = 0x08,
    VendorCqStatus = 0x08,
};
constexpr uint32_t QueueEnable = 1U << 31, CqTailPushed = 1;

constexpr uint8_t DmeGet = 0x01, DmeSet = 0x02, DmePeerGet = 0x03, DmeLinkStartup = 0x16;
constexpr uint16_t PaPowerMode = 0x1571, PaTxGear = 0x1568, PaRxGear = 0x1583;
constexpr uint16_t PaActiveTxLanes = 0x1560, PaActiveRxLanes = 0x1580;

} // namespace dodge::ufs::reg
