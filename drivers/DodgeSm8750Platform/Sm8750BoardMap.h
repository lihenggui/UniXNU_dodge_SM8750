#pragma once

#include <stdint.h>

namespace dodge::sm8750::board {

struct Range {
    uint64_t base;
    uint64_t bytes;

    constexpr bool valid() const { return bytes && bytes - 1 <= UINT64_MAX - base; }
    constexpr bool contains(Range other) const {
        return valid() && other.valid() && other.base >= base &&
               other.base - base <= bytes && other.bytes <= bytes - (other.base - base);
    }
    constexpr bool overlaps(Range other) const {
        if (!valid() || !other.valid()) return false;
        return base <= other.base ? other.base - base < bytes : base - other.base < other.bytes;
    }
};

struct Reservation { Range range; const char *node; };

// CPH2653_16.0.1.304(EX01) on PJZ110, from hardware/dodge-platform-memory.json.
inline constexpr Range DramBanks[] = {
    {0x80000000, 0x80000000},
    {0x880000000, 0x180000000},
    {0xa00000000, 0x400000000},
};

inline constexpr Range RuntimeDram[] = {
    {0x81960000, 0xa0000},
    {0x81a40000, 0x1c0000},
    {0x81cf4000, 0xc000},
    {0x82460000, 0x40000},
    {0xbe360000, 0x16ac3000},
    {0xd5100000, 0x2f00000},
    {0xd8600000, 0x0},
    {0xe3720000, 0x1c0e0000},
    {0x880000000, 0x2f2fc000},
    {0x8b0000000, 0x1500000},
    {0xa00000000, 0x400000000},
    {0x8c0000000, 0x140000000},
    {0x82800000, 0x2200000},
    {0x89d80000, 0x1c80000},
    {0xa3e80000, 0x14180000},
    {0xb81c0000, 0x5770000},
};

inline constexpr Range DramHoles[] = {
    {0x80000000, 0x1960000},
    {0x81a00000, 0x40000},
    {0x81c00000, 0xf4000},
    {0x81d00000, 0x760000},
    {0x824a0000, 0x360000},
    {0x84a00000, 0x5380000},
    {0x8ba00000, 0x18480000},
    {0xb8000000, 0x1c0000},
    {0xbd930000, 0xa30000},
    {0xd4e23000, 0x2dd000},
    {0xd8000000, 0xb720000},
    {0xff800000, 0x800000},
    {0x8af2fc000, 0xd04000},
    {0x8b1500000, 0xeb00000},
};

inline constexpr Reservation StaticReservations[] = {
    {{0x80000000, 0x1200000}, "gunyah_hyp_region@80000000"},
    {{0x81200000, 0x200000}, "cpucp_pdp_region@81200000"},
    {{0x81a00000, 0x40000}, "xbl_dtlog_region@81a00000"},
    {{0x81c00000, 0x60000}, "aop_image_region@81c00000"},
    {{0x81c60000, 0x20000}, "aop_cmd_db_region@81c60000"},
    {{0x81c80000, 0x74000}, "aop_tme_uefi_merged_region@81c80000"},
    {{0x81d00000, 0x200000}, "smem_region@81d00000"},
    {{0x81f00000, 0x100000}, "pdp_ns_shared_region@81f00000"},
    {{0x82000000, 0x380000}, "cpucp_scandump_region@82000000"},
    {{0x82380000, 0x20000}, "adsp_mhi_region@82380000"},
    {{0x823a0000, 0x40000}, "soccp_sdi_region@823a0000"},
    {{0x823e0000, 0x80000}, "pmic_minii_dump_region@823e0000"},
    {{0x824a0000, 0x100000}, "pvm_fw_region@824a0000"},
    {{0x82600000, 0x100000}, "global_sync_region@82600000"},
    {{0x82700000, 0x100000}, "tz_stat_region@82700000"},
    {{0x82800000, 0x2000000}, "qdss_apps_region@82800000"},
    {{0x84a00000, 0x4900000}, "dsm_partition_1_region@84a00000"},
    {{0x89300000, 0xa80000}, "dsm_partition_2_region@89300000"},
    {{0x8ba00000, 0xf600000}, "mpss_region@8ba00000"},
    {{0x9b000000, 0x80000}, "q6_mpss_dtb_region@9b000000"},
    {{0x9b080000, 0x10000}, "ipa_fw_region@9b080000"},
    {{0x9b090000, 0xa000}, "ipa_gsi_region@9b090000"},
    {{0x9b09a000, 0x2000}, "gpu_microcode_region@9b09a000"},
    {{0x9b09c000, 0x4000}, "lost_reg_mem"},
    {{0x9b0a0000, 0x1e0000}, "spss_region_region@9b0a0000"},
    {{0x9b280000, 0x40000}, "spu_secure_shared_memory_region@9b280000"},
    {{0x9b2c0000, 0x40000}, "spu_secure_shared_memory_region@9b2c0000"},
    {{0x9b300000, 0x800000}, "camera_region@9b300000"},
    {{0x9bb00000, 0x800000}, "camera_2_region@9bb00000"},
    {{0x9c300000, 0x800000}, "video_region@9c300000"},
    {{0x9cb00000, 0x700000}, "cvp_region@9cb00000"},
    {{0x9d200000, 0x1900000}, "cdsp_region@9d200000"},
    {{0x9eb00000, 0x80000}, "q6_cdsp_dtb_region@9eb00000"},
    {{0x9eb80000, 0x80000}, "lost_reg_mem2"},
    {{0x9ec00000, 0x180000}, "soccp_region@9ec00000"},
    {{0x9ed80000, 0x80000}, "q6_adsp_dtb_region@9ed80000"},
    {{0x9ee00000, 0x5080000}, "adspslpi_region@9ee00000"},
    {{0xb8000000, 0x1c0000}, "xbl_ramdump_region@b8000000"},
    {{0xbd930000, 0x800000}, "gunyah_hyp_region1@bd930000"},
    {{0xd4e23000, 0x2dd000}, "hwfence-shmem"},
    {{0xd8000000, 0x600000}, "tz_merged_region@d8000000"},
    {{0xf3800000, 0x4400000}, "trust_ui_vm_region@f3800000"},
    {{0xf7c00000, 0x4c00000}, "oem_vm_region@f7c00000"},
    {{0xff800000, 0x800000}, "llcc_lpi_region@ff800000"},
    {{0x81ce4000, 0x10000}, "botloader_mem@0x81CE4000"},
    {{0xa4f00000, 0x8000}, "device_info_mem@0xA4F00000"},
    {{0xfc800000, 0x2b00000}, "splash_region"},
};

constexpr uint64_t installedDramBytes() {
    uint64_t total = 0;
    for (auto bank : DramBanks) total += bank.bytes;
    return total;
}
static_assert(installedDramBytes() == 24ull * 1024 * 1024 * 1024);

// A range may span adjacent banks. Dynamic FDT reservations have no fixed address.
constexpr bool usableDram(Range range) {
    if (!range.valid()) return false;
    uint64_t cursor = range.base, remaining = range.bytes;
    for (auto bank : DramBanks) {
        if (!bank.contains({cursor, 1})) continue;
        const uint64_t available = bank.bytes - (cursor - bank.base);
        if (remaining <= available) {
            remaining = 0;
            break;
        }
        cursor += available;
        remaining -= available;
    }
    if (remaining) return false;
    for (auto hole : DramHoles) if (hole.overlaps(range)) return false;
    for (auto entry : StaticReservations) if (entry.range.overlaps(range)) return false;
    return true;
}

inline constexpr Range GicDistributor{0x16000000, 0x10000};
inline constexpr Range GicRedistributors{0x16080000, 0x200000};
inline constexpr Range GicIts{0x16040000, 0x20000};

// The GCC/TCSRCC reg tuples agree across SM8750 DTB indices 2–9 of the
// vendor_boot_a.img input pinned by dodge-platform-memory.json.
inline constexpr Range Gcc{0x00100000, 0x1f4200};
inline constexpr Range Tcsr{0x0f204008, 0x3004};
inline constexpr Range AppsRsc[] = {{0x16500000, 0x10000}, {0x16510000, 0x10000}, {0x16520000, 0x10000}};
inline constexpr Range CameraRsc[] = {{0x0adc8000, 0x1000}, {0x0adc9000, 0x1000}, {0x0adca000, 0x1000}};
inline constexpr Range DisplayRsc{0x0af20000, 0x1000};
inline constexpr unsigned RscDriver = 2;
inline constexpr unsigned RscTcsBase = 0xd00;
inline constexpr unsigned RscTcsStride = 0x2a0;
inline constexpr Range CmdDb{0x81c60000, 0x20000};
inline constexpr Range Smem{0x81d00000, 0x200000};
inline constexpr Range Ipcc{0x00406000, 0x1000};
inline constexpr unsigned SocIdSun = 618, SocIdSunP = 639;
inline constexpr unsigned FdtBoardId = 0x40008;
struct GlinkEdge { uint16_t remoteHost, ipccClient, ipccSignal; };
inline constexpr GlinkEdge Adsp{2, 3, 0};
inline constexpr GlinkEdge Mss{1, 2, 0};
inline constexpr GlinkEdge Cdsp{5, 6, 0};

inline constexpr Range Tlmm{0x0f000000, 0x202000};
inline constexpr Range SpmiCore{0x0c400000, 0x3000};
inline constexpr Range SpmiConfig[] = {{0x0c42d000, 0x4000}, {0x0c432000, 0x4000}};
inline constexpr Range SpmiChannels{0x0c500000, 0x400000};
inline constexpr Range SpmiObserver{0x0c440000, 0x80000};
inline constexpr Range SpmiInterrupt[] = {{0x0c4c0000, 0x10000}, {0x0c4d0000, 0x10000}};
inline constexpr Range SpmiDebug{0x10b14000, 0x60};
inline constexpr Range SpmiDebugFuse{0x221c8784, 0x4};
// Bus-local addresses under PMK8550 (SID 0, bus 0).
inline constexpr unsigned Pmk8550Sid = 0;
inline constexpr uint16_t Pmk8550Rtc = 0x6100;
inline constexpr uint16_t Pmk8550Alarm = 0x6200;

inline constexpr Range AppsSmmu{0x15000000, 0x100000};
inline constexpr Range AppsSmmuTbus[] = {
    {0x016f2000, 0x1000}, {0x0171b000, 0x1000}, {0x017d2000, 0x1000},
    {0x007d3000, 0x1000}, {0x007b3000, 0x1000}, {0x016cd000, 0x1000},
    {0x017d1000, 0x1000}, {0x017d0000, 0x1000},
};

// The stock SM8750 DTBs specify 1224–1340 mV and initialize S7I at 1256 mV.
inline constexpr unsigned UfsS7iMinimumMv = 1224;
inline constexpr unsigned UfsS7iBootMv = 1256;
inline constexpr unsigned UfsS7iMaximumMv = 1340;

} // namespace dodge::sm8750::board
