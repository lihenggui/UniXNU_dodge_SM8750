// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stdint.h>

namespace dodge::iris27::regs {
inline constexpr char Compatible[] = "qcom,sm8750-vidc-v2";
inline constexpr char Firmware[] = "qcom/vpu/vpu35_4v.mbn";
struct Window { uint64_t base; uint32_t bytes; };
inline constexpr Window Codec{0x0aa00000, 0xf0000};
inline constexpr Window VideoCC{0x0aaf0000, 0x10000};
inline constexpr Window FirmwareMemory{0x9c300000, 0x800000};
inline constexpr uint64_t GCC = 0x00100000;
inline constexpr uint64_t AppsSmmu = 0x15000000;
inline constexpr uint32_t Interrupt = 206; // Captured SPI 174, level high.

struct Resource { const char *name; uint64_t provider; uint32_t id; };
inline constexpr Resource Clocks[] = {
    {"gcc_video_axi1_clk", GCC, 169}, {"gcc_video_axi0_clk", GCC, 168},
    {"video_cc_mvs0c_freerun_clk", VideoCC.base, 9},
    {"video_cc_mvs0_freerun_clk", VideoCC.base, 5},
    {"video_cc_mvs0c_clk", VideoCC.base, 7}, {"video_cc_mvs0_clk", VideoCC.base, 2},
    {"video_cc_mvs0_clk_src", VideoCC.base, 3},
};
inline constexpr Resource Domains[] = {{"iris-ctl", VideoCC.base, 1}, {"vcodec", VideoCC.base, 0}};
inline constexpr Resource Resets[] = {
    {"video_axi1_reset", GCC, 32}, {"video_axi0_reset", GCC, 31},
    {"video_mvs0c_freerun_reset", VideoCC.base, 5}, {"video_mvs0_freerun_reset", VideoCC.base, 2},
};
inline constexpr uint32_t PixelStream = 0x1947;
inline constexpr uint32_t NonPixelStream = 0x1940;
inline constexpr uint32_t SecureNonPixelStream = 0x1944;
inline constexpr uint32_t SecureBitstreamStream = 0x1941;
inline constexpr uint32_t SecureBitstreamMask = 4;
inline constexpr uint32_t SecurePixelStream = 0x1943;
inline constexpr uint32_t IovaFirst = 0x25800000;
inline constexpr uint32_t IovaEnd = 0xe0000000;
inline constexpr uint32_t PageBytes = 4096;
inline constexpr uint32_t PasId = 9;

inline constexpr uint32_t ClearInterrupt = 0xa001c;
inline constexpr uint32_t ControlInit = 0xa0048;
inline constexpr uint32_t ControlStatus = 0xa004c;
inline constexpr uint32_t QueueTableInfo = 0xa0050;
inline constexpr uint32_t QueueTableAddress = 0xa0054;
inline constexpr uint32_t FirmwareBootNotify = 0xa0058;
inline constexpr uint32_t FailureAddress = 0xa005c;
inline constexpr uint32_t RegionAddress = 0xa0064;
inline constexpr uint32_t RegionSize = 0xa0068;
inline constexpr uint32_t SoftInterruptEnable = 0xa0148;
inline constexpr uint32_t Doorbell = 0xa0150;
inline constexpr uint32_t InterruptStatus = 0xb000c;
inline constexpr uint32_t InterruptMask = 0xb0010;
inline constexpr uint32_t FirmwareSpare = 0xb0078;
inline constexpr uint32_t VcodecGdsc = 0x8068;
inline constexpr uint32_t IrisCtlGdsc = 0x8034;
inline constexpr uint32_t MessageInterrupt = 1u << 2;
inline constexpr uint32_t WatchdogInterrupt = 1u << 3;
inline constexpr uint32_t ControlError = 0xfe;
}
