// SPDX-License-Identifier: BSD-2-Clause-Patent
// SM8750 v8 USB3 register values from the Linux v7.0 SM8750 tuning tables.
// Offsets are relative to the respective v8 blocks.
#pragma once
#include <stdint.h>

namespace dodge::usb27 {
struct QmpTuning { uint16_t offset; uint8_t value; uint8_t laneMask; };
constexpr QmpTuning kSerdesTuning[] = {
    {0x000, 0xc0, 3}, // COM_SSC_STEP_SIZE1_MODE1
    {0x004, 0x01, 3}, // COM_SSC_STEP_SIZE2_MODE1
    {0x010, 0x02, 3}, // COM_CP_CTRL_MODE1
    {0x014, 0x16, 3}, // COM_PLL_RCTRL_MODE1
    {0x018, 0x36, 3}, // COM_PLL_CCTRL_MODE1
    {0x01c, 0x04, 3}, // COM_CORECLK_DIV_MODE1
    {0x020, 0x16, 3}, // COM_LOCK_CMP1_MODE1
    {0x024, 0x41, 3}, // COM_LOCK_CMP2_MODE1
    {0x028, 0x41, 3}, // COM_DEC_START_MODE1
    {0x02c, 0x00, 3}, // COM_DEC_START_MSB_MODE1
    {0x030, 0x55, 3}, // COM_DIV_FRAC_START1_MODE1
    {0x034, 0x75, 3}, // COM_DIV_FRAC_START2_MODE1
    {0x038, 0x01, 3}, // COM_DIV_FRAC_START3_MODE1
    {0x03c, 0x01, 3}, // COM_HSCLK_SEL_1
    {0x048, 0x25, 3}, // COM_VCO_TUNE1_MODE1
    {0x04c, 0x02, 3}, // COM_VCO_TUNE2_MODE1
    {0x050, 0x5c, 3}, // COM_BIN_VCOCAL_CMP_CODE1_MODE1
    {0x054, 0x0f, 3}, // COM_BIN_VCOCAL_CMP_CODE2_MODE1
    {0x058, 0x5c, 3}, // COM_BIN_VCOCAL_CMP_CODE1_MODE0
    {0x05c, 0x0f, 3}, // COM_BIN_VCOCAL_CMP_CODE2_MODE0
    {0x060, 0xc0, 3}, // COM_SSC_STEP_SIZE1_MODE0
    {0x064, 0x01, 3}, // COM_SSC_STEP_SIZE2_MODE0
    {0x070, 0x02, 3}, // COM_CP_CTRL_MODE0
    {0x074, 0x16, 3}, // COM_PLL_RCTRL_MODE0
    {0x078, 0x36, 3}, // COM_PLL_CCTRL_MODE0
    {0x080, 0x08, 3}, // COM_LOCK_CMP1_MODE0
    {0x084, 0x1a, 3}, // COM_LOCK_CMP2_MODE0
    {0x088, 0x41, 3}, // COM_DEC_START_MODE0
    {0x08c, 0x00, 3}, // COM_DEC_START_MSB_MODE0
    {0x090, 0x55, 3}, // COM_DIV_FRAC_START1_MODE0
    {0x094, 0x75, 3}, // COM_DIV_FRAC_START2_MODE0
    {0x098, 0x01, 3}, // COM_DIV_FRAC_START3_MODE0
    {0x0a8, 0x25, 3}, // COM_VCO_TUNE1_MODE0
    {0x0ac, 0x02, 3}, // COM_VCO_TUNE2_MODE0
    {0x0bc, 0x0a, 3}, // COM_BG_TIMER
    {0x0c0, 0x01, 3}, // COM_SSC_EN_CENTER
    {0x0cc, 0x62, 3}, // COM_SSC_PER1
    {0x0d0, 0x02, 3}, // COM_SSC_PER2
    {0x0e8, 0x0c, 3}, // COM_SYSCLK_BUF_ENABLE
    {0x110, 0x1a, 3}, // COM_SYSCLK_EN_SEL
    {0x124, 0x14, 3}, // COM_LOCK_CMP_CFG
    {0x140, 0x04, 3}, // COM_VCO_TUNE_MAP
    {0x170, 0x20, 3}, // COM_CORE_CLK_EN
    {0x174, 0x16, 3}, // COM_CMN_CONFIG_1
    {0x1a4, 0xb6, 3}, // COM_AUTO_GAIN_ADJ_CTRL_1
    {0x1a8, 0x4a, 3}, // COM_AUTO_GAIN_ADJ_CTRL_2
    {0x1ac, 0x36, 3}, // COM_AUTO_GAIN_ADJ_CTRL_3
    {0x1b4, 0x0c, 3}, // COM_ADDITIONAL_MISC
};

constexpr QmpTuning kTxTuning[] = {
    {0x034, 0x00, 3}, // TX_RES_CODE_LANE_TX
    {0x038, 0x00, 3}, // TX_RES_CODE_LANE_RX
    {0x03c, 0x1f, 3}, // TX_RES_CODE_LANE_OFFSET_TX
    {0x040, 0x09, 3}, // TX_RES_CODE_LANE_OFFSET_RX
    {0x084, 0xf5, 3}, // TX_LANE_MODE_1
    {0x08c, 0x11, 3}, // TX_LANE_MODE_3
    {0x090, 0x31, 3}, // TX_LANE_MODE_4
    {0x094, 0x5f, 3}, // TX_LANE_MODE_5
    {0x0a4, 0x12, 3}, // TX_RCV_DETECT_LVL_2
    {0x0e4, 0x21, 1}, // TX_PI_QEC_CTRL
    {0x0e4, 0x05, 2}, // TX_PI_QEC_CTRL
};

constexpr QmpTuning kRxTuning[] = {
    {0x008, 0x0a, 3}, // RX_UCDR_FO_GAIN
    {0x014, 0x06, 3}, // RX_UCDR_SO_GAIN
    {0x030, 0x2f, 3}, // RX_UCDR_FASTLOCK_FO_GAIN
    {0x034, 0x7f, 3}, // RX_UCDR_SO_SATURATION_AND_ENABLE
    {0x03c, 0xff, 3}, // RX_UCDR_FASTLOCK_COUNT_LOW
    {0x040, 0x0f, 3}, // RX_UCDR_FASTLOCK_COUNT_HIGH
    {0x044, 0x99, 3}, // RX_UCDR_PI_CONTROLS
    {0x04c, 0x08, 3}, // RX_UCDR_SB2_THRESH1
    {0x050, 0x08, 3}, // RX_UCDR_SB2_THRESH2
    {0x054, 0x00, 3}, // RX_UCDR_SB2_GAIN1
    {0x058, 0x0a, 3}, // RX_UCDR_SB2_GAIN2
    {0x060, 0x20, 3}, // RX_AUX_DATA_TCOARSE_TFINE
    {0x0d4, 0x54, 3}, // RX_VGA_CAL_CNTRL1
    {0x0d8, 0x0f, 3}, // RX_VGA_CAL_CNTRL2
    {0x0dc, 0x13, 3}, // RX_GM_CAL
    {0x0ec, 0x0e, 3}, // RX_RX_EQU_ADAPTOR_CNTRL2
    {0x0f0, 0x4a, 3}, // RX_RX_EQU_ADAPTOR_CNTRL3
    {0x0f4, 0x0a, 3}, // RX_RX_EQU_ADAPTOR_CNTRL4
    {0x0f8, 0x07, 3}, // RX_RX_IDAC_TSETTLE_LOW
    {0x0fc, 0x00, 3}, // RX_RX_IDAC_TSETTLE_HIGH
    {0x110, 0x27, 3}, // RX_RX_EQ_OFFSET_ADAPTOR_CNTRL1
    {0x118, 0x0c, 3}, // RX_SIGDET_ENABLES
    {0x11c, 0x04, 3}, // RX_SIGDET_CNTRL
    {0x124, 0x0e, 3}, // RX_SIGDET_DEGLITCH_CNTRL
    {0x15c, 0x3f, 3}, // RX_RX_MODE_00_LOW
    {0x160, 0xbf, 3}, // RX_RX_MODE_00_HIGH
    {0x164, 0xff, 3}, // RX_RX_MODE_00_HIGH2
    {0x168, 0xdf, 3}, // RX_RX_MODE_00_HIGH3
    {0x16c, 0xed, 3}, // RX_RX_MODE_00_HIGH4
    {0x170, 0x19, 3}, // RX_RX_MODE_01_LOW
    {0x174, 0x09, 3}, // RX_RX_MODE_01_HIGH
    {0x178, 0x91, 3}, // RX_RX_MODE_01_HIGH2
    {0x17c, 0xb7, 3}, // RX_RX_MODE_01_HIGH3
    {0x180, 0xaa, 3}, // RX_RX_MODE_01_HIGH4
    {0x1a0, 0x04, 3}, // RX_DFE_EN_TIMER
    {0x1a4, 0x38, 3}, // RX_DFE_CTLE_POST_CAL_OFFSET
    {0x1a8, 0x0c, 3}, // RX_DCC_CTRL1
    {0x1b0, 0x10, 3}, // RX_VTH_CODE
    {0x1e4, 0x14, 3}, // RX_SIGDET_CAL_CTRL1
    {0x1f8, 0x08, 3}, // RX_SIGDET_CAL_TRIM
};

constexpr QmpTuning kPcsTuning[] = {
    {0x0c4, 0xc4, 3}, // PCS_LOCK_DETECT_CONFIG1
    {0x0c8, 0x89, 3}, // PCS_LOCK_DETECT_CONFIG2
    {0x0cc, 0x20, 3}, // PCS_LOCK_DETECT_CONFIG3
    {0x0d8, 0x13, 3}, // PCS_LOCK_DETECT_CONFIG6
    {0x0dc, 0x21, 3}, // PCS_REFGEN_REQ_CONFIG1
    {0x188, 0x55, 3}, // PCS_RX_SIGDET_LVL
    {0x190, 0xe7, 3}, // PCS_RCVR_DTCT_DLY_P1U2_L
    {0x194, 0x03, 3}, // PCS_RCVR_DTCT_DLY_P1U2_H
    {0x1b0, 0x0a, 3}, // PCS_CDR_RESET_TIME
    {0x1c0, 0x88, 3}, // PCS_ALIGN_DETECT_CONFIG1
    {0x1c4, 0x13, 3}, // PCS_ALIGN_DETECT_CONFIG2
    {0x1d0, 0x0c, 3}, // PCS_PCS_TX_RX_CONFIG
    {0x1dc, 0x4b, 3}, // PCS_EQ_CONFIG1
    {0x1ec, 0x10, 3}, // PCS_EQ_CONFIG5
};

constexpr QmpTuning kPcsUsbTuning[] = {
    {0x018, 0xf8, 3}, // PCS_USB_LFPS_DET_HIGH_COUNT_VAL
    {0x03c, 0x07, 3}, // PCS_USB_RXEQTRAINING_DFE_TIME_S2
    {0x040, 0x40, 3}, // PCS_USB_RCVR_DTCT_DLY_U3_L
    {0x044, 0x00, 3}, // PCS_USB_RCVR_DTCT_DLY_U3_H
};

} // namespace dodge::usb27
