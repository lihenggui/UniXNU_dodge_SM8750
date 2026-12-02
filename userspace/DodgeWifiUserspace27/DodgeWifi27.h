// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "nw_control.h"
#include <stdbool.h>
#ifdef __cplusplus
extern "C" {
#endif

enum DodgeWifiPolicy { DodgeWifiOpen, DodgeWifiWpa2, DodgeWifiSae, DodgeWifiTransition, DodgeWifiTkip, DodgeWifiDenied };
enum DodgeWifiPolicy dodge_wifi_policy(const struct nw_control_view *, bool legacy, bool hex_pmk);
bool dodge_wifi_association(unsigned version, unsigned pairwise, unsigned group, unsigned akm,
                           bool pmf, unsigned frequency, bool legacy);

#define DODGE_AWDL_PEERS 16
#define DODGE_AWDL_SLOTS 16
struct DodgeAwdlPeer {
    uint8_t address[6];
    uint16_t frequencies[DODGE_AWDL_SLOTS], window;
    uint64_t seen_us, next_us;
};
struct DodgeAwdl {
    struct DodgeAwdlPeer peers[DODGE_AWDL_PEERS];
};
bool dodge_awdl_receive(struct DodgeAwdl *, const uint8_t *, size_t, uint64_t);
bool dodge_awdl_slot(const struct DodgeAwdl *, const uint8_t address[6], uint64_t now_us,
                    uint16_t *frequency, uint64_t *until_us);
void dodge_wifi_awdl_frame(const uint8_t *, size_t);
unsigned dodge_wifi_retry(unsigned previous_ms, uint64_t uptime_ms);

#ifdef __cplusplus
}
#endif
