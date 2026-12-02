// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeWifi27.h"
#include <string.h>
#include <time.h>

enum DodgeWifiPolicy dodge_wifi_policy(const struct nw_control_view *event, bool legacy, bool hex_pmk)
{
    size_t length;
    const uint8_t *password = nw_control_get(event, NW_CONTROL_ATTR_PASSWORD, &length);
    uint32_t version = 0;
    size_t bytes;
    if (nw_control_get(event, NW_CONTROL_ATTR_WPA_VERSIONS, &bytes) &&
        (nw_control_get_u32(event, NW_CONTROL_ATTR_WPA_VERSIONS, &version) ||
         (version != 1 && version != 2 && version != 4)))
        return DodgeWifiDenied;
    if (!length)
        return version ? DodgeWifiDenied : DodgeWifiOpen;
    if (!password || length < 8 || length > 64 || memchr(password, 0, length))
        return DodgeWifiDenied;
    if (version == 1)
        return legacy && (length < 64 || hex_pmk) ? DodgeWifiTkip : DodgeWifiDenied;
    if (version == 2)
        return length < 64 || hex_pmk ? DodgeWifiWpa2 : DodgeWifiDenied;
    if (version == 4)
        return hex_pmk ? DodgeWifiDenied : DodgeWifiSae;
    if (hex_pmk)
        return DodgeWifiWpa2;
    return length == 64 ? DodgeWifiSae : DodgeWifiTransition;
}

bool dodge_wifi_association(unsigned version, unsigned pairwise, unsigned group, unsigned akm,
                           bool pmf, unsigned frequency, bool legacy)
{
    const unsigned tkip = 0x000fac02, ccmp = 0x000fac04, psk = 0x000fac02, sae = 0x000fac08;
    if (frequency >= 5925 && version != 4)
        return false;
    switch (version) {
    case 0: return !pairwise && !group && !akm && !pmf;
    case 1: return legacy && pairwise == tkip && group == tkip && akm == psk && !pmf;
    case 2: return pairwise == ccmp && group == ccmp && akm == psk;
    case 4: return pairwise == ccmp && group == ccmp && akm == sae && pmf;
    default: return false;
    }
}

unsigned dodge_wifi_retry(unsigned previous_ms, uint64_t uptime_ms)
{
    if (uptime_ms >= 30000 || !previous_ms)
        return 250;
    return previous_ms >= 8000 ? 8000 : previous_ms * 2;
}

enum { slot_us = 65536, peer_lifetime_us = 3000000 };

static unsigned le16(const uint8_t *p)
{
    return p[0] | (unsigned)p[1] << 8;
}

static uint16_t frequency(unsigned channel, unsigned opclass)
{
    if (!channel || channel == 255)
        return 0;
    if (opclass == 131 || opclass == 136)
        return channel == 2 ? 5935 : channel <= 233 && channel % 4 == 1 ? 5950 + 5 * channel : 0;
    if ((opclass >= 81 && opclass <= 84) || (!opclass && channel <= 14))
        return channel == 14 ? 2484 : channel <= 13 ? 2407 + 5 * channel : 0;
    if ((!opclass || (opclass >= 115 && opclass <= 130)) &&
        ((channel >= 36 && channel <= 64 && channel % 4 == 0) ||
         (channel >= 100 && channel <= 144 && channel % 4 == 0) ||
         (channel >= 149 && channel <= 177 && channel % 4 == 1)))
        return 5000 + 5 * channel;
    return 0;
}

static bool sequence(uint16_t *out, const uint8_t *data, size_t size, unsigned padding)
{
    if (size < 6 || data[0] != 15 || data[2] || data[3] != 3 || le16(data + 4) != 0xffff)
        return false;
    unsigned encoding = data[1], stride = encoding == 0 ? 1 : 2;
    unsigned required = 6 + stride * DODGE_AWDL_SLOTS;
    if ((encoding != 0 && encoding != 1 && encoding != 3) ||
        (size != required && size != required + padding))
        return false;
    for (unsigned i = required; i < size; ++i)
        if (data[i])
            return false;
    for (unsigned i = 0; i < DODGE_AWDL_SLOTS; ++i) {
        const uint8_t *entry = data + 6 + stride * i;
        unsigned channel = entry[encoding == 1];
        out[i] = frequency(channel, encoding == 3 ? entry[1] : 0);
        if (channel && channel != 255 && (!out[i] || (encoding == 3 && !entry[1])))
            return false;
    }
    return true;
}

static bool decode(struct DodgeAwdlPeer *peer, const uint8_t *data, size_t size)
{
    static const uint8_t prefix[] = {127, 0, 0x17, 0xf2, 8, 0x10};
    if (size < 16 || size > 2304 || memcmp(data, prefix, sizeof(prefix)) ||
        (data[6] != 0 && data[6] != 3))
        return false;
    bool sync = false, channels = false, embedded = false;
    uint16_t fallback[DODGE_AWDL_SLOTS];
    for (size_t cursor = 16; cursor < size;) {
        if (size - cursor < 3)
            return false;
        unsigned type = data[cursor], count = le16(data + cursor + 1);
        cursor += 3;
        if (count > size - cursor)
            return false;
        const uint8_t *field = data + cursor;
        if (type == 4) {
            if (sync || count < 33 || le16(field + 1) > 64 || le16(field + 5) != 16 || field[27] != 4)
                return false;
            peer->next_us = peer->seen_us + le16(field + 1) * 1024;
            peer->window = (uint16_t)((le16(field + 29) & 0xfffc) + 4);
            sync = true;
            if (count > 33 && !(embedded = sequence(fallback, field + 33, count - 33, 2)))
                return false;
        } else if (type == 18) {
            if (channels || !sequence(peer->frequencies, field, count, 3))
                return false;
            channels = true;
        }
        cursor += count;
    }
    if (!channels && embedded)
        memcpy(peer->frequencies, fallback, sizeof(fallback));
    return sync && (channels || embedded);
}

static bool live(const struct DodgeAwdlPeer *peer, uint64_t now)
{
    return peer->seen_us && now >= peer->seen_us && now - peer->seen_us < peer_lifetime_us;
}

bool dodge_awdl_receive(struct DodgeAwdl *table, const uint8_t *frame, size_t size, uint64_t now)
{
    static const uint8_t zero[6];
    if (!table || !frame || size < 24 || (frame[0] & 0xfc) != 0xd0 || (frame[1] & 0x43) ||
        frame[10] & 1 || !memcmp(frame + 10, zero, 6) || !now || now > UINT64_MAX - peer_lifetime_us)
        return false;
    struct DodgeAwdlPeer candidate = { .seen_us = now };
    memcpy(candidate.address, frame + 10, 6);
    if (!decode(&candidate, frame + 24, size - 24))
        return false;
    struct DodgeAwdlPeer *slot = NULL;
    for (unsigned i = 0; i < DODGE_AWDL_PEERS; ++i) {
        struct DodgeAwdlPeer *peer = &table->peers[i];
        if (peer->seen_us && !memcmp(peer->address, candidate.address, 6)) {
            if (now <= peer->seen_us)
                return false;
            slot = peer;
            break;
        }
        if (!slot && (!peer->seen_us || (now >= peer->seen_us && !live(peer, now))))
            slot = peer;
    }
    if (!slot)
        return false;
    *slot = candidate;
    return true;
}

bool dodge_awdl_slot(const struct DodgeAwdl *table, const uint8_t address[6], uint64_t now,
                    uint16_t *freq, uint64_t *until)
{
    for (unsigned i = 0; i < DODGE_AWDL_PEERS; ++i) {
        const struct DodgeAwdlPeer *peer = &table->peers[i];
        if (!live(peer, now) || memcmp(peer->address, address, 6))
            continue;
        bool before = now < peer->next_us;
        uint64_t elapsed = before ? 0 : now - peer->next_us;
        unsigned index = (peer->window / 4 + elapsed / slot_us + (before ? 15 : 0)) % DODGE_AWDL_SLOTS;
        uint64_t expiry = peer->seen_us + peer_lifetime_us;
        uint64_t end = before ? peer->next_us : now + (slot_us - elapsed % slot_us);
        *freq = peer->frequencies[index];
        *until = end < expiry ? end : expiry;
        return true;
    }
    return false;
}

void dodge_wifi_awdl_frame(const uint8_t *frame, size_t size)
{
    static struct DodgeAwdl table;
    struct timespec now;
    if (!clock_gettime(CLOCK_MONOTONIC, &now))
        dodge_awdl_receive(&table, frame, size, (uint64_t)now.tv_sec * 1000000 + now.tv_nsec / 1000);
}
