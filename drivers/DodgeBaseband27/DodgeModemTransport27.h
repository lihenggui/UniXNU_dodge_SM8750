// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace dodge::modem {

enum class Status { Ok, Unavailable, Invalid, Busy, Io, Timeout, Protocol, Rejected };
struct Bytes { const uint8_t *data; size_t size; };
struct Buffer { uint8_t *data; size_t size; };
struct Address { uint32_t node, port; };
struct Region { uintptr_t base; size_t size; };
struct ModemResources {
    Region cx, mpss, modemDtb, smem, dsm1, dsm2;
    const char *firmware, *dtbFirmware;
    unsigned smemRemotePid, smp2pStopBit;
};
inline constexpr ModemResources dodgeModem{
    {0x4080000, 0x10000}, {0x8ba00000, 0xf600000}, {0x9b000000, 0x80000},
    {0x81d00000, 0x200000}, {0x84a00000, 0x4900000}, {0x89300000, 0xa80000},
    "modem.mdt", "modem_dtb.mdt", 1, 0,
};
struct IpaResources {
    Region ipa, gsi, firmware, gsiMemory;
    unsigned pasId, hardwareVersion, smmuStreamId, ipaIrq, gsiIrq;
};
inline constexpr IpaResources dodgeIpa{
    {0x3e00000, 0x84000}, {0x3e04000, 0xfc000}, {0x9b080000, 0x10000},
    {0x9b090000, 0xa000}, 15, 24, 0x4a0, 655, 432,
};

inline uint16_t le16(const uint8_t *p) { return p[0] | uint16_t(p[1]) << 8; }
inline uint32_t le32(const uint8_t *p) { return le16(p) | uint32_t(le16(p + 2)) << 16; }
inline uint64_t le64(const uint8_t *p) { return le32(p) | uint64_t(le32(p + 4)) << 32; }
inline void put16(uint8_t *p, uint16_t value) { p[0] = value; p[1] = value >> 8; }
inline void put32(uint8_t *p, uint32_t value) { put16(p, value); put16(p + 2, value >> 16); }

enum class State { Absent, Off, Booting, Online, Stopping, Crashed };
enum class Channel { Qrtr, DataServices, LoopbackControl, LoopbackData, Count };
enum class Family : uint8_t { IPv4 = 4, IPv6 = 6 };

struct TransportOps {
    void *context;
    bool present;
    // The platform owns PAS authentication, memory protection, SMP2P signaling
    // and the GLINK SMEM FIFO, intent and fragment lifecycle.
    Status (*pilBoot)(void *, const ModemResources &, uint32_t generation);
    Status (*pilShutdown)(void *, uint32_t generation);
    Status (*requestStop)(void *, uint32_t generation);
    // Byte spans are borrowed for the call. A failed send accepts no bytes.
    Status (*glinkSend)(void *, uint16_t channel, Bytes);
    // Called on the owner executor to dispatch a platform event by a monotonic deadline.
    Status (*wait)(void *, uint64_t deadline);
    uint64_t (*nowMs)(void *);
    // The platform configures the IPA endpoint for raw IP plus base QMAP.
    Status (*ipaSend)(void *, Bytes);
    void (*stateChanged)(void *, State, uint32_t generation);
    void (*qmiIndication)(void *, Address source, uint32_t localPort, Bytes);
    void (*glinkData)(void *, Channel, Bytes);
};

class Rmnet {
public:
    static constexpr unsigned depth = 8;
    static constexpr size_t maxPacket = 4096;
    static constexpr size_t maxAggregate = 32768;
    struct Packet {
        uint8_t mux;
        Family family;
        size_t size;
        uint8_t data[maxPacket];
    };

    void setBearer(uint8_t mux, Family family, bool active);
    void reset();
    Status enqueue(uint8_t mux, Bytes ip);
    Status receive(Bytes aggregate);
    Status dequeue(Packet &packet);
    size_t aggregate(Buffer output, unsigned &packets) const;
    void sent(unsigned packets);

private:
    struct Ring {
        Packet packets[depth]{};
        unsigned head = 0, count = 0;
        void push(uint8_t mux, Family family, Bytes ip);
        void pop();
        void remove(uint8_t mux, Family family);
    };
    uint8_t active_[256]{};
    Ring tx_, rx_;
};

// All operations run on the modem executor. Generation accompanies every
// platform completion, including GLINK and IPA deliveries, across SSR.
class Transport {
public:
    explicit Transport(TransportOps ops, uint32_t localNode = 1);
    Transport(const Transport &) = delete;
    Transport &operator=(const Transport &) = delete;
    State state() const { return state_; }
    uint32_t generation() const { return generation_; }
    Status start();
    Status ready(uint32_t generation);
    Status stop();
    Status stopped(uint32_t generation);
    Status crash(uint32_t generation);
    Status tick();
    Status restart();

    Status openChannel(uint32_t generation, const char *name, uint16_t id);
    Status closeChannel(uint32_t generation, uint16_t id);
    Status sendChannel(Channel channel, Bytes payload);
    Status receiveChannel(uint32_t generation, uint16_t id, Bytes payload);
    Status discover();
    Status releaseClient(uint8_t service, uint32_t port);
    bool server(uint32_t service, Address &address) const;
    uint32_t serverRevision(uint32_t service) const;
    // One synchronous QMI transaction at a time. Receive callbacks may deliver
    // indications while this waits. The caller must avoid recursive requests.
    Status request(uint8_t service, uint32_t port, Bytes request, Buffer reply, size_t &used);

    Rmnet &rmnet() { return rmnet_; }
    Status flushIpa(Buffer scratch);
    Status receiveIpa(uint32_t generation, Bytes aggregate);

private:
    struct Server { uint32_t service, instance; Address address; uint32_t revision; };
    struct Pending {
        Address peer;
        uint32_t port;
        uint16_t transaction, message;
        Buffer buffer;
        size_t used;
        Status result;
        bool done;
    };

    void transition(State state);
    void clearLinks();
    const Server *lookup(uint32_t service) const;
    Status sendQrtr(uint32_t type, uint32_t port, Address destination, Bytes payload);
    Status receiveQrtr(Bytes packet);
    Status control(uint32_t type, Address source, Bytes payload);

    TransportOps ops_;
    uint32_t localNode_;
    uint32_t generation_ = 0;
    State state_;
    uint64_t deadline_ = 0;
    bool needsShutdown_ = false, helloSent_ = false;
    uint32_t serverRevision_ = 0;
    uint16_t channels_[static_cast<unsigned>(Channel::Count)]{};
    Server servers_[128]{};
    Pending *pending_ = nullptr;
    Rmnet rmnet_;
};

} // namespace dodge::modem
