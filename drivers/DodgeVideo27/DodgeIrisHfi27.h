// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeIrisRegs27.h"
#include <stddef.h>

namespace dodge::iris27 {
enum class Result { Ok, Pending, Empty, Busy, Invalid, State, Protocol, Hardware, Timeout };
enum class Codec { H264, HEVC, AV1 };
enum class Direction { Decode, Encode };
enum class Format { NV12, P010, NV12Ubwc, P010Ubwc };
struct Parameters {
    Codec codec;
    Direction direction;
    Format format;
    uint32_t width, height;
    uint32_t framesPerSecond, bitrate;
};
bool validate(const Parameters &);

enum class Port : uint32_t { None, Bitstream, Raw };
enum class BufferType : uint32_t {
    Bitstream = 1, Raw = 2, Dpb = 6, Bin, Line, Arp, Comv, NonComv, Persist, Vpss,
};
enum class Command : uint32_t {
    Init = 0x01000001, Open = 0x01000003, Close, Start, Stop, Drain, Resume, Buffer,
    Subscribe = 0x0100000b, SettingsChange = 0x0100000c,
};
inline constexpr uint32_t HostResponse = 3;
inline constexpr uint32_t FirmwareSuccess = 1;
inline constexpr uint32_t FirmwareLast = 0x10000000;
inline constexpr uint32_t DrainLast = 0x06000006;
inline constexpr uint32_t HostCodecConfig = 0x100;
struct Header { uint32_t size, session, id, reserved[4], count; };
struct Packet { uint32_t size, type, flags, payload, port, id, reserved[2]; };
struct Buffer {
    BufferType type;
    uint32_t index;
    uint64_t address;
    uint32_t addressOffset, capacity, dataOffset, bytes;
    uint64_t timestamp;
    uint32_t flags, reserved[5];
};
static_assert(sizeof(Header) == 32 && sizeof(Packet) == 32 && sizeof(Buffer) == 64);

struct QueueHeader {
    uint32_t status, address, type, words, packetSize, drops, rxWatermark, txWatermark;
    uint32_t rxRequest, txRequest, rxIrq, txIrq, read, write;
};
struct QueueTable {
    uint32_t version, size, queueOffset, queueSize, count, active;
    uint64_t cookie;
    char name[256];
    QueueHeader queues[3];
};
static_assert(sizeof(QueueHeader) == 56 && sizeof(QueueTable) == 456);

inline constexpr uint32_t RingBytes = 0x100000;
inline constexpr uint32_t FailureOffset = 0x301000;
inline constexpr uint32_t SharedBytes = FailureOffset + regs::PageBytes;
inline constexpr uint32_t RegionBytes = 0x400000;
inline constexpr uint32_t PacketBytes = 4096;

// The AP and firmware each own one index. Both queue memory and its indices must be
// coherent or mapped non-cacheable. A platform barrier also orders DMA against MMIO.
struct MemoryOrder { void *context; void (*barrier)(void *); };
class Ring {
public:
    void bind(QueueHeader &header, uint32_t *data, uint32_t words, MemoryOrder order,
              bool requestInterrupt = true);
    Result put(const uint32_t *data, uint32_t bytes);
    Result get(uint32_t *data, uint32_t capacity, uint32_t &bytes);
    bool kickReader() const;
    bool kickWriter() const;
private:
    QueueHeader *header_{};
    uint32_t *data_{};
    uint32_t words_{};
    MemoryOrder order_{};
    bool requestInterrupt_{};
};

struct Platform {
    void *context;
    // Owns clocks, domains, interrupt registration and non-secure SMMU mappings.
    // powerOff must stop DMA before returning true, including after a failed boot.
    bool (*powerOn)(void *);
    bool (*powerOff)(void *);
    // Load/authenticate the board's signed image via PAS, protect video carveouts,
    // and release the firmware CPU as required by the platform.
    bool (*bootPil)(void *, uint32_t pas, const char *, regs::Window);
    bool (*shutdownPil)(void *, uint32_t pas);
    uint32_t (*read)(void *, uint32_t);
    void (*write)(void *, uint32_t, uint32_t);
    void (*barrier)(void *);
};

enum class SessionState { Closed, Opening, Open, Configured, Starting, Running, Draining, Stopping, Closing };
enum class Event { Opened, Started, SettingsChanged, Drained, Stopped, Closed, Fault, Reset };
struct Client {
    void *context;
    void (*event)(void *, Event, Result);
    bool (*buffer)(void *, Port, const Buffer &);
};

// Calls, interrupt servicing, and tick are serialized by the owner's workloop.
// Callbacks run on that workloop and must not reenter the controller.
class Hfi {
public:
    explicit Hfi(Platform ops) : ops_(ops) {}
    Hfi(const Hfi &) = delete;
    Hfi &operator=(const Hfi &) = delete;
    Result boot(void *shared, uint32_t bytes, uint32_t iova, uint64_t nowMs);
    Result reset();
    void interrupt(uint64_t nowMs);
    void service(uint64_t nowMs);
    bool ready() const { return device_ == Device::Ready; }
    bool quiesced() const { return device_ == Device::Off; }
    Result open(Client, uint32_t &session, uint64_t nowMs);
    // Packed stride/rows in hardware order: Y, UV, Y metadata, UV metadata.
    Result configure(uint32_t session, const Parameters &, const uint32_t (&geometry)[4]);
    Result start(uint32_t session, uint64_t nowMs);
    Result queue(uint32_t session, const Buffer &);
    Result drain(uint32_t session, uint64_t nowMs);
    Result resumeSettings(uint32_t session);
    Result stop(uint32_t session, uint64_t nowMs);
    Result close(uint32_t session, uint64_t nowMs);
    SessionState state(uint32_t session) const;
private:
    enum class Device { Off, Booting, Ready, Fault };
    struct Session {
        Client client;
        uint32_t id;
        SessionState state;
        Direction direction;
        uint32_t ackPorts;
        uint64_t deadline;
        uint32_t outstandingFrames, bitrate;
        bool drainLast, drainAck, settingsChange, bitstreamStartSent;
    };
    struct Field {
        uint32_t type, flags, payload, port;
        const void *data;
        uint32_t bytes;
    };
    Result send(uint32_t session, const Field *, uint32_t count);
    Result command(uint32_t session, Command, Port = Port::None, const uint32_t *value = nullptr);
    Result ports(Session &, Command, SessionState, uint64_t nowMs);
    Result startEncodeBitstream(Session &);
    Result receive(uint32_t bytes, uint64_t nowMs);
    Result packet(Session *, const Packet &, const uint32_t *payload, uint64_t nowMs);
    void finishDrain(Session &);
    void fault(Result);
    Session *find(uint32_t session);
    Platform ops_;
    Device device_{Device::Off};
    bool powered_{}, pil_{}, initSent_{};
    uint64_t bootDeadline_{};
    uint32_t sequence_{}, sessionSequence_{};
    Ring rings_[3]{};
    Session sessions_[4]{};
    uint32_t tx_[PacketBytes / 4]{}, rx_[PacketBytes / 4]{};
};
}
