// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeNfcFp27.h"

namespace dodge::nfcfp27 {

constexpr uint32_t NfcGeniBase = 0x00a80000;
constexpr uint8_t NfcAddress = 0x28;
constexpr uint16_t VenGpio = 34, NfcIrqGpio = 75, VbatGpio = 174, ClockRequestGpio = 35;
constexpr uint16_t NoDownloadGpio = UINT16_MAX;

enum PollTechnology : uint8_t { PollA = 1, PollB = 2, PollF = 4 };
enum class Technology : uint8_t { A = 0, B = 1, F = 2 };
enum class Protocol : uint8_t { Type2 = 2, Type3 = 3, IsoDep = 4 };
enum class NfcState { Off, Ready, Polling, Active, Fault };

struct Tag {
    uint8_t discoveryId;
    Technology technology;
    Protocol protocol;
    uint8_t technologySize;
    uint8_t technologyParameters[32];
};

struct NfcIo {
    void *context;
    bool present;
    uint16_t downloadGpio; // NoDownloadGpio if no DWL_REQ pin is documented.
    Result (*gpio)(void *, uint16_t pin, bool high);
    Result (*waitIrq)(void *, uint16_t pin, uint32_t timeoutMs); // Level-aware, handles already-high IRQ.
    void (*delayMs)(void *, uint32_t);
    Result (*write)(void *, uint8_t addr, const uint8_t *, size_t);
    Result (*read)(void *, uint8_t addr, uint8_t *, size_t); // Exact length or failure.
};

// Own one controller and serialize all calls on its worker. I2C operations must be bounded.
class Sn220Nfc {
public:
    explicit Sn220Nfc(NfcIo io) : io_(io) {}
    Sn220Nfc(const Sn220Nfc &) = delete;
    Sn220Nfc &operator=(const Sn220Nfc &) = delete;
    Result powerOn();
    Result powerOff();
    Result startPolling(uint8_t technologies);
    Result poll(Tag &tag);
    Result stopPolling();
    Result transceive(const uint8_t *tx, size_t txSize, uint8_t *rx, size_t capacity, size_t &size);
    Result readNdef(uint8_t *data, size_t capacity, size_t &size);
    Result writeNdef(const uint8_t *data, size_t size);
    NfcState state() const { return state_; }

private:
    struct Packet {
        uint8_t type, id, opcode, size;
        bool more;
        uint8_t payload[255];
    };
    struct NdefFile { uint16_t maxRead, maxWrite, capacity; bool writable; };

    Result send(uint8_t header, uint8_t opcode, const uint8_t *data, uint8_t size);
    Result receive(Packet &packet);
    Result command(uint8_t group, uint8_t opcode, const uint8_t *data, uint8_t size, Packet &response);
    Result notification(const Packet &packet);
    Result activate(const Packet &packet);
    Result loseLink(Result reason);
    Result selectNdef(NdefFile &file);
    Result selectFile(uint16_t id);
    Result readBinary(uint16_t offset, uint8_t *data, uint8_t size);
    Result writeBinary(uint16_t offset, const uint8_t *data, uint8_t size);
    Result apdu(const uint8_t *data, size_t size, uint8_t *response, size_t responseSize);

    NfcIo io_;
    NfcState state_{};
    bool ownsPower_{};
    uint8_t controlPayload_{}, interfaces_{}, pollMask_{}, dataPayload_{}, credits_{};
    Tag tag_{}, candidate_{};
    bool hasCandidate_{}, selectionPending_{};
};

struct CoreNfcEvents {
    void *context;
    void (*detected)(void *, const Tag &);
    void (*invalidated)(void *, Result);
};

// Reader-side userspace adapter for tag sessions. The endpoint runs on the session's
// serial queue and owns mapping to Core NFC objects and entitlement checks.
class CoreNfcBridge {
public:
    CoreNfcBridge(Sn220Nfc &controller, CoreNfcEvents events)
        : controller_(controller), events_(events) {}
    CoreNfcBridge(const CoreNfcBridge &) = delete;
    CoreNfcBridge &operator=(const CoreNfcBridge &) = delete;
    Result begin(uint8_t technologies);
    Result poll();
    Result end();
    Result transceive(const uint8_t *tx, size_t txSize, uint8_t *rx, size_t capacity, size_t &size);
    Result readNdef(uint8_t *data, size_t capacity, size_t &size);
    Result writeNdef(const uint8_t *data, size_t size);

private:
    Result finish(Result result);
    Sn220Nfc &controller_;
    CoreNfcEvents events_;
    bool session_{};
};

} // namespace dodge::nfcfp27
