// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeWifiBoard27.h"
#include <stddef.h>

namespace dodge::wifi27 {

struct FirmwareFile { const uint8_t *data; size_t bytes; };
struct FirmwareBundle {
    FirmwareFile amss, board, regdb;
    FirmwareFile m3, auxUcode, tme;
    uint32_t boardId;
};
struct DmaWindow { uint64_t base, bytes; uint16_t stream; };
struct DmaBuffer { uint64_t iova; uint32_t bytes; };
enum class Ring : uint8_t { MhiTx = 20, MhiRx = 21, CeTx = 32, CeRx = 33 };
enum class Direction : uint8_t { ToDevice, FromDevice };
struct DmaCompletion { Ring ring; uint8_t pipe; uint64_t token; uint32_t bytes; bool success; };
struct DmaDescriptor { uint32_t words[4]; uint8_t wireBytes; };

constexpr uint32_t kMhiMsiMask = 0x0007;
constexpr uint32_t kCeMsiMask = 0x00f8;
constexpr uint32_t kDpMsiMask = 0xff00;
constexpr unsigned kPeachCeCount = 9;

// Platform owns native ring memory, publishes the first wireBytes of the
// little-endian descriptor and orders the write before the doorbell.
// MHI channels 20/21 use the Ath12kWifi IPCR event ring (MSI 2). CE submission
// selects one of Peach's nine pipes. The worker also delivers DP vectors.
// Except irq(), entry points use the serialized AXI/DMA work loop.
// Backend events return in ring order and retain the submitted token.
// mapped checks ownership and permissions of the endpoint's live mapping.
// post takes ownership on success and must leave DMA idle for that buffer on failure.
struct TransportOps {
    void *context;
    bool (*configure)(void *, DmaWindow, uint32_t msiMask);
    bool (*stageFirmware)(void *, const FirmwareBundle &);
    bool (*mapped)(void *, DmaBuffer, Direction);
    bool (*sync)(void *, DmaBuffer, Direction, bool forDevice);
    bool (*post)(void *, Ring, uint8_t pipe, DmaBuffer, const DmaDescriptor &, uint64_t token);
    void (*schedule)(void *); // IRQ-safe and also usable by the worker.
    void (*dispatch)(void *, uint32_t pendingVectors);
    void (*finished)(void *, const DmaCompletion &);
    bool (*quiesce)(void *); // Masks MSI and fences hardware DMA.
};

class Transport {
public:
    Transport() = default;
    Transport(const Transport &) = delete;
    Transport &operator=(const Transport &) = delete;
    Result start(Board &, const TransportOps *, DmaWindow, uint32_t msiMask);
    Result stageFirmware(const FirmwareBundle &);
    Result missionMode();
    Result enqueue(Ring, uint8_t pipe, DmaBuffer, uint64_t &token);
    Result complete(const DmaCompletion &);
    bool irq(uint32_t observedMask);
    uint32_t work();
    Result stop();
    bool ready() const { return ready_ && board_ && board_->state() == BoardState::Ready; }

private:
    static constexpr uint8_t kQueueDepth = 16;
    struct Entry { DmaBuffer buffer; uint64_t token; };
    struct Queue { Entry entries[kQueueDepth]; uint8_t head, count; };
    static constexpr unsigned kQueues = 2 + 2 * kPeachCeCount;

    Board *board_ = nullptr;
    TransportOps ops_{};
    DmaWindow window_{};
    Queue queues_[kQueues]{};
    uint64_t serial_ = 0;
    uint32_t mask_ = 0, pending_ = 0;
    bool staged_ = false, ready_ = false, fault_ = false, fenced_ = false;
};

} // namespace dodge::wifi27
