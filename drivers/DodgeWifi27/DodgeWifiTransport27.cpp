// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeWifiTransport27.h"

namespace dodge::wifi27 {
namespace {
constexpr uint8_t kPageShift = 12;
constexpr uint64_t kPage = 1u << kPageShift;
constexpr uint64_t kCeAddressLimit = 1ull << 40;
constexpr uint32_t kMhiMax = 8192, kCeMax = 65535;
constexpr size_t kMaxFirmware = 64u * 1024 * 1024;
constexpr size_t kMaxBoard = 256u * 1024;

bool validFile(FirmwareFile file, size_t maximum, bool required) {
    return file.bytes ? file.data && file.bytes <= maximum : !file.data && !required;
}

int queueIndex(Ring ring, uint8_t pipe) {
    if (ring == Ring::MhiTx || ring == Ring::MhiRx)
        return pipe == 0 ? (ring == Ring::MhiTx ? 0 : 1) : -1;
    if (pipe >= kPeachCeCount) return -1;
    if (ring == Ring::CeTx) return 2 + pipe;
    if (ring == Ring::CeRx) return 2 + kPeachCeCount + pipe;
    return -1;
}

Direction direction(Ring ring) {
    return ring == Ring::MhiRx || ring == Ring::CeRx ? Direction::FromDevice : Direction::ToDevice;
}

DmaDescriptor descriptor(Ring ring, DmaBuffer buffer) {
    const uint32_t low = uint32_t(buffer.iova), high = uint32_t(buffer.iova >> 32);
    if (ring == Ring::MhiTx || ring == Ring::MhiRx) {
        constexpr uint32_t kTransfer = 2u << 16, kInterruptOnEnd = 1u << 9;
        return {{low, high, buffer.bytes, kTransfer | kInterruptOnEnd}, 16};
    }
    if (ring == Ring::CeTx) return {{low, high | (buffer.bytes << 16), 0, 0}, 16};
    return {{low, high, 0, 0}, 8};
}
} // namespace

Result Transport::start(Board &board, const TransportOps *ops, DmaWindow window, uint32_t mask) {
    if (board_ || board.transport_) return Result::Busy;
    if (board.state() != BoardState::Ready || !ops) return Result::Unavailable;
    if (!ops->configure || !ops->stageFirmware || !ops->mapped || !ops->sync || !ops->post || !ops->schedule ||
        !ops->dispatch || !ops->finished || !ops->quiesce ||
        window.stream != kEndpointStream || !window.base || !window.bytes ||
        ((window.base | window.bytes) & (kPage - 1)) || window.base >= kCeAddressLimit ||
        window.bytes > kCeAddressLimit - window.base || (mask & kMhiMsiMask) != kMhiMsiMask ||
        !(mask & kCeMsiMask) || (mask & ~(kMhiMsiMask | kCeMsiMask | kDpMsiMask))) return Result::Invalid;
    ops_ = *ops;
    board_ = &board;
    board.transport_ = this;
    window_ = window;
    __atomic_store_n(&mask_, mask, __ATOMIC_RELEASE);
    if (!ops_.configure(ops_.context, window, mask)) {
        stop();
        return Result::Fault;
    }
    return Result::Ok;
}

Result Transport::stageFirmware(const FirmwareBundle &bundle) {
    if (!board_ || board_->state() != BoardState::Ready || fault_) return Result::Unavailable;
    if (staged_) return Result::Busy;
    if (!validFile(bundle.amss, kMaxFirmware, true) || !validFile(bundle.board, kMaxBoard, true) ||
        !validFile(bundle.regdb, kMaxBoard, true) || !validFile(bundle.m3, kMaxFirmware, false) ||
        !validFile(bundle.auxUcode, kMaxFirmware, false) || !validFile(bundle.tme, kMaxFirmware, false) ||
        bundle.boardId == UINT32_MAX) return Result::Invalid;
    // The owner selects the Peach regional BDF and verifies firmware
    // provenance. Bytes stay pinned until quiesce, including after a failure.
    if (!ops_.stageFirmware(ops_.context, bundle)) {
        fault_ = true;
        return Result::Fault;
    }
    staged_ = true;
    return Result::Ok;
}

Result Transport::missionMode() {
    if (!board_ || board_->state() != BoardState::Ready || !staged_ || fault_) return Result::Unavailable;
    ready_ = true;
    return Result::Ok;
}

Result Transport::enqueue(Ring ring, uint8_t pipe, DmaBuffer buffer, uint64_t &token) {
    token = 0;
    if (!board_ || board_->state() != BoardState::Ready || fault_) return Result::Unavailable;
    const int index = queueIndex(ring, pipe);
    if (index < 0) return Result::Invalid;
    if (!staged_ || (index >= 2 && !ready_)) return Result::Unavailable;
    const uint32_t max = index < 2 ? kMhiMax : kCeMax;
    if (!buffer.bytes || buffer.bytes > max || buffer.iova < window_.base ||
        buffer.bytes > window_.bytes || buffer.iova - window_.base > window_.bytes - buffer.bytes)
        return Result::Invalid;
    if (!ops_.mapped(ops_.context, buffer, direction(ring))) return Result::Denied;
    auto &queue = queues_[index];
    if (queue.count == kQueueDepth) return Result::Full;
    for (const auto &pending : queues_) {
        for (uint8_t i = 0; i < pending.count; ++i) {
            const auto other = pending.entries[(pending.head + i) % kQueueDepth].buffer;
            if (buffer.iova < other.iova + other.bytes && other.iova < buffer.iova + buffer.bytes)
                return Result::Busy;
        }
    }
    if (serial_ == UINT64_MAX) return Result::Fault;
    const uint64_t next = ++serial_;
    const auto wire = descriptor(ring, buffer);
    if (!ops_.sync(ops_.context, buffer, direction(ring), true) ||
        !ops_.post(ops_.context, ring, pipe, buffer, wire, next)) return Result::Fault;
    queue.entries[(queue.head + queue.count) % kQueueDepth] = {buffer, next};
    ++queue.count;
    token = next;
    return Result::Ok;
}

Result Transport::complete(const DmaCompletion &event) {
    if (!board_ || board_->state() != BoardState::Ready || fault_) return Result::Unavailable;
    const int index = queueIndex(event.ring, event.pipe);
    if (index < 0) return Result::Invalid;
    auto &queue = queues_[index];
    if (!queue.count) return Result::Stale;
    const auto entry = queue.entries[queue.head];
    if (entry.token != event.token) return Result::Stale;
    if (event.bytes > entry.buffer.bytes) return Result::Invalid;
    if (!ops_.sync(ops_.context, entry.buffer, direction(event.ring), false)) {
        fault_ = true;
        ready_ = false;
        return Result::Fault;
    }
    queue.head = (queue.head + 1) % kQueueDepth;
    --queue.count;
    ops_.finished(ops_.context, event);
    return Result::Ok;
}

bool Transport::irq(uint32_t observed) {
    const uint32_t bits = observed & __atomic_load_n(&mask_, __ATOMIC_ACQUIRE);
    if (!bits) return false;
    if (!__atomic_fetch_or(&pending_, bits, __ATOMIC_ACQ_REL)) ops_.schedule(ops_.context);
    return true;
}

uint32_t Transport::work() {
    const uint32_t bits = __atomic_exchange_n(&pending_, 0, __ATOMIC_ACQ_REL);
    if (!board_ || board_->state() != BoardState::Ready || fault_) return 0;
    if (bits) ops_.dispatch(ops_.context, bits);
    return bits;
}

Result Transport::stop() {
    if (!board_) return Result::Ok;
    __atomic_store_n(&mask_, 0, __ATOMIC_RELEASE);
    ready_ = false;
    fault_ = true;
    // quiesce also waits for any ISR that observed the old mask.
    if (!fenced_) {
        if (!ops_.quiesce(ops_.context)) return Result::Fault;
        fenced_ = true;
        __atomic_store_n(&pending_, 0, __ATOMIC_RELEASE);
    }
    // Drain mappings only after the DMA fence. A failed cache sync is
    // retryable without losing the remaining ownership records.
    for (unsigned i = 0; i < kQueues; ++i) {
        auto &queue = queues_[i];
        const Ring ring = i == 0 ? Ring::MhiTx : i == 1 ? Ring::MhiRx :
                          i < 2 + kPeachCeCount ? Ring::CeTx : Ring::CeRx;
        const uint8_t pipe = i < 2 ? 0 : (i - 2) % kPeachCeCount;
        while (queue.count) {
            const auto entry = queue.entries[queue.head];
            if (!ops_.sync(ops_.context, entry.buffer, direction(ring), false)) return Result::Fault;
            queue.head = (queue.head + 1) % kQueueDepth;
            --queue.count;
            ops_.finished(ops_.context, {ring, pipe, entry.token, 0, false});
        }
    }
    board_->transport_ = nullptr;
    board_ = nullptr;
    fault_ = staged_ = fenced_ = false;
    return Result::Ok;
}

} // namespace dodge::wifi27
