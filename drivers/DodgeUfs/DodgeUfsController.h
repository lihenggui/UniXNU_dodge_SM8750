// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::ufs {

constexpr uint32_t PageBytes = 4096;
constexpr uint32_t MaxTransfer = 1024 * 1024;
// An unaligned 1 MiB span can touch one extra page.
constexpr unsigned MaxPrds = MaxTransfer / PageBytes + 1;
constexpr unsigned MaxTags = 32, MaxQueues = 8;

enum class Status : uint8_t {
    Ok, Invalid, Unsupported, NotReady, Busy, NoMemory, Timeout, Aborted,
    Transport, Protocol, Device, ReadOnly, Refused
};
enum class Direction : uint8_t { None, Out, In };
enum class Mode : uint8_t { Auto, Legacy, Mcq };
enum class State : uint8_t { Stopped, Starting, Ready, Faulted, Resetting, Quarantined };

struct Segment { uint64_t iova; uint32_t bytes; };
struct Prd { uint64_t iova; uint32_t reserved, bytesMinusOne; };
struct TransferDescriptor {
    uint32_t header, reserved, ocs, reserved2;
    uint64_t commandIova;
    uint16_t responseWords, responseOffsetWords, prdCount, prdOffsetWords;
};
struct CompletionEntry {
    uint64_t commandIovaAndQueue;
    uint16_t responseWords, responseOffsetWords, prdCount, prdOffsetWords;
    uint32_t status, reserved[3];
};
constexpr unsigned RequestBytes = 128, ResponseBytes = 512;
struct alignas(128) CommandDescriptor {
    uint8_t request[RequestBytes], response[ResponseBytes];
    Prd prdt[MaxPrds];
};
static_assert(sizeof(Prd) == 16 && sizeof(TransferDescriptor) == 32 &&
              sizeof(CompletionEntry) == 32 && offsetof(CommandDescriptor, prdt) == 640 &&
              sizeof(CommandDescriptor) % 128 == 0);

Status buildPrdt(const Segment *, unsigned count, uint32_t bytes, bool address64,
                 Prd *, unsigned capacity, uint16_t &used);

struct Dma { void *cpu; uint64_t iova; };
// A board adapter owns the clocks, regulators, QMP PHY and SMMU SID 0x60.
// It supplies ordered MMIO and coherent, uniquely owned DMA / contiguous IOVA.
// prepare() is idempotent and powers the transport before any MMIO. resetDevice()
// pulses the device reset. fence() is an optional hard host reset. A successful
// fence drains or cancels all old DMA and prevents old queue state from resuming
// when prepare() restores the transport. Reset and fence callbacks may sleep.
// All entry points, including serviceInterrupt(), run in thread
// context, with the interrupt delivered through a deferred IRQ action.
struct Platform {
    void *context;
    uint32_t (*read32)(void *, uint64_t);
    void (*write32)(void *, uint64_t, uint32_t);
    bool (*allocate)(void *, size_t, size_t alignment, bool address64, Dma &);
    void (*release)(void *, Dma, size_t);
    bool (*prepare)(void *);
    bool (*resetDevice)(void *);
    bool (*fence)(void *);
    void (*lock)(void *);
    void (*unlock)(void *);
    uint64_t (*nowUs)(void *);
    void (*delayUs)(void *, uint32_t);
};
struct Config {
    Mode mode = Mode::Auto;
    uint8_t queues = 2;
    uint8_t depth = 16;
    bool interrupts = true;
    uint32_t controlTimeoutUs = 500000;
    uint32_t commandTimeoutUs = 2000000;
};
struct Command {
    uint8_t upiu[32]{};
    Direction direction = Direction::None;
    uint32_t bytes = 0;
    const void *out = nullptr;
    uint8_t queue = 0;
};
struct Ticket { uint64_t generation = 0; uint8_t tag = 0; };
struct Reply {
    uint8_t upiu[ResponseBytes];
    uint8_t ocs;
};
struct Exchange {
    Command command;
    void *in = nullptr;
    Reply *reply = nullptr;
};

class Controller {
public:
    explicit Controller(Platform platform) : platform_(platform) {}
    Controller(const Controller &) = delete;
    Controller &operator=(const Controller &) = delete;

    // Keep this object and its platform alive until stop() succeeds. A failed
    // stop retains every allocation potentially reachable by the controller.
    Status start(const Config & = {});
    Status stop();
    Status recover();
    State state();
    Mode mode();

    // Submission copies output into owned DMA. A ticket must be reaped once.
    // Input is copied at reap, after hardware ownership ends. Busy is pending.
    Status submit(const Command &, Ticket &);
    Status reap(Ticket, void *in, Reply * = nullptr);
    Status wait(Ticket, void *in, Reply * = nullptr, uint32_t timeoutUs = 0);
    Status serviceInterrupt();
    Status execute(const Command &, void *in, Reply * = nullptr, uint32_t timeoutUs = 0);

    // All commands run under an exclusive controller lock. A failed command
    // ends the exchange; the driver never retries an issued payload.
    Status executeBatch(const Exchange *, unsigned count, uint32_t timeoutUs = 0);
    Status getAttribute(uint16_t attribute, uint16_t selector, uint32_t &value, bool peer = false);

private:
    struct Guard {
        const Platform &p;
        explicit Guard(const Platform &p) : p(p) { p.lock(p.context); }
        ~Guard() { p.unlock(p.context); }
    };
    struct Slot {
        Dma data{};
        uint64_t generation = 0;
        uint32_t bytes = 0;
        Direction direction = Direction::None;
        Status result = Status::Busy;
        uint8_t queue = 0, ocs = 0;
        bool occupied = false, active = false, ownedByDevice = false, haveReply = false;
    };
    struct Queue {
        Dma sq{}, cq{};
        uint32_t tail = 0, head = 0;
        unsigned active = 0;
    };

    Platform platform_;
    Config config_{};
    State state_ = State::Stopped;
    Mode mode_ = Mode::Legacy;
    bool address64_ = false, mmio_ = false, hardwareOwnsDma_ = false;
    unsigned tags_ = 0, queues_ = 0;
    uint64_t generation_ = 0;
    Dma commands_{}, tasks_{}, legacy_{};
    Slot slots_[MaxTags]{};
    Queue rings_[MaxQueues]{};

    uint32_t read(uint32_t reg);
    void write(uint32_t reg, uint32_t value);
    void bases(uint64_t address, uint64_t iova);
    bool waitRegister(uint32_t reg, uint32_t mask, uint32_t expected);
    bool allocate(Dma &, size_t bytes, size_t alignment);
    void release(Dma &, size_t bytes);
    bool validPlatform() const;
    bool quiesce();
    void retire(Status, int expiredTag = -1);
    void releaseLists();
    Status startLocked();
    Status failStart(Status);
    Status recoverLocked(int expiredTag = -1);
    Status configureQueues();
    Status initializeDevice();
    Status uic(uint8_t, uint32_t arg1, uint32_t &value);
    CommandDescriptor &descriptor(unsigned tag);
    uint64_t descriptorIova(unsigned tag) const;
    Status submitLocked(const Command &, Ticket &, bool management);
    Status reapLocked(Ticket, void *, Reply *);
    Status executeLocked(const Command &, void *, Reply *, uint32_t, bool management = false);
    Status waitLocked(Ticket, void *, Reply *, uint32_t, bool management);
    Status serviceLocked();
    Status serviceMcq();
    void complete(unsigned tag, uint8_t ocs);
};

} // namespace dodge::ufs
