// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUfsController.h"
#include "DodgeUfsRegs.h"
#include "DodgeUfsWire.h"

static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "UFSHCI descriptors are little-endian");

namespace dodge::ufs {
namespace {

constexpr size_t ListAlignment = 1024, TaskListBytes = 8 * 80;
constexpr uint32_t PollDelayUs = 10;
constexpr uint8_t InvalidOcs = 0x0f;
constexpr uint32_t ErrorEvents = reg::FatalInterrupts | reg::UicError;

void dmaBarrier() {
#if defined(__aarch64__)
    __asm__ volatile("dmb osh" ::: "memory");
#else
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

bool rangeValid(uint64_t start, size_t bytes, bool address64) {
    const uint64_t limit = address64 ? UINT64_MAX : UINT32_MAX;
    return bytes && start <= limit && bytes - 1 <= limit - start;
}

uint32_t nextEntry(uint32_t position, unsigned depth) {
    position += sizeof(TransferDescriptor);
    return position == depth * sizeof(TransferDescriptor) ? 0 : position;
}

bool ringPointer(uint32_t position, unsigned depth) {
    return position % sizeof(TransferDescriptor) == 0 && position < depth * sizeof(TransferDescriptor);
}

} // namespace

Status buildPrdt(const Segment *segments, unsigned count, uint32_t bytes, bool address64,
                 Prd *table, unsigned capacity, uint16_t &used) {
    used = 0;
    if (!bytes) return count ? Status::Invalid : Status::Ok;
    if (!segments || !count || count > MaxPrds || !table || bytes > MaxTransfer || (bytes & 3))
        return Status::Invalid;
    unsigned entries = 0;
    uint32_t remaining = bytes;
    for (unsigned i = 0; i < count; ++i) {
        uint64_t address = segments[i].iova;
        uint32_t length = segments[i].bytes;
        if (address < reg::ReservedIovaBytes || ((address | length) & 3) ||
            length > remaining || !rangeValid(address, length, address64))
            return Status::Invalid;
        remaining -= length;
        while (length) {
            const uint32_t page = PageBytes - uint32_t(address & (PageBytes - 1));
            const uint32_t chunk = length < page ? length : page;
            if (entries >= capacity || entries >= MaxPrds) return Status::Invalid;
            table[entries++] = {address, 0, chunk - 1};
            address += chunk;
            length -= chunk;
        }
    }
    if (remaining) return Status::Invalid;
    used = uint16_t(entries);
    return Status::Ok;
}

bool Controller::validPlatform() const {
    return platform_.read32 && platform_.write32 && platform_.allocate && platform_.release &&
           platform_.prepare && platform_.resetDevice && platform_.lock && platform_.unlock &&
           platform_.nowUs && platform_.delayUs;
}

uint32_t Controller::read(uint32_t offset) {
    return platform_.read32(platform_.context, reg::Host.base + offset);
}

void Controller::write(uint32_t offset, uint32_t value) {
    platform_.write32(platform_.context, reg::Host.base + offset, value);
}

void Controller::bases(uint64_t address, uint64_t iova) {
    platform_.write32(platform_.context, address, uint32_t(iova));
    platform_.write32(platform_.context, address + 4, uint32_t(iova >> 32));
}

bool Controller::waitRegister(uint32_t offset, uint32_t mask, uint32_t expected) {
    const uint64_t start = platform_.nowUs(platform_.context);
    for (uint32_t polls = config_.controlTimeoutUs / PollDelayUs + 1; polls; --polls) {
        if ((read(offset) & mask) == expected) return true;
        if (platform_.nowUs(platform_.context) - start >= config_.controlTimeoutUs) break;
        platform_.delayUs(platform_.context, PollDelayUs);
    }
    return false;
}

bool Controller::allocate(Dma &dma, size_t bytes, size_t alignment) {
    if (dma.cpu) return rangeValid(dma.iova, bytes, address64_);
    Dma candidate{};
    if (!platform_.allocate(platform_.context, bytes, alignment, address64_, candidate)) return false;
    if (!candidate.cpu || candidate.iova < reg::ReservedIovaBytes ||
        ((reinterpret_cast<uintptr_t>(candidate.cpu) | candidate.iova) & (alignment - 1)) ||
        !rangeValid(candidate.iova, bytes, address64_)) {
        if (candidate.cpu) platform_.release(platform_.context, candidate, bytes);
        return false;
    }
    wire::clear(candidate.cpu, bytes);
    dma = candidate;
    return true;
}

void Controller::release(Dma &dma, size_t bytes) {
    if (!dma.cpu) return;
    platform_.release(platform_.context, dma, bytes);
    dma = {};
}

bool Controller::quiesce() {
    if (mmio_) {
        write(reg::InterruptEnable, 0);
        write(reg::TransferRun, 0);
        write(reg::TaskRun, 0);
        write(reg::HostEnable, 0);
        if (waitRegister(reg::HostEnable, 1, 0)) {
            dmaBarrier();
            hardwareOwnsDma_ = false;
            return true;
        }
    }
    if (!hardwareOwnsDma_) return true;
    if (!platform_.fence || !platform_.fence(platform_.context)) return false;
    dmaBarrier();
    hardwareOwnsDma_ = false;
    mmio_ = false;
    return true;
}

void Controller::retire(Status result, int expiredTag) {
    for (unsigned tag = 0; tag < MaxTags; ++tag) {
        auto &slot = slots_[tag];
        if (slot.active) {
            slot.active = false;
            slot.result = int(tag) == expiredTag ? Status::Timeout : result;
        }
        if (!hardwareOwnsDma_ && slot.ownedByDevice) {
            slot.ownedByDevice = false;
            release(slot.data, slot.bytes);
        }
    }
    // A private initialization ticket has no external reaper.
    if (!slots_[0].ownedByDevice) slots_[0] = {};
    for (auto &ring : rings_) ring.active = 0;
}

void Controller::releaseLists() {
    for (auto &slot : slots_) {
        release(slot.data, slot.bytes);
        slot = {};
    }
    for (auto &ring : rings_) {
        release(ring.sq, config_.depth * sizeof(TransferDescriptor));
        release(ring.cq, config_.depth * sizeof(CompletionEntry));
        ring = {};
    }
    release(legacy_, MaxTags * sizeof(TransferDescriptor));
    release(tasks_, TaskListBytes);
    release(commands_, MaxTags * sizeof(CommandDescriptor));
}

Status Controller::start(const Config &config) {
    if (!validPlatform() || !config.controlTimeoutUs || !config.commandTimeoutUs ||
        !config.queues || config.queues > MaxQueues || config.depth < 2 || config.depth > MaxTags + 1 ||
        (config.mode != Mode::Auto && config.mode != Mode::Legacy && config.mode != Mode::Mcq))
        return Status::Invalid;
    Guard guard(platform_);
    if (state_ != State::Stopped) return Status::Busy;
    config_ = config;
    return startLocked();
}

Status Controller::stop() {
    if (!validPlatform()) return Status::Invalid;
    Guard guard(platform_);
    if (state_ == State::Stopped) return Status::Ok;
    if (state_ == State::Ready) serviceLocked();
    const bool safe = quiesce();
    retire(Status::Aborted);
    if (!safe) {
        state_ = State::Quarantined;
        return Status::Transport;
    }
    releaseLists();
    mmio_ = false;
    state_ = State::Stopped;
    return Status::Ok;
}

Status Controller::recover() {
    if (!validPlatform()) return Status::Invalid;
    Guard guard(platform_);
    if (state_ == State::Stopped) return Status::NotReady;
    return recoverLocked();
}

State Controller::state() {
    if (!validPlatform()) return State::Stopped;
    Guard guard(platform_);
    return state_;
}

Mode Controller::mode() {
    if (!validPlatform()) return Mode::Legacy;
    Guard guard(platform_);
    return mode_;
}

Status Controller::failStart(Status reason) {
    const bool safe = quiesce();
    retire(Status::Aborted);
    state_ = safe ? State::Faulted : State::Quarantined;
    return safe ? reason : Status::Transport;
}

Status Controller::recoverLocked(int expiredTag) {
    if (state_ == State::Ready) serviceLocked();
    state_ = State::Resetting;
    const bool safe = quiesce();
    retire(Status::Aborted, expiredTag);
    if (!safe) {
        state_ = State::Quarantined;
        return Status::Transport;
    }
    return startLocked();
}

Status Controller::startLocked() {
    state_ = State::Starting;
    if (!platform_.prepare(platform_.context)) {
        mmio_ = false;
        state_ = State::Faulted;
        return Status::NotReady;
    }
    mmio_ = true;
    // Also take ownership from firmware on the first successful prepare.
    hardwareOwnsDma_ = true;
    if (!quiesce()) {
        state_ = State::Quarantined;
        return Status::Transport;
    }
    if (!mmio_) {
        if (!platform_.prepare(platform_.context)) return failStart(Status::NotReady);
        mmio_ = true;
    }
    if (read(reg::HostEnable) & 1) {
        hardwareOwnsDma_ = true;
        return failStart(Status::Transport);
    }
    if (!platform_.resetDevice(platform_.context)) return failStart(Status::Transport);

    const uint32_t cap = read(reg::Cap);
    const uint32_t version = read(reg::Version);
    if (version < 0x210 || version == UINT32_MAX || cap == UINT32_MAX)
        return failStart(Status::Unsupported);
    address64_ = cap & reg::Cap64;
    const bool haveMcq = version >= 0x400 && (cap & reg::CapMcq);
    const bool wantMcq = config_.mode == Mode::Mcq || (config_.mode == Mode::Auto && haveMcq);
    if ((wantMcq && !haveMcq) || (!wantMcq && version >= 0x400 && !(cap & reg::CapLegacy)))
        return failStart(Status::Unsupported);
    mode_ = wantMcq ? Mode::Mcq : Mode::Legacy;
    tags_ = (cap & (wantMcq ? 0xff : 0x1f)) + 1;
    if (tags_ > MaxTags) tags_ = MaxTags;
    if (tags_ < 2) return failStart(Status::Unsupported);

    write(reg::InterruptStatus, UINT32_MAX);
    hardwareOwnsDma_ = true;
    write(reg::HostEnable, 1);
    platform_.delayUs(platform_.context, 1000);
    if (!waitRegister(reg::HostEnable, 1, 1)) return failStart(Status::Timeout);
    if (cap & (1U << 23)) write(reg::AutoHibernate, 0);
    uint32_t result = 0;
    Status link = uic(reg::DmeLinkStartup, 0, result);
    if (link != Status::Ok) return failStart(link);
    const uint32_t required = reg::DevicePresent | reg::TaskReady | (wantMcq ? 0 : reg::TransferReady);
    if (!waitRegister(reg::HostStatus, required, required)) return failStart(Status::Timeout);

    const Status configured = configureQueues();
    if (configured != Status::Ok) return failStart(configured);
    const Status initialized = initializeDevice();
    if (initialized != Status::Ok) return failStart(initialized);
    const uint32_t events = wantMcq ? reg::McqEvent : reg::TransferComplete;
    if (config_.interrupts) write(reg::InterruptEnable, events | ErrorEvents);
    state_ = State::Ready;
    return Status::Ok;
}

Status Controller::configureQueues() {
    if (!allocate(commands_, MaxTags * sizeof(CommandDescriptor), 128) ||
        !allocate(tasks_, TaskListBytes, ListAlignment)) return Status::NoMemory;
    wire::clear(tasks_.cpu, TaskListBytes);
    bases(reg::Host.base + reg::TaskBase, tasks_.iova);
    uint32_t mem = read(reg::MemConfig) & ~(reg::McqSelect | reg::EsiEnable);
    if (mode_ == Mode::Legacy) {
        if (!allocate(legacy_, MaxTags * sizeof(TransferDescriptor), ListAlignment))
            return Status::NoMemory;
        wire::clear(legacy_.cpu, MaxTags * sizeof(TransferDescriptor));
        queues_ = 1;
        write(reg::MemConfig, mem);
        write(reg::TransferInterruptAggregation, 0);
        bases(reg::Host.base + reg::TransferBase, legacy_.iova);
        dmaBarrier();
        write(reg::TaskRun, 1);
        write(reg::TransferRun, 1);
        return Status::Ok;
    }

    const uint32_t cap = read(reg::McqCap);
    const uint64_t config = reg::Host.base + reg::McqCapConfigOffset(cap);
    if (config != reg::McqConfigBase || config_.queues > reg::McqCapQueueCount(cap))
        return Status::Unsupported;
    queues_ = config_.queues;
    const uint32_t ringBytes = config_.depth * sizeof(TransferDescriptor);
    write(reg::McqConfig, (read(reg::McqConfig) & ~reg::McqMacMask) | ((tags_ - 1) << 8));
    for (unsigned i = 0; i < queues_; ++i) {
        auto &ring = rings_[i];
        if (!allocate(ring.sq, ringBytes, ListAlignment) ||
            !allocate(ring.cq, ringBytes, ListAlignment)) return Status::NoMemory;
        wire::clear(ring.sq.cpu, ringBytes);
        wire::clear(ring.cq.cpu, ringBytes);
        ring.head = ring.tail = 0;
        const uint64_t cfg = config + i * reg::McqConfigStride;
        const uint64_t db = reg::McqDoorbells.base + i * reg::McqRuntimeStride;
        auto program = [&](unsigned offset, uint32_t value) {
            platform_.write32(platform_.context, cfg + offset, value);
        };
        bases(cfg + reg::SqBase, ring.sq.iova);
        bases(cfg + reg::CqBase, ring.cq.iova);
        const uint32_t offset = uint32_t(db - reg::Host.base);
        program(reg::SqDao, offset + reg::SqDb);
        program(reg::SqIsao, offset + reg::SqIrq);
        program(reg::CqDao, offset + reg::CqDb);
        program(reg::CqIsao, offset + reg::CqIrq);
        platform_.write32(platform_.context, db + reg::CqIrq + reg::CqStatus, reg::CqTailPushed);
        platform_.write32(platform_.context, db + reg::CqIrq + reg::CqEnable, config_.interrupts);
        dmaBarrier();
        program(reg::CqAttr, reg::QueueEnable | (ringBytes / 4 - 1));
        program(reg::SqAttr, reg::QueueEnable | (i << 16) | (ringBytes / 4 - 1));
    }
    write(reg::TaskRun, 1);
    write(reg::MemConfig, mem | reg::McqSelect);
    return Status::Ok;
}

Status Controller::uic(uint8_t opcode, uint32_t arg1, uint32_t &value) {
    // Let the transfer service see pending link errors before issuing another UIC command.
    if (read(reg::InterruptStatus) & ErrorEvents) return Status::Transport;
    if (!waitRegister(reg::HostStatus, reg::UicReady, reg::UicReady)) return Status::Timeout;
    write(reg::InterruptStatus, reg::UicComplete | reg::UicLinkStartup);
    write(reg::UicArg1, arg1);
    write(reg::UicArg2, 0);
    write(reg::UicArg3, value);
    write(reg::UicCommand, opcode);
    if (!waitRegister(reg::InterruptStatus, reg::UicComplete, reg::UicComplete)) return Status::Timeout;
    const uint32_t status = read(reg::InterruptStatus);
    write(reg::InterruptStatus, status & (reg::UicComplete | reg::UicLinkStartup));
    if (status & ErrorEvents) return Status::Transport;
    if (read(reg::UicArg2) & 0xff) return Status::Device;
    value = read(reg::UicArg3);
    return Status::Ok;
}

Status Controller::getAttribute(uint16_t attribute, uint16_t selector, uint32_t &value, bool peer) {
    value = 0;
    if (!validPlatform()) return Status::Invalid;
    Guard guard(platform_);
    if (state_ != State::Ready) return Status::NotReady;
    const Status status = uic(peer ? reg::DmePeerGet : reg::DmeGet,
                              uint32_t(attribute) << 16 | selector, value);
    if (status == Status::Timeout || status == Status::Transport) {
        state_ = State::Faulted;
        recoverLocked();
    }
    return status;
}

Status Controller::initializeDevice() {
    Command cmd{};
    Reply reply{};
    Status status = executeLocked(cmd, nullptr, &reply, config_.controlTimeoutUs, true);
    if (status != Status::Ok) return status;

    cmd.upiu[0] = wire::Query;
    cmd.upiu[5] = 0x81; // standard write request
    cmd.upiu[12] = wire::SetFlag;
    cmd.upiu[13] = wire::DeviceInit;
    const uint64_t started = platform_.nowUs(platform_.context);
    for (uint32_t polls = config_.controlTimeoutUs / 1000 + 1; polls; --polls) {
        status = executeLocked(cmd, nullptr, &reply, config_.controlTimeoutUs, true);
        if (status != Status::Ok) return status;
        if (reply.upiu[6] || !wire::equal(reply.upiu + 12, cmd.upiu + 12, 4))
            return Status::Protocol;
        if (cmd.upiu[12] == wire::ReadFlag && !(reply.upiu[23] & 1)) return Status::Ok;
        if (platform_.nowUs(platform_.context) - started >= config_.controlTimeoutUs) break;
        cmd.upiu[5] = 1; // standard read request
        cmd.upiu[12] = wire::ReadFlag;
        platform_.delayUs(platform_.context, 1000);
    }
    return Status::Timeout;
}

CommandDescriptor &Controller::descriptor(unsigned tag) {
    return static_cast<CommandDescriptor *>(commands_.cpu)[tag];
}

uint64_t Controller::descriptorIova(unsigned tag) const {
    return commands_.iova + tag * sizeof(CommandDescriptor);
}

Status Controller::submitLocked(const Command &cmd, Ticket &ticket, bool management) {
    ticket = {};
    if (state_ != State::Ready && !(management && state_ == State::Starting)) return Status::NotReady;
    const bool data = cmd.direction == Direction::In || cmd.direction == Direction::Out;
    if (cmd.queue >= queues_ || cmd.bytes > MaxTransfer || (cmd.bytes & 3) ||
        (cmd.bytes ? !data : cmd.direction != Direction::None) ||
        (cmd.direction == Direction::Out ? !cmd.out : cmd.out != nullptr) ||
        (cmd.upiu[0] != wire::Command && (data || (cmd.upiu[0] != wire::Query && cmd.upiu[0] != wire::NopOut))) ||
        generation_ == UINT64_MAX)
        return Status::Invalid;
    unsigned tag = management ? 0 : 1;
    const unsigned limit = management ? 1 : tags_;
    while (tag < limit && slots_[tag].occupied) ++tag;
    if (tag == limit) return Status::Busy;

    auto &ring = rings_[cmd.queue];
    const uint64_t db = reg::McqDoorbells.base + cmd.queue * reg::McqRuntimeStride;
    if (mode_ == Mode::Mcq) {
        const uint32_t head = platform_.read32(platform_.context, db + reg::SqHead);
        if (!ringPointer(head, config_.depth)) {
            state_ = State::Faulted;
            return Status::Protocol;
        }
        if (ring.active >= unsigned(config_.depth - 1) || nextEntry(ring.tail, config_.depth) == head)
            return Status::Busy;
    }

    auto &slot = slots_[tag];
    auto &ucd = descriptor(tag);
    wire::clear(&ucd, sizeof(ucd));
    wire::copy(ucd.request, cmd.upiu, sizeof(cmd.upiu));
    ucd.request[3] = uint8_t(tag);
    uint16_t prds = 0;
    if (cmd.bytes) {
        if (!allocate(slot.data, cmd.bytes, PageBytes)) return Status::NoMemory;
        const Segment segment{slot.data.iova, cmd.bytes};
        const auto status = buildPrdt(&segment, 1, cmd.bytes, address64_, ucd.prdt, MaxPrds, prds);
        if (status != Status::Ok) {
            release(slot.data, cmd.bytes);
            return status;
        }
        if (cmd.direction == Direction::Out) wire::copy(slot.data.cpu, cmd.out, cmd.bytes);
    }
    const uint32_t direction = uint32_t(cmd.direction) << 25;
    const TransferDescriptor utrd{(1U << 28) | (1U << 24) | direction, 0, InvalidOcs, 0,
                                  descriptorIova(tag), ResponseBytes / 4, RequestBytes / 4, prds,
                                  offsetof(CommandDescriptor, prdt) / 4};
    slot.generation = ++generation_;
    slot.bytes = cmd.bytes;
    slot.direction = cmd.direction;
    slot.result = Status::Busy;
    slot.queue = cmd.queue;
    slot.ocs = InvalidOcs;
    slot.haveReply = false;
    slot.occupied = slot.active = slot.ownedByDevice = true;
    ticket = {slot.generation, uint8_t(tag)};

    if (mode_ == Mode::Legacy) {
        static_cast<TransferDescriptor *>(legacy_.cpu)[tag] = utrd;
        dmaBarrier();
        write(reg::TransferDoorbell, 1U << tag);
    } else {
        static_cast<TransferDescriptor *>(ring.sq.cpu)[ring.tail / sizeof(utrd)] = utrd;
        ring.tail = nextEntry(ring.tail, config_.depth);
        ++ring.active;
        dmaBarrier();
        platform_.write32(platform_.context, db + reg::SqTail, ring.tail);
    }
    return Status::Ok;
}

void Controller::complete(unsigned tag, uint8_t ocs) {
    auto &slot = slots_[tag];
    const auto &ucd = descriptor(tag);
    slot.ocs = ocs & 0x0f;
    slot.active = slot.ownedByDevice = false;
    if (mode_ == Mode::Mcq) --rings_[slot.queue].active;
    if (slot.ocs) {
        slot.result = slot.ocs == 6 ? Status::Aborted : Status::Transport;
        if (slot.ocs == 5 || slot.ocs == 7 || slot.ocs == 8 || slot.ocs == InvalidOcs)
            state_ = State::Faulted;
        return;
    }
    uint8_t expected = wire::NopIn;
    if (ucd.request[0] == wire::Command) expected = wire::Response;
    if (ucd.request[0] == wire::Query) expected = wire::QueryResponse;
    if (ucd.response[0] != expected || ucd.response[2] != ucd.request[2] || ucd.response[3] != tag) {
        slot.result = Status::Protocol;
        state_ = State::Faulted;
        return;
    }
    slot.haveReply = true;
    slot.result = Status::Ok;
    if (expected == wire::Response) {
        if (ucd.response[6] || ucd.response[7]) slot.result = Status::Device;
        else if ((ucd.response[1] & 0x60) || wire::be32(ucd.response + 12)) slot.result = Status::Protocol;
    }
}

Status Controller::serviceMcq() {
    for (unsigned i = 0; i < queues_; ++i) {
        auto &ring = rings_[i];
        const uint64_t db = reg::McqDoorbells.base + i * reg::McqRuntimeStride;
        const uint32_t irq = platform_.read32(platform_.context, db + reg::CqIrq + reg::CqStatus);
        if (irq & reg::CqTailPushed)
            platform_.write32(platform_.context, db + reg::CqIrq + reg::CqStatus, reg::CqTailPushed);
        const uint32_t tail = platform_.read32(platform_.context, db + reg::CqDb + reg::CqTail);
        if (!ringPointer(tail, config_.depth)) return Status::Protocol;
        if (ring.head == tail) continue;
        dmaBarrier();
        while (ring.head != tail) {
            auto &entry = static_cast<CompletionEntry *>(ring.cq.cpu)[ring.head / sizeof(CompletionEntry)];
            const uint64_t address = entry.commandIovaAndQueue & ~UINT64_C(0x7f);
            if ((entry.commandIovaAndQueue & 0x7f) != i || address < commands_.iova)
                return Status::Protocol;
            const uint64_t offset = address - commands_.iova;
            if (offset % sizeof(CommandDescriptor) || offset / sizeof(CommandDescriptor) >= tags_)
                return Status::Protocol;
            const unsigned tag = unsigned(offset / sizeof(CommandDescriptor));
            if (!slots_[tag].active || slots_[tag].queue != i) return Status::Protocol;
            complete(tag, uint8_t(entry.status));
            entry.commandIovaAndQueue = 0;
            ring.head = nextEntry(ring.head, config_.depth);
        }
        dmaBarrier();
        platform_.write32(platform_.context, db + reg::CqDb + reg::CqHead, ring.head);
    }
    return Status::Ok;
}

Status Controller::serviceLocked() {
    if (state_ == State::Faulted || state_ == State::Quarantined) return Status::Transport;
    if (state_ != State::Ready && state_ != State::Starting) return Status::NotReady;
    constexpr uint32_t handled = ErrorEvents | reg::TransferComplete | reg::McqEvent | reg::McqAggregationEvent;
    const uint32_t irq = read(reg::InterruptStatus) & handled;
    if (irq) write(reg::InterruptStatus, irq);
    if (irq & ErrorEvents) {
        state_ = State::Faulted;
        return Status::Transport;
    }
    if (mode_ == Mode::Mcq) {
        const Status status = serviceMcq();
        if (status != Status::Ok) {
            state_ = State::Faulted;
            return status;
        }
    } else {
        const uint32_t doorbell = read(reg::TransferDoorbell);
        dmaBarrier();
        for (unsigned tag = 0; tag < tags_; ++tag) {
            if (slots_[tag].active && !(doorbell & (1U << tag)))
                complete(tag, uint8_t(static_cast<TransferDescriptor *>(legacy_.cpu)[tag].ocs));
        }
    }
    return state_ == State::Faulted ? Status::Transport : Status::Ok;
}

Status Controller::reapLocked(Ticket ticket, void *in, Reply *reply) {
    if (ticket.tag >= MaxTags || !ticket.generation) return Status::Invalid;
    auto &slot = slots_[ticket.tag];
    if (!slot.occupied || slot.generation != ticket.generation) return Status::Invalid;
    if (slot.active) return Status::Busy;
    if (slot.result == Status::Ok && slot.direction == Direction::In) {
        if (!in) return Status::Invalid;
        wire::copy(in, slot.data.cpu, slot.bytes);
    }
    if (reply) {
        if (slot.haveReply) wire::copy(reply->upiu, descriptor(ticket.tag).response, ResponseBytes);
        else wire::clear(reply->upiu, ResponseBytes);
        reply->ocs = slot.ocs;
    }
    const Status status = slot.result;
    if (!slot.ownedByDevice) release(slot.data, slot.bytes);
    slot.occupied = false;
    return status;
}

Status Controller::submit(const Command &cmd, Ticket &ticket) {
    ticket = {};
    if (!validPlatform()) return Status::Invalid;
    Guard guard(platform_);
    const Status service = serviceLocked();
    if (service != Status::Ok) return service;
    return submitLocked(cmd, ticket, false);
}

Status Controller::reap(Ticket ticket, void *in, Reply *reply) {
    if (!validPlatform()) return Status::Invalid;
    Guard guard(platform_);
    serviceLocked();
    return reapLocked(ticket, in, reply);
}

Status Controller::wait(Ticket ticket, void *in, Reply *reply, uint32_t timeoutUs) {
    if (!validPlatform()) return Status::Invalid;
    Guard guard(platform_);
    return waitLocked(ticket, in, reply, timeoutUs ? timeoutUs : config_.commandTimeoutUs, false);
}

Status Controller::serviceInterrupt() {
    if (!validPlatform()) return Status::Invalid;
    Guard guard(platform_);
    return serviceLocked();
}

Status Controller::executeLocked(const Command &cmd, void *in, Reply *reply, uint32_t timeoutUs, bool management) {
    if (cmd.direction == Direction::In && !in) return Status::Invalid;
    if (reply) *reply = {};
    Status status = serviceLocked();
    if (status != Status::Ok) {
        if (!management && state_ == State::Faulted) recoverLocked();
        return status;
    }
    Ticket ticket;
    status = submitLocked(cmd, ticket, management);
    if (status != Status::Ok) {
        if (!management && state_ == State::Faulted) recoverLocked();
        return status;
    }
    return waitLocked(ticket, in, reply, timeoutUs, management);
}

Status Controller::waitLocked(Ticket ticket, void *in, Reply *reply, uint32_t timeoutUs, bool management) {
    if (ticket.tag >= MaxTags || !ticket.generation) return Status::Invalid;
    const auto &slot = slots_[ticket.tag];
    if (!slot.occupied || slot.generation != ticket.generation ||
        (slot.direction == Direction::In && !in && (slot.active || slot.result == Status::Ok)))
        return Status::Invalid;
    const uint64_t started = platform_.nowUs(platform_.context);
    for (uint32_t polls = timeoutUs / PollDelayUs + 1; polls; --polls) {
        const Status service = serviceLocked();
        const Status status = reapLocked(ticket, in, reply);
        if (service != Status::Ok && (state_ == State::Faulted || state_ == State::Starting)) {
            if (!management) {
                recoverLocked();
                if (status == Status::Busy) reapLocked(ticket, in, reply);
            }
            return status == Status::Busy || status == Status::Ok ? service : status;
        }
        if (status != Status::Busy) return status;
        if (platform_.nowUs(platform_.context) - started >= timeoutUs) break;
        platform_.delayUs(platform_.context, PollDelayUs);
    }
    if (management) return Status::Timeout;
    recoverLocked(ticket.tag);
    return reapLocked(ticket, in, reply);
}

Status Controller::execute(const Command &cmd, void *in, Reply *reply, uint32_t timeoutUs) {
    const Exchange exchange{cmd, in, reply};
    return executeBatch(&exchange, 1, timeoutUs);
}

Status Controller::executeBatch(const Exchange *exchanges, unsigned count, uint32_t timeoutUs) {
    if (!validPlatform() || !exchanges || !count) return Status::Invalid;
    Guard guard(platform_);
    for (unsigned i = 0; i < count; ++i) {
        const auto &exchange = exchanges[i];
        const Status status = executeLocked(exchange.command, exchange.in, exchange.reply,
                                            timeoutUs ? timeoutUs : config_.commandTimeoutUs);
        if (status != Status::Ok) return status;
    }
    return Status::Ok;
}

} // namespace dodge::ufs
