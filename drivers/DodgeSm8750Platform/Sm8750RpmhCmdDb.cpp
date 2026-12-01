#include "Sm8750RpmhCmdDb.h"
#include "Sm8750BoardMap.h"

namespace dodge::sm8750 {

Status CmdDb::lookup(const char *name, CmdDbSlave slave, CmdDbResource &out) const {
    constexpr unsigned dataStart = 144, entryBytes = 24;
    if (!data_ || bytes_ < dataStart || bytes_ > board::CmdDb.bytes || !name || !name[0] ||
        (slave != CmdDbSlave::arc && slave != CmdDbSlave::vrm && slave != CmdDbSlave::bcm)) {
        return Status::invalid;
    }
    uint8_t key[8]{};
    unsigned k = 0;
    for (; k < sizeof key && name[k]; ++k) key[k] = uint8_t(name[k]);
    if (name[k]) return Status::invalid;
    if (le32(data_ + 4) != 0x0c0330db || !le32(data_)) return Status::corrupt;

    CmdDbResource found{};
    for (unsigned slot = 0; slot < 8; ++slot) {
        const auto *header = data_ + 8 + slot * 16;
        const uint32_t id = le16(header);
        if (!id) break;
        const uint32_t table = dataStart + le16(header + 2);
        const uint32_t aux = dataStart + le16(header + 4);
        const uint32_t count = le16(header + 6);
        if (id > 7 || !fits(table, count * entryBytes, bytes_) || !fits(aux, 0, bytes_))
            return Status::corrupt;
        for (uint32_t i = 0; i < count; ++i) {
            const auto *entry = data_ + table + i * entryBytes;
            const uint32_t offset = aux + le16(entry + 22);
            const auto length = uint16_t(le16(entry + 20));
            if (!fits(offset, length, bytes_)) return Status::corrupt;
            bool match = true;
            for (unsigned j = 0; j < sizeof key; ++j) match &= entry[j] == key[j];
            if (!match) continue;
            const uint32_t address = le32(entry + 16);
            if (found.address || id != unsigned(slave) || address >> 16 != id || (address & 3))
                return Status::corrupt;
            found = {address, data_ + offset, length};
        }
    }
    if (!found.address) return Status::missing;
    out = found;
    return Status::ok;
}

namespace {
constexpr auto IrqEnable = board::RscTcsBase;
constexpr auto IrqStatus = IrqEnable + 4;
constexpr auto IrqClear = IrqEnable + 8;
constexpr uint32_t AmcEnable = 1u << 16, AmcTrigger = 1u << 24;
constexpr unsigned ActiveSlots = 3;
constexpr uint32_t CommandDone = 0x10100;

bool writeChecked(const Mmio &io, uint32_t reg, uint32_t value, unsigned polls) {
    io.put(reg, value);
    for (unsigned i = 0; i < polls; ++i) {
        if (io.get(reg) == value) return true;
        io.wait();
    }
    return false;
}

uint32_t bcmUnits(uint32_t kbps, uint16_t busWidth, unsigned width, uint32_t unit) {
    const uint64_t numerator = uint64_t(kbps) * 1000 * width;
    const uint64_t denominator = uint64_t(busWidth) * unit;
    const auto vote = (numerator + denominator - 1) / denominator;
    return vote > 0x3fff ? 0x3fff : uint32_t(vote);
}
}

Status Rpmh::completion(Layout l) {
    const auto slot = regs_.get(pending_.base + l.status);
    const auto irq = regs_.get(IrqStatus);
    if (slot == UINT32_MAX || irq == UINT32_MAX) return Status::again;
    bool complete = true;
    for (unsigned i = 0; i < pending_.commands; ++i) {
        const uint32_t status = regs_.get(pending_.base + l.msg + i * l.stride + 12);
        if (status == UINT32_MAX) {
            complete = false;
        } else if ((status & CommandDone) != CommandDone) {
            pending_.observedInFlight = true;
            complete = false;
        }
    }
    if (slot != 1) {
        pending_.observedInFlight = true;
        return Status::again;
    }
    // Masked TCSs can finish without asserting IRQ_STATUS. In that case
    // require evidence of a fresh transaction in the slot or command status.
    if (irq & pending_.mask) return complete ? Status::ok : Status::ioError;
    return complete && pending_.observedInFlight ? Status::ok : Status::again;
}

Status Rpmh::cleanup(Layout l, unsigned polls) {
    const auto base = pending_.base;
    const auto mask = pending_.mask;
    // Commands can be retired only after completion, or before the trigger.
    pending_.commands = 0;
    if (!writeChecked(regs_, base + l.control, AmcEnable, polls) ||
        !writeChecked(regs_, base + l.control, 0, polls) ||
        !writeChecked(regs_, base + l.enable, 0, polls) ||
        !writeChecked(regs_, base + l.wait, 0, polls)) return Status::ioError;
    for (unsigned i = 0; i < pending_.programmed; ++i)
        for (unsigned word = 0; word < 3; ++word)
            if (!writeChecked(regs_, base + l.msg + i * l.stride + 4 * word,
                              pending_.saved[i][word], polls)) return Status::ioError;
    regs_.put(IrqClear, mask);
    const uint32_t irq = (regs_.get(IrqEnable) & ~mask) | (pending_.irqEnabled ? mask : 0);
    if (!writeChecked(regs_, IrqEnable, irq, polls) || (regs_.get(IrqStatus) & mask)) return Status::ioError;
    pending_ = {};
    return Status::ok;
}

Status Rpmh::transfer(const Command *commands, unsigned count, unsigned polls, uint32_t *response) {
    if (!count || count > 2 || !polls || polls > MaxPolls || !regs_.delay || !regs_.has(0xc) ||
        !regs_.has(IrqEnable, 12)) return Status::invalid;
    const unsigned version = (regs_.get(0) >> 16) & 0xff;
    const uint32_t config = regs_.get(0xc);
    const unsigned slots = (config >> (6 * board::RscDriver)) & 0x3f;
    const unsigned maxCommands = config >> 27;
    if ((version != 2 && version != 3) || slots < ActiveSlots || maxCommands < count ||
        maxCommands > 16) return Status::unsupported;
    const Layout l = version == 2 ? Layout{0x10, 0x14, 0x18, 0x1c, 0x30, 20}
                                  : Layout{0x20, 0x24, 0x28, 0x2c, 0x34, 24};
    const uint32_t lastBase = board::RscTcsBase + (ActiveSlots - 1) * board::RscTcsStride;
    if (!regs_.has(lastBase + l.msg, (maxCommands - 1) * l.stride + 20)) return Status::invalid;
    if (pending_.mask) {
        if (pending_.commands && completion(l) == Status::again) return Status::busy;
        const auto result = cleanup(l, polls);
        if (result != Status::ok) return result;
    }

    for (unsigned slot = 0; slot < ActiveSlots; ++slot) {
        const uint32_t mask = 1u << slot;
        const uint32_t base = board::RscTcsBase + slot * board::RscTcsStride;
        if ((regs_.get(IrqStatus) & mask) || regs_.get(base + l.status) != 1 ||
            regs_.get(base + l.control) || regs_.get(base + l.enable) || regs_.get(base + l.wait)) continue;
        const uint32_t irq = regs_.get(IrqEnable);
        pending_ = {};
        pending_.mask = mask;
        pending_.base = base;
        pending_.irqEnabled = (irq & mask) != 0;
        bool programmed = writeChecked(regs_, IrqEnable, irq & ~mask, polls);
        for (unsigned i = 0; programmed && i < count; ++i) {
            const auto at = base + l.msg + i * l.stride;
            for (unsigned word = 0; word < 3; ++word)
                pending_.saved[i][word] = regs_.get(at + 4 * word);
            ++pending_.programmed;
            programmed = writeChecked(regs_, at, response ? 0x108 : 0x10108, polls) &&
                         writeChecked(regs_, at + 4, commands[i].address, polls) &&
                         (response || writeChecked(regs_, at + 8, commands[i].data, polls));
        }
        const uint32_t active = (1u << count) - 1;
        if (!programmed || !writeChecked(regs_, base + l.wait, active, polls) ||
            !writeChecked(regs_, base + l.enable, active, polls) ||
            !writeChecked(regs_, base + l.control, AmcEnable, polls)) {
            (void)cleanup(l, polls);
            return Status::ioError;
        }
        pending_.commands = count;
        (void)completion(l);
        deviceBarrier();
        regs_.put(base + l.control, AmcEnable | AmcTrigger);
        deviceBarrier();
        for (unsigned i = 0; i < polls; ++i) {
            const auto finished = completion(l);
            if (finished != Status::again) {
                const uint32_t reply = response && finished == Status::ok ? regs_.get(base + l.msg + 16) : 0;
                const auto result = cleanup(l, polls);
                if (result != Status::ok) return result;
                if (finished == Status::ok && response) *response = reply;
                return finished;
            }
            regs_.wait();
        }
        return Status::timeout;
    }
    return Status::busy;
}

Status Rpmh::voteRail(const char *name, unsigned mv, bool enable, unsigned polls) {
    CmdDbResource resource;
    auto result = db_.lookup(name, CmdDbSlave::vrm, resource);
    if (result != Status::ok) return result;
    if (resource.address & 15) return Status::corrupt;
    if (enable && (!mv || mv > 0x1fff)) return Status::invalid;
    // Compare addresses to cover alternate CMD-DB names for the same rail.
    CmdDbResource s7i;
    result = db_.lookup("smpi7", CmdDbSlave::vrm, s7i);
    if (result != Status::ok) return result;
    if (s7i.address & 15) return Status::corrupt;

    Hold hold(lock_);
    if (!hold) return Status::busy;
    if (resource.address == s7i.address) {
        if (!enable || mv < board::UfsS7iBootMv || mv < s7iFloor_ || mv > board::UfsS7iMaximumMv)
            return Status::denied;
        const Command read{resource.address, 0};
        uint32_t live;
        result = transfer(&read, 1, polls, &live);
        if (result != Status::ok) return result;
        if (mv < live) return Status::denied;
        // A timed-out raise may still take effect. Keep its floor for later calls.
        s7iFloor_ = mv;
    }
    const Command voltageAndEnable[] = {{resource.address, mv}, {resource.address + 4, unsigned(enable)}};
    return enable ? transfer(voltageAndEnable, 2, polls) : transfer(voltageAndEnable + 1, 1, polls);
}

Status Rpmh::voteBandwidth(const char *name, uint32_t average, uint32_t peak,
                           uint16_t busWidth, unsigned polls) {
    if (!busWidth) return Status::invalid;
    CmdDbResource resource;
    const auto result = db_.lookup(name, CmdDbSlave::bcm, resource);
    if (result != Status::ok) return result;
    if (resource.auxBytes < 8) return Status::corrupt;
    const auto unit = le32(resource.aux);
    const auto width = le16(resource.aux + 4);
    if (!unit || !width) return Status::corrupt;
    const uint32_t x = bcmUnits(average, busWidth, width, unit);
    const uint32_t y = bcmUnits(peak, busWidth, width, unit);
    const Command command{resource.address, (1u << 30) | ((x || y) ? 1u << 29 : 0) | (x << 14) | y};
    Hold hold(lock_);
    return hold ? transfer(&command, 1, polls) : Status::busy;
}

} // namespace dodge::sm8750
