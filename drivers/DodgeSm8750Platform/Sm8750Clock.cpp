#include "Sm8750Clock.h"
#include "Sm8750BoardMap.h"

namespace dodge::sm8750 {

static bool sameBranch(Branch a, Branch b) {
    return a.cbcrOffset == b.cbcrOffset && a.hwControlBit == b.hwControlBit && a.halt == b.halt;
}

bool ClockController::valid(Branch b) const {
    if ((b.bank != ClockBank::gcc && b.bank != ClockBank::tcsr) ||
        (b.halt != ClockHalt::direct && b.halt != ClockHalt::sharedVote &&
         b.halt != ClockHalt::enableReadback)) return false;
    const auto size = b.bank == ClockBank::gcc ? board::Gcc.bytes : board::Tcsr.bytes;
    return b.voteBit && !(b.voteBit & (b.voteBit - 1)) && !(b.voteBit & ClockOff) &&
           !(b.hwControlBit & (b.hwControlBit - 1)) && !(b.hwControlBit & ClockOff) &&
           (b.voteOffset != b.cbcrOffset || !(b.voteBit & b.hwControlBit)) &&
           fits(b.voteOffset, 4, size) && fits(b.cbcrOffset, 4, size) &&
           io(b.bank).has(b.voteOffset) && io(b.bank).has(b.cbcrOffset) && io(b.bank).delay;
}

ClockController::Vote *ClockController::find(Branch b, Vote *&free) {
    free = nullptr;
    for (auto &v : votes_) {
        if (!v.references) {
            if (!free) free = &v;
        } else if (v.branch.bank == b.bank && v.branch.voteOffset == b.voteOffset &&
                   v.branch.voteBit == b.voteBit) {
            return &v;
        }
    }
    return nullptr;
}

Status ClockController::wait(Branch b, bool enabled, unsigned polls) const {
    const auto &regs = io(b.bank);
    for (unsigned i = 0; i < polls; ++i) {
        const uint32_t reg = regs.get(b.cbcrOffset);
        const uint32_t vote = b.voteOffset == b.cbcrOffset ? reg : regs.get(b.voteOffset);
        const bool voted = (vote & b.voteBit) != 0;
        const bool running = !(reg & ClockOff) || ((reg >> 28) & 7u) == 2;
        const bool autonomous = (reg & b.hwControlBit) || b.halt == ClockHalt::enableReadback;
        if (voted == enabled &&
            (autonomous || (enabled ? running : (reg & ClockOff) != 0) ||
             (!enabled && b.halt == ClockHalt::sharedVote))) return Status::ok;
        regs.wait();
    }
    return Status::timeout;
}

Status ClockController::enable(Branch b, unsigned polls) {
    if (!valid(b) || !polls || polls > MaxPolls) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    Vote *free;
    if (auto *v = find(b, free)) {
        if (!sameBranch(v->branch, b)) return Status::conflict;
        if (v->references == UINT32_MAX) return Status::noSpace;
        auto result = wait(b, true, polls);
        if (result == Status::ok) ++v->references;
        return result;
    }
    if (!free) return Status::noSpace;
    const auto &regs = io(b.bank);
    const bool inherited = (regs.get(b.voteOffset) & b.voteBit) != 0;
    if (!inherited) regs.update(b.voteOffset, b.voteBit, b.voteBit);
    const auto result = wait(b, true, polls);
    if (result == Status::ok) *free = {b, 1, inherited};
    else if (!inherited) regs.update(b.voteOffset, b.voteBit, 0);
    return result;
}

Status ClockController::disable(Branch b, unsigned polls) {
    if (!valid(b) || !polls || polls > MaxPolls) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    Vote *free;
    auto *v = find(b, free);
    if (!v) return Status::missing;
    if (!sameBranch(v->branch, b)) return Status::conflict;
    if (v->references > 1 || v->inherited) {
        --v->references;
        return Status::ok;
    }
    const auto &regs = io(b.bank);
    regs.update(b.voteOffset, b.voteBit, 0);
    const auto result = wait(b, false, polls);
    if (result == Status::ok) v->references = 0;
    else regs.update(b.voteOffset, b.voteBit, b.voteBit);
    return result;
}

Status ClockController::status(Branch b, ClockStatus &out) {
    if (!valid(b)) return Status::invalid;
    Hold hold(lock_);
    if (!hold) return Status::busy;
    Vote *free;
    auto *v = find(b, free);
    if (v && !sameBranch(v->branch, b)) return Status::conflict;
    const auto &regs = io(b.bank);
    const uint32_t reg = regs.get(b.cbcrOffset);
    const uint32_t vote = b.voteOffset == b.cbcrOffset ? reg : regs.get(b.voteOffset);
    const bool enabled = (vote & b.voteBit) != 0;
    const bool off = b.halt == ClockHalt::enableReadback ? !enabled : (reg & ClockOff) != 0;
    out = {v ? v->references : 0, enabled, off, (reg & b.hwControlBit) != 0};
    return Status::ok;
}

} // namespace dodge::sm8750
