#pragma once

#include "Sm8750Io.h"

namespace dodge::sm8750 {

enum class ClockBank : uint8_t { gcc, tcsr };
enum class ClockHalt : uint8_t { direct, sharedVote, enableReadback };

struct Branch {
    ClockBank bank;
    uint32_t voteOffset;
    uint32_t voteBit;
    uint32_t cbcrOffset;
    uint32_t hwControlBit;
    ClockHalt halt;
};

struct ClockStatus {
    uint32_t references;
    bool vote, clockOff, hardwareGated;
};

// Offsets are relative to the captured controller window. Use sharedVote
// for a voted branch whose running state can also be held by other masters.
// Use enableReadback for TCSR gates with a vote bit and no CLK_OFF indicator.
class ClockController {
public:
    static constexpr uint32_t ClockOff = 1u << 31;
    static constexpr uint32_t HardwareControl = 1u << 1;

    ClockController(Mmio gcc, Mmio tcsr) : gcc_(gcc), tcsr_(tcsr) {}
    Status enable(Branch branch, unsigned polls);
    Status disable(Branch branch, unsigned polls);
    Status status(Branch branch, ClockStatus &out);

private:
    struct Vote {
        Branch branch{};
        uint32_t references = 0;
        bool inherited = false;
    };

    bool valid(Branch branch) const;
    const Mmio &io(ClockBank bank) const { return bank == ClockBank::gcc ? gcc_ : tcsr_; }
    Vote *find(Branch branch, Vote *&free);
    Status wait(Branch branch, bool enabled, unsigned polls) const;

    Mmio gcc_, tcsr_;
    TryLock lock_;
    Vote votes_[64]{};
};

} // namespace dodge::sm8750
