// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgePowerTypes.h"

struct armcpu_sleep_board;

namespace dodge::power {

inline constexpr uint32_t PsciCpuOff = 0x84000002, PsciAffinityInfo = 0xc4000004;
inline constexpr uint32_t PsciFeatures = 0x8400000a, PsciSystemSuspend = 0xc400000e;
inline constexpr uint64_t BootMpidr = 0;
inline constexpr uint32_t NoWake = UINT32_MAX;

enum class SleepPhase : uint8_t { Awake, Prepared, Suspended, RestorePending };
enum class WakeStatus : uint8_t { Pending, Ignore, Fault };
struct UfsRetention { bool linkQuiescent, s7iOn, vccqOn; uint32_t s7iMicrovolts; };
struct SleepIO {
    void *context;
    bool (*readGic)(void *, uint32_t offset, uint32_t &);
    bool (*writeGic)(void *, uint32_t offset, uint32_t);
    void (*delayUs)(void *, uint32_t);
    bool (*maskedBootCore)(void *);
    uint64_t (*currentMpidr)(void *);
    int64_t (*psci)(void *, uint32_t fn, uint64_t, uint64_t, uint64_t);
    // Lease excludes new UFS requests and retains S7I and its VCCQ consumer.
    // The lease must stay held through all reverse transitions. Reads must
    // use physical rail status, not the vote shadow. A failed lease acquisition
    // must leave ownership unchanged.
    Result (*ufsLease)(void *, bool acquire);
    Result (*ufsStatus)(void *, UfsRetention &);
    // The reverse operations must be idempotent and restore partial changes.
    // Non-UFS RPMh votes must exclude S7I, UFS VCCQ and other live UFS rails.
    Result (*sharedRails)(void *, bool quiesce);
    Result (*wakeRouting)(void *, bool arm);
    Result (*timer)(void *, bool quiesce);
    WakeStatus (*wakeStatus)(void *, uint32_t intid);
};

class DodgePlatformSleep {
public:
    DodgePlatformSleep(SleepIO io, const uint32_t *wakeSpis, size_t count);
    DodgePlatformSleep(const DodgePlatformSleep &) = delete;
    DodgePlatformSleep &operator=(const DodgePlatformSleep &) = delete;

    // Managed PSCI mode. Entry and restore run on the boot core with IRQ/FIQ
    // masked. The platform's warm-entry trampoline calls restore() after
    // restoring its CPU/GIC context and before returning to normal XNU work.
    Result prepare();
    Result suspend(uint64_t resumePhysical, uint64_t contextId);
    Result restore();
    Result offlineNonBootCore();
    bool shouldWake(uint32_t intid);
    SleepPhase phase() const { return phase_; }
    Result lastResult() const { return last_; }

    // ArmCpu's legacy WFI mode owns timer, GIC and CPU_OFF. It has a void
    // prepare hook, so the board must reserve an enabled, software-pendable
    // SPI exclusively for aborts. Register once on the masked boot core.
    Result installArmCpu(uint32_t abortSpi, int (*registerBoard)(const armcpu_sleep_board *));
    Result installArmCpu(uint32_t abortSpi);

private:
    static constexpr size_t MaxWake = 8;
    static void armPrepare();
    static int armShouldWake(uint32_t);
    static void armRestore();
    Result prepareBoard(bool managed);
    Result verifyUfs();
    Result prepareGic();
    Result restoreGic();
    Result waitGic();
    Result reverse();
    Result fail(Result);
    bool valid() const;
    bool armed(uint32_t);
    bool pendAbort();
    bool clearAbort();

    SleepIO io_;
    uint32_t spis_[MaxWake + 1]{};
    size_t count_ = 0;
    uint32_t saved_[32]{};
    unsigned words_ = 0;
    uint32_t abortSpi_ = NoWake;
    SleepPhase phase_ = SleepPhase::Awake;
    Result last_ = Result::Ok;
    bool lease_ = false, retentionVerified_ = false, routing_ = false;
    bool rails_ = false, timer_ = false, gic_ = false;
    bool legacy_ = false, abort_ = false;
};

// Native SMC conduit for the captured SM8750 PSCI node. CPU_OFF saves and
// masks the local timer/interrupt interface and restores both if firmware errs.
#if defined(__aarch64__)
int64_t dodgePsciSmc(void *, uint32_t fn, uint64_t, uint64_t, uint64_t);
uint64_t dodgeCurrentMpidr(void *);
bool dodgeMaskedBootCore(void *);
#endif

} // namespace dodge::power
