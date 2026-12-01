// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgePlatformSleep.h"
#include "ArmCpuSleep.h"

#if defined(DODGE_POWER_XNU)
extern "C" int armcpu_sleep_register(const armcpu_sleep_board *) __attribute__((weak_import));
#endif

namespace dodge::power {
namespace {

static_assert(sizeof(armcpu_sleep_board) == ARMCPU_SLEEP_BOARD_SIZE);
static_assert(ARMCPU_SLEEP_SPI_WORDS == 32);
constexpr uint32_t GicControl = 0, GicType = 4, SetEnable = 0x100, ClearEnable = 0x180;
constexpr uint32_t SetPending = 0x200, ClearPending = 0x280;
constexpr uint64_t Secondaries[] = {0x100, 0x200, 0x300, 0x400, 0x500, 0x10000, 0x10100};
DodgePlatformSleep *registered = nullptr;
armcpu_sleep_board hooks{};

bool isSpi(uint32_t id) { return id >= 32 && id <= 1019; }

} // namespace

DodgePlatformSleep::DodgePlatformSleep(SleepIO io, const uint32_t *spis, size_t count) : io_(io)
{
    if (!spis || !count || count > MaxWake)
        return;
    for (size_t i = 0; i < count; ++i) {
        if (!isSpi(spis[i]))
            return;
        for (size_t j = 0; j < i; ++j)
            if (spis[i] == spis[j])
                return;
        spis_[i] = spis[i];
    }
    count_ = count;
}

bool DodgePlatformSleep::valid() const
{
    return count_ && io_.readGic && io_.writeGic && io_.delayUs &&
           io_.maskedBootCore && io_.ufsLease && io_.ufsStatus && io_.sharedRails &&
           io_.wakeRouting && io_.wakeStatus;
}

Result DodgePlatformSleep::verifyUfs()
{
    UfsRetention status{};
    auto result = io_.ufsStatus(io_.context, status);
    if (result != Result::Ok)
        return result;
    return status.linkQuiescent && status.s7iOn && status.vccqOn &&
           status.s7iMicrovolts >= 1224000 && status.s7iMicrovolts <= 1340000
        ? Result::Ok : Result::Unsafe;
}

Result DodgePlatformSleep::waitGic()
{
    for (unsigned i = 0; i < 100; ++i) {
        uint32_t control;
        if (!io_.readGic(io_.context, GicControl, control) || control == UINT32_MAX)
            return Result::Io;
        if (!(control & (1u << 31)))
            return Result::Ok;
        io_.delayUs(io_.context, 1);
    }
    return Result::Timeout;
}

Result DodgePlatformSleep::prepareGic()
{
    uint32_t type;
    if (!io_.readGic(io_.context, GicType, type) || type == UINT32_MAX)
        return Result::Io;
    words_ = (type & 31u) + 1;
    for (unsigned word = 1; word < words_; ++word)
        if (!io_.readGic(io_.context, SetEnable + 4 * word, saved_[word]))
            return Result::Io;
    uint32_t keep[ARMCPU_SLEEP_SPI_WORDS];
    armcpu_sleep_keep(saved_, spis_, static_cast<uint32_t>(count_), keep);
    if (!armcpu_sleep_armed(keep))
        return Result::Unsafe;
    gic_ = true;
    for (unsigned word = 1; word < words_; ++word)
        if ((saved_[word] & ~keep[word]) &&
            !io_.writeGic(io_.context, ClearEnable + 4 * word, saved_[word] & ~keep[word]))
            return Result::Io;
    auto result = waitGic();
    if (result != Result::Ok)
        return result;
    for (unsigned word = 1; word < words_; ++word) {
        uint32_t observed;
        if (!io_.readGic(io_.context, SetEnable + 4 * word, observed) || observed != keep[word])
            return Result::Unverified;
    }
    return Result::Ok;
}

Result DodgePlatformSleep::restoreGic()
{
    for (unsigned word = 1; word < words_; ++word) {
        uint32_t now;
        if (!io_.readGic(io_.context, SetEnable + 4 * word, now) ||
            ((now & ~saved_[word]) &&
             !io_.writeGic(io_.context, ClearEnable + 4 * word, now & ~saved_[word])) ||
            ((saved_[word] & ~now) &&
             !io_.writeGic(io_.context, SetEnable + 4 * word, saved_[word] & ~now)))
            return Result::Io;
    }
    auto result = waitGic();
    if (result != Result::Ok)
        return result;
    for (unsigned word = 1; word < words_; ++word) {
        uint32_t now;
        if (!io_.readGic(io_.context, SetEnable + 4 * word, now) || now != saved_[word])
            return Result::Unverified;
    }
    return Result::Ok;
}

Result DodgePlatformSleep::prepareBoard(bool managed)
{
    if (!valid() || (managed && (!io_.psci || !io_.timer)))
        return last_ = Result::Unsupported;
    if (phase_ != SleepPhase::Awake || !io_.maskedBootCore(io_.context))
        return last_ = Result::Busy;
    if (managed) {
        if (io_.psci(io_.context, PsciFeatures, PsciSystemSuspend, 0, 0) < 0)
            return last_ = Result::Unsupported;
        for (const uint64_t mpidr : Secondaries) {
            const auto affinity = io_.psci(io_.context, PsciAffinityInfo, mpidr, 0, 0);
            if (affinity != 1)
                return last_ = affinity < 0 ? Result::Fault : Result::Busy;
        }
    }
    auto result = io_.ufsLease(io_.context, true);
    if (result != Result::Ok)
        return last_ = result;
    lease_ = true;
    result = verifyUfs();
    if (result != Result::Ok)
        return fail(result);
    retentionVerified_ = true;
    routing_ = true;
    result = io_.wakeRouting(io_.context, true);
    if (result != Result::Ok)
        return fail(result);
    if (managed) {
        result = prepareGic();
        if (result != Result::Ok)
            return fail(result);
        timer_ = true;
        result = io_.timer(io_.context, true);
        if (result != Result::Ok)
            return fail(result);
    }
    rails_ = true;
    result = io_.sharedRails(io_.context, true);
    if (result == Result::Ok)
        result = verifyUfs();
    if (result != Result::Ok)
        return fail(result);
    phase_ = SleepPhase::Prepared;
    return last_ = Result::Ok;
}

Result DodgePlatformSleep::prepare()
{
    return legacy_ ? Result::Unsupported : prepareBoard(true);
}

Result DodgePlatformSleep::suspend(uint64_t entry, uint64_t context)
{
    if (legacy_ || !valid() || !io_.psci)
        return Result::Unsupported;
    if (!io_.maskedBootCore(io_.context) || phase_ != SleepPhase::Prepared)
        return Result::Busy;
    if (!entry || (entry & 3))
        return fail(Result::Invalid);
    const auto result = verifyUfs();
    if (result != Result::Ok)
        return fail(result);
    for (size_t i = 0; i < count_; ++i) {
        const uint32_t id = spis_[i];
        if (!(saved_[id / 32] & (1u << (id % 32))))
            continue;
        const auto status = io_.wakeStatus(io_.context, id);
        if (status != WakeStatus::Ignore)
            return fail(status == WakeStatus::Pending ? Result::Busy : Result::Fault);
    }
    phase_ = SleepPhase::Suspended;
    const int64_t rc = io_.psci(io_.context, PsciSystemSuspend, entry, context, 0);
    return fail(rc == 0 ? Result::Ok : rc == -3 ? Result::Busy : Result::Fault);
}

Result DodgePlatformSleep::reverse()
{
    if (rails_) {
        if (io_.sharedRails(io_.context, false) != Result::Ok)
            return Result::RestoreFailed;
        rails_ = false;
    }
    if (timer_) {
        if (io_.timer(io_.context, false) != Result::Ok)
            return Result::RestoreFailed;
        timer_ = false;
    }
    if (routing_) {
        if (io_.wakeRouting(io_.context, false) != Result::Ok)
            return Result::RestoreFailed;
        routing_ = false;
    }
    if (gic_) {
        if (restoreGic() != Result::Ok)
            return Result::RestoreFailed;
        gic_ = false;
    }
    if (lease_) {
        if ((retentionVerified_ && verifyUfs() != Result::Ok) ||
            io_.ufsLease(io_.context, false) != Result::Ok)
            return Result::RestoreFailed;
        lease_ = false;
        retentionVerified_ = false;
    }
    phase_ = SleepPhase::Awake;
    return Result::Ok;
}

Result DodgePlatformSleep::fail(Result cause)
{
    phase_ = SleepPhase::RestorePending;
    return last_ = reverse() == Result::Ok ? cause : Result::RestoreFailed;
}

Result DodgePlatformSleep::restore()
{
    if (phase_ == SleepPhase::Awake)
        return last_;
    if (!io_.maskedBootCore(io_.context))
        return Result::Busy;
    return fail(Result::Ok);
}

Result DodgePlatformSleep::offlineNonBootCore()
{
    if (!io_.psci || !io_.currentMpidr || legacy_)
        return Result::Unsupported;
    const uint64_t core = io_.currentMpidr(io_.context);
    for (const uint64_t mpidr : Secondaries) {
        if (core == mpidr) {
            // PSCI CPU_OFF never returns on success.
            const auto result = io_.psci(io_.context, PsciCpuOff, 0, 0, 0);
            return result == -3 ? Result::Busy : Result::Fault;
        }
    }
    return Result::Unsafe;
}

bool DodgePlatformSleep::shouldWake(uint32_t intid)
{
    if (legacy_ && intid == abortSpi_)
        return abort_;
    if (phase_ != SleepPhase::Prepared && phase_ != SleepPhase::Suspended)
        return false;
    for (size_t i = 0; i < count_; ++i) {
        if (spis_[i] == intid) {
            const auto result = io_.wakeStatus(io_.context, intid);
            if (result == WakeStatus::Fault)
                last_ = Result::Fault;
            return result != WakeStatus::Ignore;
        }
    }
    return false;
}

bool DodgePlatformSleep::armed(uint32_t spi)
{
    uint32_t bits;
    return io_.readGic(io_.context, SetEnable + 4 * (spi / 32), bits) &&
           bits != UINT32_MAX &&
           (bits & (1u << (spi % 32)));
}

bool DodgePlatformSleep::pendAbort()
{
    const uint32_t offset = 4 * (abortSpi_ / 32), bit = 1u << (abortSpi_ % 32);
    uint32_t pending;
    return armed(abortSpi_) && io_.writeGic(io_.context, SetPending + offset, bit) &&
           io_.readGic(io_.context, SetPending + offset, pending) && (pending & bit);
}

bool DodgePlatformSleep::clearAbort()
{
    const uint32_t offset = 4 * (abortSpi_ / 32), bit = 1u << (abortSpi_ % 32);
    uint32_t pending;
    return io_.writeGic(io_.context, ClearPending + offset, bit) &&
           io_.readGic(io_.context, SetPending + offset, pending) && !(pending & bit);
}

void DodgePlatformSleep::armPrepare()
{
    auto &self = *registered;
    bool wakeArmed = false;
    for (size_t i = 0; i < self.count_; ++i)
        wakeArmed |= self.armed(self.spis_[i]);
    if (wakeArmed && self.armed(self.abortSpi_))
        self.prepareBoard(false);
    else
        self.last_ = Result::Unsafe;
    self.abort_ = self.last_ != Result::Ok;
    if (self.abort_ && !self.pendAbort())
        self.last_ = Result::RestoreFailed;
}

int DodgePlatformSleep::armShouldWake(uint32_t id)
{
    return registered->shouldWake(id) ? 1 : 0;
}

void DodgePlatformSleep::armRestore()
{
    auto &self = *registered;
    const auto cause = self.last_;
    const auto restored = self.restore();
    const bool cleared = !self.abort_ || self.clearAbort();
    self.abort_ = false;
    self.last_ = !cleared || self.phase_ != SleepPhase::Awake || restored == Result::RestoreFailed
        ? Result::RestoreFailed : cause;
}

Result DodgePlatformSleep::installArmCpu(uint32_t abortSpi, int (*registerBoard)(const armcpu_sleep_board *))
{
    if (!valid() || !registerBoard)
        return Result::Unsupported;
    if (registered || phase_ != SleepPhase::Awake)
        return Result::Busy;
    if (!io_.maskedBootCore(io_.context))
        return Result::Busy;
    if (!isSpi(abortSpi))
        return Result::Invalid;
    bool wakeArmed = false;
    for (size_t i = 0; i < count_; ++i) {
        if (spis_[i] == abortSpi)
            return Result::Invalid;
        wakeArmed |= armed(spis_[i]);
    }
    if (!wakeArmed || !armed(abortSpi))
        return Result::Unsafe;
    spis_[count_] = abortSpi;
    abortSpi_ = abortSpi;
    if (!pendAbort() || !clearAbort()) {
        const bool cleared = clearAbort();
        return cleared ? Result::Unverified : Result::RestoreFailed;
    }
    hooks = {armPrepare, armShouldWake, armRestore, spis_, static_cast<uint32_t>(count_ + 1), nullptr, 0};
    registered = this;
    legacy_ = true;
    if (registerBoard(&hooks) == 0)
        return Result::Ok;
    legacy_ = false;
    registered = nullptr;
    return Result::Unsupported;
}

Result DodgePlatformSleep::installArmCpu(uint32_t abortSpi)
{
#if defined(DODGE_POWER_XNU)
    return installArmCpu(abortSpi, armcpu_sleep_register);
#else
    return installArmCpu(abortSpi, nullptr);
#endif
}

#if defined(__aarch64__)
uint64_t dodgeCurrentMpidr(void *)
{
    uint64_t mpidr;
    __asm__ volatile("mrs %0, mpidr_el1" : "=r"(mpidr));
    return mpidr & 0xff00ffffffull;
}

bool dodgeMaskedBootCore(void *context)
{
    uint64_t daif;
    __asm__ volatile("mrs %0, daif" : "=r"(daif));
    return (daif & 0xc0) == 0xc0 && dodgeCurrentMpidr(context) == BootMpidr;
}

int64_t dodgePsciSmc(void *, uint32_t fn, uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    uint64_t timer = 0, group = 0, daif = 0;
    if (fn == PsciCpuOff) {
        __asm__ volatile("mrs %0, daif\n\tmsr daifset, #15\n\tmrs %1, cntv_ctl_el0\n\t"
                         "mrs %2, icc_igrpen1_el1\n\tmsr cntv_ctl_el0, %3\n\t"
                         "msr icc_igrpen1_el1, xzr\n\tisb"
                         : "=&r"(daif), "=&r"(timer), "=&r"(group) : "r"(uint64_t(2)) : "memory");
    }
    register uint64_t x0 __asm__("x0") = fn;
    register uint64_t x1 __asm__("x1") = arg1;
    register uint64_t x2 __asm__("x2") = arg2;
    register uint64_t x3 __asm__("x3") = arg3;
    __asm__ volatile("dsb sy\n\tsmc #0\n\tisb"
                     : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3) :
                     : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
                       "x12", "x13", "x14", "x15", "x16", "x17", "cc", "memory");
    if (fn == PsciCpuOff) {
        __asm__ volatile("msr cntv_ctl_el0, %0\n\tmsr icc_igrpen1_el1, %1\n\t"
                         "isb\n\tmsr daif, %2\n\tisb" ::
                         "r"(timer), "r"(group), "r"(daif) : "memory");
    }
    return signedWord(static_cast<uint32_t>(x0));
}
#endif

} // namespace dodge::power
