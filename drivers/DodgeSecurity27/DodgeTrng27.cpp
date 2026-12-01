// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeTrng27.h"

namespace dodge::security27 {
namespace {

constexpr unsigned Data = 0;
constexpr unsigned Status = 4;
constexpr uint32_t DataAvailable = 1;
constexpr unsigned PollRetries = 50;
constexpr unsigned PollDelayUs = 200;

bool readRegister(void *context, unsigned offset, uint32_t &value) {
    const auto &mapping = *static_cast<TrngMapping *>(context);
    if (!mapping.registers || mapping.bytes != TrngRegisterBytes ||
        (offset != Data && offset != Status)) return false;
    value = mapping.registers[offset / sizeof(uint32_t)];
#if defined(__aarch64__)
    __asm__ volatile("dmb oshld" ::: "memory");
#endif
    return true;
}

void pollDelay(void *context, unsigned micros) {
    static_cast<TrngMapping *>(context)->delayMicros(micros);
}

} // namespace

TrngIo trngMmio(TrngMapping &mapping) {
    return {&mapping, readRegister, mapping.delayMicros ? pollDelay : nullptr};
}

TrngResult DodgeTrng27::open(uint32_t effectiveUid, unsigned type, Session &session) {
    session.close();
    if (effectiveUid != 0) return TrngResult::NotPrivileged;
    if (type != 0 || !io_.read32 || !io_.delayMicros) return TrngResult::Invalid;
    detail::Operation operation(busy_);
    if (!operation) return TrngResult::Busy;
    if (healthFailed_) return TrngResult::HealthFailure;
    session.device_ = this;
    return TrngResult::Ok;
}

TrngResult DodgeTrng27::nextWord(uint32_t &word) {
    for (unsigned poll = 0; poll <= PollRetries; ++poll) {
        uint32_t status = 0;
        if (!io_.read32(io_.context, Status, status)) return TrngResult::IoError;
        if (status & DataAvailable) {
            return io_.read32(io_.context, Data, word) ? TrngResult::Ok : TrngResult::IoError;
        }
        if (poll < PollRetries) io_.delayMicros(io_.context, PollDelayUs);
    }
    return TrngResult::Timeout;
}

TrngResult DodgeTrng27::read(const Session &session, void *destination, size_t bytes) {
    if (!destination || bytes != TrngSampleBytes) {
        // Only clear bytes that can belong to the fixed-size output.
        if (destination) detail::erase(destination, bytes < TrngSampleBytes ? bytes : TrngSampleBytes);
        return TrngResult::Invalid;
    }
    detail::erase(destination, TrngSampleBytes);
    if (session.device_ != this) return TrngResult::NotPrivileged;
    detail::Operation operation(busy_);
    if (!operation) return TrngResult::Busy;
    if (healthFailed_) return TrngResult::HealthFailure;

    uint32_t word = 0;
    const detail::ScrubOnExit clearWord(word);
    uint8_t sample[TrngSampleBytes] = {};
    const detail::ScrubOnExit clearSample(sample);
    unsigned at = 0;
    while (at < sizeof(sample)) {
        const TrngResult result = nextWord(word);
        if (result != TrngResult::Ok) return result;

        // Continuous comparison with a repetition cutoff of two. Keep the
        // reference across requests, including words consumed before a timeout.
        if (word == 0 || word == UINT32_MAX || (havePrevious_ && word == previous_)) {
            healthFailed_ = true;
            return TrngResult::HealthFailure;
        }
        previous_ = word;
        if (!havePrevious_) {
            havePrevious_ = true;
            continue; // The first word only initializes the continuous test.
        }
        for (unsigned byte = 0; byte < sizeof(word); ++byte) sample[at++] = uint8_t(word >> (8 * byte));
    }
    detail::copy(static_cast<uint8_t *>(destination), sample, sizeof(sample));
    return TrngResult::Ok;
}

} // namespace dodge::security27
