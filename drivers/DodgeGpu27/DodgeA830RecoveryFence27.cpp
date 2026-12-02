// SPDX-License-Identifier: MIT
#include "DodgeA830RecoveryFence27.h"

namespace DodgeGpu27 {

static_assert(__atomic_always_lock_free(sizeof(uint32_t), nullptr));
static_assert(__atomic_always_lock_free(sizeof(uint64_t), nullptr));
static_assert(__atomic_always_lock_free(sizeof(DodgeA830RecoveryFence27::Wake), nullptr));

bool DodgeA830RecoveryFence27::registerWake(Wake wake, void *cookie)
{
    if (!wake || __atomic_load_n(&wake_, __ATOMIC_SEQ_CST) ||
        __atomic_load_n(&inFlight_, __ATOMIC_SEQ_CST)) return false;
    __atomic_store_n(&cookie_, cookie, __ATOMIC_SEQ_CST);
    __atomic_store_n(&wake_, wake, __ATOMIC_SEQ_CST);
    return true;
}

bool DodgeA830RecoveryFence27::unregisterWake()
{
    disarm();
    __atomic_store_n(&wake_, static_cast<Wake>(nullptr), __ATOMIC_SEQ_CST);
    return __atomic_load_n(&inFlight_, __ATOMIC_SEQ_CST) == 0;
}

void DodgeA830RecoveryFence27::disarm()
{
    __atomic_fetch_and(&ticket_, ~UINT64_C(1), __ATOMIC_SEQ_CST);
}

void DodgeA830RecoveryFence27::arm(uint32_t ring0, uint32_t ring1, uint32_t global, bool useSurface)
{
    const uint64_t previous = __atomic_fetch_and(&ticket_, ~UINT64_C(1), __ATOMIC_SEQ_CST);
    const uint32_t epoch = __atomic_load_n(&recovery_, __ATOMIC_SEQ_CST);
    __atomic_store_n(&target_[0], ring0, __ATOMIC_SEQ_CST);
    __atomic_store_n(&target_[1], ring1, __ATOMIC_SEQ_CST);
    __atomic_store_n(&globalTarget_, global, __ATOMIC_SEQ_CST);
    __atomic_store_n(&useSurface_, useSurface, __ATOMIC_SEQ_CST);
    __atomic_store_n(&armedEpoch_, epoch, __ATOMIC_SEQ_CST);
    __atomic_store_n(&ticket_, ((previous & ~UINT64_C(1)) + 2) | 1, __ATOMIC_SEQ_CST);
    evaluate();
}

void DodgeA830RecoveryFence27::publish(const FenceProgress &progress, bool recovery)
{
    __atomic_fetch_add(&seq_, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&retired_[0], progress.ring[0], __ATOMIC_SEQ_CST);
    __atomic_store_n(&retired_[1], progress.ring[1], __ATOMIC_SEQ_CST);
    __atomic_store_n(&globalRetired_, progress.global, __ATOMIC_SEQ_CST);
    if (recovery) __atomic_fetch_add(&recovery_, 1u, __ATOMIC_SEQ_CST);
    __atomic_fetch_add(&seq_, 1u, __ATOMIC_SEQ_CST);
    evaluate();
}

void DodgeA830RecoveryFence27::evaluate()
{
    uint64_t ticket = __atomic_load_n(&ticket_, __ATOMIC_SEQ_CST);
    if (!(ticket & 1)) return;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        const uint32_t seq = __atomic_load_n(&seq_, __ATOMIC_SEQ_CST);
        if (seq & 1) continue;
        const auto epoch = __atomic_load_n(&recovery_, __ATOMIC_SEQ_CST);
        const bool reached = __atomic_load_n(&useSurface_, __ATOMIC_SEQ_CST) ?
            (__atomic_load_n(&retired_[0], __ATOMIC_SEQ_CST) >= __atomic_load_n(&target_[0], __ATOMIC_SEQ_CST) &&
             __atomic_load_n(&retired_[1], __ATOMIC_SEQ_CST) >= __atomic_load_n(&target_[1], __ATOMIC_SEQ_CST)) :
            __atomic_load_n(&globalRetired_, __ATOMIC_SEQ_CST) >= __atomic_load_n(&globalTarget_, __ATOMIC_SEQ_CST);
        if (seq != __atomic_load_n(&seq_, __ATOMIC_SEQ_CST)) continue;
        if (!reached && epoch == __atomic_load_n(&armedEpoch_, __ATOMIC_SEQ_CST)) return;

        // Enter before claiming so unregister can protect the callback's lifetime.
        __atomic_fetch_add(&inFlight_, 1u, __ATOMIC_SEQ_CST);
        if (__atomic_compare_exchange_n(&ticket_, &ticket, ticket & ~UINT64_C(1), false,
                                        __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            const auto wake = __atomic_load_n(&wake_, __ATOMIC_SEQ_CST);
            if (wake) wake(__atomic_load_n(&cookie_, __ATOMIC_SEQ_CST));
        }
        __atomic_fetch_sub(&inFlight_, 1u, __ATOMIC_SEQ_CST);
        return;
    }
}

SurfaceGenTable::Entry *SurfaceGenTable::find(uint64_t surface)
{
    return const_cast<Entry *>(static_cast<const SurfaceGenTable *>(this)->find(surface));
}

const SurfaceGenTable::Entry *SurfaceGenTable::find(uint64_t surface) const
{
    if (!surface) return nullptr;
    for (const auto &entry : entries_)
        if (entry.surface == surface) return &entry;
    return nullptr;
}

bool SurfaceGenTable::retain(uint64_t surface)
{
    if (!surface) return false;
    if (auto *entry = find(surface)) {
        if (entry->references == UINT32_MAX) return false;
        ++entry->references;
        return true;
    }
    Entry *recyclable = nullptr;
    for (auto &entry : entries_) {
        if (!entry.surface) { recyclable = &entry; break; }
        if (!recyclable && !entry.references && !entry.failedFence) recyclable = &entry;
    }
    if (!recyclable) return false;
    if (recyclable->surface) invalidate();
    *recyclable = {surface, 1, 0, {0, 0}, 0};
    return true;
}

void SurfaceGenTable::release(uint64_t surface)
{
    if (auto *entry = find(surface); entry && entry->references) --entry->references;
}

void SurfaceGenTable::dropReferences()
{
    for (auto &entry : entries_) entry.references = 0;
    invalidate();
}

void SurfaceGenTable::backingDestroyed(uint64_t surface)
{
    if (auto *entry = find(surface); entry && !entry->references) *entry = {};
}

void SurfaceGenTable::invalidate()
{
    if (++overflow_ == 0) overflow_ = 1;
}

uint64_t SurfaceGenTable::generation(uint64_t surface) const
{
    const auto *entry = find(surface);
    return entry ? ((uint64_t(overflow_) << 32) | entry->generation) : 0;
}

bool SurfaceGenTable::producer(uint64_t surface, SurfaceFence &fence) const
{
    const auto *entry = find(surface);
    fence = {};
    if (!entry) return false;
    fence = {{entry->producer[0], entry->producer[1]}, entry->failedFence != 0};
    return true;
}

void SurfaceGenTable::issued(uint64_t surface, unsigned ring, uint32_t fence)
{
    if (auto *entry = find(surface)) {
        entry->producer[ring] = fence;
        if (++entry->generation == 0) { entry->generation = 1; invalidate(); }
    }
}

void SurfaceGenTable::retired(uint64_t surface, unsigned ring, uint32_t fence, bool verifiedWrite)
{
    if (auto *entry = find(surface)) {
        if (entry->producer[ring] == fence) entry->producer[ring] = 0;
        if (verifiedWrite && entry->failedFence && fence > entry->failedFence)
            entry->failedFence = 0;
    }
}

void SurfaceGenTable::fault(uint64_t surface, uint32_t fence)
{
    if (auto *entry = find(surface); entry && fence > entry->failedFence) entry->failedFence = fence;
}

} // namespace DodgeGpu27
