// SPDX-License-Identifier: MIT
#include "DodgeA830Ring27.h"
#include "A830Regs.h"
#include "AdrenoPM4.h"

namespace DodgeGpu27 {
namespace {
constexpr unsigned BvFenceOffset = 12;
constexpr uint32_t ThreadBr = A8XX_CP_THREAD_BR;
constexpr uint32_t ThreadBoth = A8XX_CP_THREAD_BOTH;
}

bool DodgeA830Ring27::bind(const RingMemory &memory)
{
    if (!memory.words || memory.capacity < 128 || (memory.capacity & (memory.capacity - 1)) ||
        !memory.memptrs || (memory.memptrs & 15)) return false;
    memory_ = memory;
    reset();
    return true;
}

void DodgeA830Ring27::reset()
{
    task_ = 0;
    queue_ = 0;
    write_ = cursor_ = previousFence_ = 0;
}

void DodgeA830Ring27::put(uint32_t word)
{
    memory_.words[cursor_] = word;
    cursor_ = (cursor_ + 1) & (memory_.capacity - 1);
}

void DodgeA830Ring27::packet(uint32_t opcode, const uint32_t *payload, uint32_t count)
{
    // Fixed A830 opcodes and bounded payload lengths at every call site.
    uint32_t header = 0;
    AdrenoPM4Type7(opcode, count, &header);
    put(header);
    for (unsigned i = 0; i < count; ++i) put(payload[i]);
}

void DodgeA830Ring27::value(uint32_t opcode, uint32_t word)
{
    packet(opcode, &word, 1);
}

void DodgeA830Ring27::reg(uint32_t address, uint32_t word)
{
    uint32_t header = 0;
    AdrenoPM4Type4(address, 1, &header);
    put(header);
    put(word);
}

void DodgeA830Ring27::prologue(bool contextChange)
{
    value(A8XX_PM4_CP_THREAD_CONTROL, A8XX_CP_THREAD_SYNC | ThreadBr);
    if (contextChange) {
        const uint64_t br = memory_.memptrs + A830_MEMPTRS_FENCE;
        const uint32_t wait[] = {0, uint32_t(br), uint32_t(br >> 32), previousFence_};
        packet(A8XX_PM4_CP_WAIT_TIMESTAMP, wait, 4);
        value(A8XX_PM4_CP_THREAD_CONTROL, A8XX_CP_THREAD_SYNC | ThreadBoth);
        value(A8XX_PM4_CP_RESET_CONTEXT_STATE, 0xf);
        value(A8XX_PM4_CP_THREAD_CONTROL, A8XX_CP_THREAD_SYNC | ThreadBoth);
        value(A8XX_PM4_CP_EVENT_WRITE7, A8XX_EVENT_LRZ_CACHE_FLUSH);
        value(A8XX_PM4_CP_THREAD_CONTROL, ThreadBr);
        reg(A8XX_RBBM_PERFCTR_SRAM_INIT_CMD, 1);
        reg(A8XX_RBBM_SLICE_PERFCTR_SRAM_INIT_CMD, 1);
        value(A8XX_PM4_CP_EVENT_WRITE7, A8XX_EVENT_CACHE_CLEAN);
        const uint32_t sram[] = {3, A8XX_RBBM_PERFCTR_SRAM_INIT_STATUS, 0, 1, 1, 0};
        packet(A8XX_PM4_CP_WAIT_REG_MEM, sram, 6);
    }
    value(A8XX_PM4_CP_EVENT_WRITE7, A8XX_EVENT_CACHE_FLUSH7);
    value(A8XX_PM4_CP_EVENT_WRITE7, A8XX_EVENT_CACHE_INVALIDATE7);
    packet(A8XX_PM4_CP_WAIT_FOR_IDLE, nullptr, 0);
    value(A8XX_PM4_CP_THREAD_CONTROL, ThreadBoth);
    value(A8XX_PM4_CP_SET_MARKER, A830_CP_SET_MARKER_IFPC_DISABLE);
}

void DodgeA830Ring27::fence(uint32_t id)
{
    const uint64_t br = memory_.memptrs + A830_MEMPTRS_FENCE, bv = memory_.memptrs + BvFenceOffset;
    const uint32_t bvEvent[] = {A830_FENCE_EVENT, uint32_t(bv), uint32_t(bv >> 32), id};
    const uint32_t bvWait[] = {0, uint32_t(bv), uint32_t(bv >> 32), id};
    const uint32_t brEvent[] = {A830_FENCE_EVENT_IRQ, uint32_t(br), uint32_t(br >> 32), id};
    reg(A8XX_CP_SCRATCH_GLOBAL(2), id);
    value(A8XX_PM4_CP_THREAD_CONTROL, ThreadBr);
    value(A8XX_PM4_CP_EVENT_WRITE7, A8XX_EVENT_CCU_INVALIDATE_DEPTH);
    value(A8XX_PM4_CP_EVENT_WRITE7, A8XX_EVENT_CCU_INVALIDATE_COLOR);
    value(A8XX_PM4_CP_THREAD_CONTROL, A8XX_CP_THREAD_BV);
    packet(A8XX_PM4_CP_EVENT_WRITE7, bvEvent, 4);
    value(A8XX_PM4_CP_THREAD_CONTROL, ThreadBr);
    packet(A8XX_PM4_CP_WAIT_TIMESTAMP, bvWait, 4);
    packet(A8XX_PM4_CP_EVENT_WRITE7, brEvent, 4);
    value(A8XX_PM4_CP_THREAD_CONTROL, ThreadBoth);
    value(A8XX_PM4_CP_SET_MARKER, A830_CP_SET_MARKER_IFPC_ENABLE);
}

Result DodgeA830Ring27::stage(uint32_t read, const IndirectBuffer *ibs, unsigned count,
                             Task task, uint64_t queue, uint32_t id, uint32_t *end)
{
    if (!memory_.words || read >= memory_.capacity || !ibs || !count || count > 128 ||
        !task || !id || !end) return Result::Invalid;
    const bool contextChange = task != task_ || queue != queue_;
    const unsigned needed = PrologueWords + FenceWords + 4 * count + (contextChange ? ContextWords : 0);
    if (needed >= memory_.capacity) return Result::Capacity;
    const uint32_t mask = memory_.capacity - 1;
    if (((read - write_ - 1) & mask) < needed) return Result::Busy;
    for (unsigned i = 0; i < count; ++i)
        if (!ibs[i].iova || (ibs[i].iova & 3) || !ibs[i].words || ibs[i].words > MaxIndirectWords)
            return Result::Invalid;

    cursor_ = write_;
    prologue(contextChange);
    for (unsigned i = 0; i < count; ++i) {
        const auto &ib = ibs[i];
        const uint32_t payload[] = {uint32_t(ib.iova), uint32_t(ib.iova >> 32), ib.words};
        packet(A8XX_PM4_CP_INDIRECT_BUFFER, payload, 3);
    }
    fence(id);
    *end = cursor_;
    return Result::Ok;
}

void DodgeA830Ring27::commit(Task task, uint64_t queue, uint32_t id, uint32_t end)
{
    task_ = task;
    queue_ = queue;
    previousFence_ = id;
    write_ = end;
}

} // namespace DodgeGpu27
