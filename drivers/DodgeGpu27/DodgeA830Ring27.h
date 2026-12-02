// SPDX-License-Identifier: MIT
#pragma once

#include "DodgeA830Board27.h"

namespace DodgeGpu27 {

struct RingMemory {
    volatile uint32_t *words;
    uint32_t capacity;
    uint64_t memptrs; // GPU VA of the privileged BR/BV pointer and fence record.
};
struct IndirectBuffer { uint64_t iova; uint32_t words; };
constexpr uint32_t MaxIndirectWords = 0xfffff;

class DodgeA830Ring27 {
public:
    static constexpr unsigned PrologueWords = 11, ContextWords = 28, FenceWords = 31;
    bool bind(const RingMemory &);
    void reset();
    Result stage(uint32_t read, const IndirectBuffer *, unsigned count, Task,
                 uint64_t queue, uint32_t fence, uint32_t *end);
    void commit(Task, uint64_t queue, uint32_t fence, uint32_t end);
    uint32_t writePointer() const { return write_; }
private:
    void put(uint32_t);
    void packet(uint32_t opcode, const uint32_t *, uint32_t count);
    void value(uint32_t opcode, uint32_t word);
    void reg(uint32_t address, uint32_t word);
    void prologue(bool contextChange);
    void fence(uint32_t);

    RingMemory memory_{};
    Task task_{};
    uint64_t queue_{};
    uint32_t write_{}, cursor_{}, previousFence_{};
};

} // namespace DodgeGpu27
