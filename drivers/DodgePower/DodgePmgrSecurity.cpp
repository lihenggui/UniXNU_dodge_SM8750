// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgePmgrSecurity.h"

namespace dodge::power {
namespace {

uint32_t encoding(StateEncoding values, PowerState state)
{
    switch (state) {
    case PowerState::Off: return values.off;
    case PowerState::ClockGated: return values.clockGated;
    case PowerState::Active: return values.active;
    }
    return UINT32_MAX;
}

bool validRegister(PowerRegister reg, uint32_t mask)
{
    if (!mask)
        return false;
    switch (reg.bus) {
    case PowerBus::Spmi: return reg.address <= 0xfffff && mask <= 0xff;
    case PowerBus::Mmio:
    case PowerBus::Rpmh: return reg.address != 0 && (reg.address & 3) == 0;
    }
    return false;
}

bool validEncoding(StateEncoding values, uint32_t mask, bool clockGating)
{
    return !(values.off & ~mask) && !(values.active & ~mask) && values.off != values.active &&
           (!clockGating || (!(values.clockGated & ~mask) &&
                             values.clockGated != values.off && values.clockGated != values.active));
}

SecurityState decode(SecurityField field, uint32_t raw)
{
    if (!field.mask || field.asserted == field.deasserted ||
        ((field.asserted | field.deasserted) & ~field.mask) || raw == UINT32_MAX)
        return SecurityState::Unknown;
    raw &= field.mask;
    if (raw == field.asserted)
        return SecurityState::Asserted;
    if (raw == field.deasserted)
        return SecurityState::Deasserted;
    return SecurityState::Unknown;
}

} // namespace

bool DodgePmgrSecurity::valid() const
{
    if (!steps_ || !count_ || count_ > MaxSteps || !io_.read ||
        (!readOnly_ && (!io_.update || !io_.delayUs)))
        return false;
    for (size_t i = 0; i < count_; ++i) {
        const auto &step = steps_[i];
        if (!validRegister(step.status, step.statusMask) ||
            !validEncoding(step.observations, step.statusMask, clockGating_) ||
            (!readOnly_ && (!validRegister(step.request, step.requestMask) ||
             !validEncoding(step.commands, step.requestMask, false) ||
             (clockGating_ && (step.commands.clockGated & ~step.requestMask)))))
            return false;
    }
    return true;
}

Result DodgePmgrSecurity::observe(PowerState &state)
{
    uint32_t candidates = clockGating_ ? 7u : 5u;
    constexpr PowerState states[] = {PowerState::Off, PowerState::ClockGated, PowerState::Active};
    for (size_t i = 0; i < count_; ++i) {
        const auto &step = steps_[i];
        uint32_t raw;
        if (!io_.read(io_.context, step.status, raw) ||
            raw == (step.status.bus == PowerBus::Spmi ? 0xffu : UINT32_MAX))
            return Result::Io;
        for (unsigned j = 0; j < 3; ++j) {
            if ((raw & step.statusMask) != encoding(step.observations, states[j]))
                candidates &= ~(1u << j);
        }
    }
    for (unsigned j = 0; j < 3; ++j) {
        if (candidates == (1u << j)) {
            state = states[j];
            if (!initialized_) {
                initialized_ = true;
                target_ = state;
            } else if (lastActual_ != state) {
                if (state == PowerState::Off)
                    history_ |= PmgrWasPowerGated;
                if (state == PowerState::ClockGated)
                    history_ |= PmgrWasClockGated;
            }
            lastActual_ = state;
            return Result::Ok;
        }
    }
    return Result::Unverified;
}

Result DodgePmgrSecurity::readRegister(uint32_t &value)
{
    if (!valid())
        return Result::Invalid;
    PowerState actual;
    const auto result = observe(actual);
    if (result == Result::Ok)
        value = uint32_t(target_) | (uint32_t(actual) << 4) | history_;
    return result;
}

Result DodgePmgrSecurity::poll(const PowerStep &step, PowerState state) const
{
    for (unsigned i = 0; i < 100; ++i) {
        uint32_t raw;
        if (!io_.read(io_.context, step.status, raw) ||
            raw == (step.status.bus == PowerBus::Spmi ? 0xffu : UINT32_MAX))
            return Result::Io;
        if ((raw & step.statusMask) == encoding(step.observations, state))
            return Result::Ok;
        io_.delayUs(io_.context, 1);
    }
    return Result::Timeout;
}

Result DodgePmgrSecurity::transition(PowerState before, PowerState target)
{
    const bool raising = uint8_t(target) > uint8_t(before);
    const auto index = [&](size_t i) { return raising ? i : count_ - 1 - i; };
    size_t touched = 0;
    Result result = Result::Ok;
    while (touched < count_) {
        const auto &step = steps_[index(touched++)];
        if (!io_.update(io_.context, step.request, step.requestMask, encoding(step.commands, target)))
            result = Result::Io;
        else
            result = poll(step, target);
        if (result != Result::Ok)
            break;
    }
    PowerState actual;
    if (result == Result::Ok) {
        result = observe(actual);
        if (result == Result::Ok && actual == target)
            return Result::Ok;
        if (result == Result::Ok)
            result = Result::Unverified;
    }
    while (touched) {
        const auto &step = steps_[index(--touched)];
        if (!io_.update(io_.context, step.request, step.requestMask, encoding(step.commands, before)) ||
            poll(step, before) != Result::Ok)
            return Result::RestoreFailed;
    }
    return observe(actual) == Result::Ok && actual == before ? result : Result::RestoreFailed;
}

Result DodgePmgrSecurity::writeRegister(uint32_t value)
{
    constexpr uint32_t history = PmgrWasPowerGated | PmgrWasClockGated;
    if (!valid())
        return Result::Invalid;
    if (value & ~(PmgrTarget | PmgrActual | history))
        return Result::Unsupported;
    const auto requested = static_cast<PowerState>(value & PmgrTarget);
    if (requested != PowerState::Off && requested != PowerState::Active &&
        (requested != PowerState::ClockGated || !clockGating_))
        return Result::Invalid;
    if (readOnly_)
        return Result::Unsupported;
    PowerState actual;
    auto result = observe(actual);
    if (result != Result::Ok)
        return result;
    if (actual != requested) {
        result = transition(actual, requested);
        if (result != Result::Ok)
            return result;
    }
    target_ = requested;
    history_ &= ~(value & history);
    return Result::Ok;
}

Result DodgePmgrSecurity::query(SecurityQuery selector, SecurityState &state) const
{
    state = SecurityState::Unknown;
    const unsigned index = static_cast<unsigned>(selector);
    if (index >= 2)
        return Result::Invalid;
    if (!security_.readAuthority || !security_.readLatch)
        return Result::Unsupported;
    uint32_t first, latch, last;
    if (!security_.readAuthority(security_.context, selector, first) ||
        !security_.readLatch(security_.context, selector, latch) ||
        !security_.readAuthority(security_.context, selector, last))
        return Result::Io;
    const auto observed = decode(security_.authority[index], first);
    if (observed == SecurityState::Unknown || observed != decode(security_.authority[index], last) ||
        observed != decode(security_.latch[index], latch))
        return Result::Unverified;
    state = observed;
    return Result::Ok;
}

} // namespace dodge::power
