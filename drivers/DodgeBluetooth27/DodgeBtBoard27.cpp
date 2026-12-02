// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBtBoard27.h"

namespace dodge::bt {

const char *const railNames[] = {
    "pm_v8f_s5", "pm_v8d_s4", "pm_v8i_s7", "pm_v8g_s3", "pm_v8f_l2", "pm_v8f_l3",
};

bool SharedRails::disableUnused() {
    bool ok = true;
    for (unsigned index = count; index != 0; --index) {
        unsigned rail = index - 1;
        if (enabled_[rail]) {
            if (ops_.vote(ops_.context, static_cast<Rail>(rail), false))
                enabled_[rail] = false;
            else
                ok = false;
        }
    }
    return ok;
}

Status SharedRails::acquire(Radio radio) {
    if (!ops_.lock || !ops_.unlock || !ops_.vote)
        return Status::Unavailable;
    if (radio != Radio::Wifi && radio != Radio::Bluetooth)
        return Status::Invalid;
    ops_.lock(ops_.context);
    auto &references = radio == Radio::Wifi ? wifi_ : bluetooth_;
    Status result = references == UINT32_MAX ? Status::Busy : Status::Ok;
    if (result == Status::Ok && wifi_ == 0 && bluetooth_ == 0) {
        for (unsigned rail = 0; rail < count; ++rail) {
            if (enabled_[rail])
                continue;
            if (!ops_.vote(ops_.context, static_cast<Rail>(rail), true)) {
                disableUnused();
                result = Status::Io;
                break;
            }
            enabled_[rail] = true;
        }
    }
    if (result == Status::Ok)
        ++references;
    ops_.unlock(ops_.context);
    return result;
}

Status SharedRails::release(Radio radio) {
    if (!ops_.lock || !ops_.unlock || !ops_.vote)
        return Status::Unavailable;
    if (radio != Radio::Wifi && radio != Radio::Bluetooth)
        return Status::Invalid;
    ops_.lock(ops_.context);
    auto &references = radio == Radio::Wifi ? wifi_ : bluetooth_;
    Status result = Status::Invalid;
    if (references != 0) {
        --references;
        result = (wifi_ || bluetooth_ || disableUnused()) ? Status::Ok : Status::Io;
    }
    ops_.unlock(ops_.context);
    return result;
}

Status SharedRails::retryUnused() {
    if (!ops_.lock || !ops_.unlock || !ops_.vote)
        return Status::Unavailable;
    ops_.lock(ops_.context);
    const bool ok = wifi_ || bluetooth_ || disableUnused();
    ops_.unlock(ops_.context);
    return ok ? Status::Ok : Status::Io;
}

bool baudCode(Rate rate, uint8_t &code) {
    switch (rate) {
    case Rate::M3_2: code = 0x11; return true;
    case Rate::M4: code = 0x0f; return true;
    }
    return false;
}

Status Board::start() {
    if (!ops_.present || !ops_.btEnable || !ops_.rfClock || !ops_.uart || !ops_.holdRx || !ops_.uartOff ||
        !ops_.rxWake || !ops_.delayMs || !ops_.write || !ops_.readByte || !ops_.nowMs)
        return Status::Unavailable;
    if (held_)
        return Status::Busy;
    Status status = rails_.acquire(Radio::Bluetooth);
    if (status != Status::Ok)
        return status;
    held_ = true;
    railCleanup_ = false;
    clock_ = ops_.rfClock(ops_.context, true);
    if (clock_ && ops_.btEnable(ops_.context, peachEnablePmicPin, false)) {
        ops_.delayMs(ops_.context, 50);
        uart_ = ops_.uart(ops_.context, peachUart, bootRate, true);
        if (uart_ && ops_.btEnable(ops_.context, peachEnablePmicPin, true)) {
            ops_.delayMs(ops_.context, 50);
            ready_ = true;
            return Status::Ok;
        }
    }
    stop();
    return Status::Io;
}

Status Board::stop() {
    ready_ = ramped_ = false;
    if (!held_) {
        if (!railCleanup_)
            return Status::Ok;
        const Status status = rails_.retryUnused();
        railCleanup_ = status != Status::Ok;
        return status;
    }
    if (!ops_.btEnable(ops_.context, peachEnablePmicPin, false))
        return Status::Io;
    if (wake_ && !ops_.rxWake(ops_.context, peachUart.rxWakeGpio, false))
        return Status::Io;
    wake_ = false;
    if (uart_ && !ops_.uartOff(ops_.context))
        return Status::Io;
    uart_ = holdingRx_ = false;
    if (clock_ && !ops_.rfClock(ops_.context, false))
        return Status::Io;
    clock_ = false;
    held_ = false;
    const Status status = rails_.release(Radio::Bluetooth);
    railCleanup_ = status != Status::Ok;
    return status;
}

Status Board::ramp(Rate rate) {
    uint8_t code = 0;
    if (!baudCode(rate, code))
        return Status::Invalid;
    if (!ready_ || ramped_ || holdingRx_)
        return Status::Busy;
    if (!ops_.holdRx(ops_.context, true))
        return Status::Io;
    holdingRx_ = true;
    const uint8_t command[]{0x01, 0x48, 0xfc, 0x01, code};
    const Status status = write(command, sizeof(command));
    if (status != Status::Ok) {
        ready_ = false;
        return status;
    }
    ops_.delayMs(ops_.context, 1);
    if (!ops_.uart(ops_.context, peachUart, static_cast<unsigned>(rate), true) ||
        !ops_.holdRx(ops_.context, false)) {
        ready_ = false;
        return Status::Io;
    }
    holdingRx_ = false;
    ops_.delayMs(ops_.context, 5);
    ramped_ = true;
    return Status::Ok;
}

Status Board::armWake(bool armed) {
    if (!ready_)
        return Status::Unavailable;
    if (wake_ != armed && !ops_.rxWake(ops_.context, peachUart.rxWakeGpio, armed))
        return Status::Io;
    wake_ = armed;
    return Status::Ok;
}

Status Board::write(const uint8_t *bytes, size_t size) {
    return ready_ ? ops_.write(ops_.context, bytes, size) : Status::Unavailable;
}

Status Board::read(uint64_t deadline, uint8_t &byte) {
    return ready_ ? ops_.readByte(ops_.context, deadline, byte) : Status::Unavailable;
}

} // namespace dodge::bt
