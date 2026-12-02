// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeAvCaptureBridge27.h"

namespace dodge::camera27 {
namespace {

bool validSurface(Format format, const Surface &surface) {
    if (!surface.ioSurfaceId || !format.width || !format.height) return false;
    const uint64_t lumaEnd = static_cast<uint64_t>(surface.stride) * format.height;
    if (lumaEnd > surface.allocationBytes) return false;
    switch (format.pixel) {
    case PixelFormat::Nv12:
        return !(format.width & 1) && !(format.height & 1) &&
               surface.stride >= format.width && surface.uvStride >= format.width &&
               surface.uvOffset >= lumaEnd && surface.uvOffset <= surface.allocationBytes &&
               static_cast<uint64_t>(surface.uvStride) * (format.height / 2) <=
                   surface.allocationBytes - surface.uvOffset;
    case PixelFormat::Raw10:
        return !(format.width & 3) && surface.stride >= static_cast<uint64_t>(format.width) * 5 / 4 &&
               !surface.uvOffset && !surface.uvStride;
    case PixelFormat::Raw16:
        return surface.stride >= static_cast<uint64_t>(format.width) * 2 &&
               !surface.uvOffset && !surface.uvStride;
    }
    return false;
}

} // namespace

Result FrameRing::configure(Format format, const Surface *surfaces, size_t count) {
    if (!surfaces || count < 2 || count > Capacity) return Result::Invalid;
    for (size_t i = 0; i < count_; ++i)
        if (entries_[i].state != State::Free) return Result::Busy;
    for (size_t i = 0; i < count; ++i) {
        if (!validSurface(format, surfaces[i])) return Result::Invalid;
        for (size_t j = 0; j < i; ++j)
            if (surfaces[i].ioSurfaceId == surfaces[j].ioSurfaceId) return Result::Invalid;
    }
    format_ = format;
    count_ = count;
    dropped_ = 0;
    for (size_t i = 0; i < count; ++i) entries_[i] = {State::Free, 0, 0, 0, {}, surfaces[i]};
    return Result::Ok;
}

size_t FrameRing::oldest() const {
    size_t found = count_;
    for (size_t i = 0; i < count_; ++i) {
        if (entries_[i].state != State::Ready) continue;
        if (found == count_ || entries_[i].sequence < entries_[found].sequence) found = i;
    }
    return found;
}

FrameRing::Entry *FrameRing::match(Lease lease, State state) {
    if (lease.index >= count_) return nullptr;
    auto &entry = entries_[lease.index];
    return entry.state == state && entry.token == lease.token ? &entry : nullptr;
}

Result FrameRing::reserve(Lease &lease, Surface &surface) {
    if (!count_) return Result::Unavailable;
    size_t index = 0;
    while (index < count_ && entries_[index].state != State::Free) ++index;
    if (index == count_) {
        index = oldest();
        if (index == count_) return Result::Busy;
        ++dropped_;
    }
    auto &entry = entries_[index];
    entry.state = State::Dma;
    entry.token = ++token_;
    lease = {static_cast<uint8_t>(index), entry.token};
    surface = entry.surface;
    return Result::Ok;
}

Result FrameRing::complete(Lease lease, Slot slot, uint64_t timestampNs) {
    auto *entry = match(lease, State::Dma);
    if (!entry || !wiring(slot)) return Result::Invalid;
    entry->slot = slot;
    entry->timestampNs = timestampNs;
    entry->sequence = ++sequence_;
    entry->state = State::Ready;
    return Result::Ok;
}

Result FrameRing::cancel(Lease lease) {
    auto *entry = match(lease, State::Dma);
    if (!entry) return Result::Invalid;
    entry->state = State::Free;
    ++dropped_;
    return Result::Ok;
}

Result FrameRing::acquire(Frame &frame) {
    const size_t index = oldest();
    if (index == count_) return Result::Empty;
    auto &entry = entries_[index];
    entry.state = State::Client;
    frame = {entry.slot, format_, entry.surface, entry.timestampNs, entry.sequence,
             {static_cast<uint8_t>(index), entry.token}};
    return Result::Ok;
}

Result FrameRing::release(Lease lease) {
    auto *entry = match(lease, State::Client);
    if (!entry) return Result::Invalid;
    entry->state = State::Free;
    return Result::Ok;
}

void FrameRing::flush() {
    for (size_t i = 0; i < count_; ++i) {
        if (entries_[i].state == State::Ready || entries_[i].state == State::Dma) {
            entries_[i].state = State::Free;
            ++dropped_;
        }
    }
}

Result AvCaptureBridge::open(Slot slot, Format format, const Surface *surfaces, size_t count) {
    if (ownsSlot_) return Result::Busy;
    if (!wiring(slot)) return Result::Invalid;
    if (!camss_.available()) {
        if (endpoint_.availability) endpoint_.availability(endpoint_.context, slot, false);
        return Result::Unavailable;
    }
    auto result = ring_.configure(format, surfaces, count);
    if (result != Result::Ok) return result;
    slot_ = slot;
    result = camss_.powerOn(slot);
    if (result == Result::Fault) ownsSlot_ = true;
    if (result == Result::Ok) {
        ownsSlot_ = true;
        result = camss_.startStream(slot);
        if (result != Result::Ok && close() != Result::Ok) result = Result::Fault;
    }
    open_ = result == Result::Ok;
    if (endpoint_.availability) endpoint_.availability(endpoint_.context, slot, open_);
    return result;
}

Result AvCaptureBridge::close() {
    if (!ownsSlot_) return Result::Ok;
    const bool wasOpen = open_;
    open_ = false;
    if (wasOpen && endpoint_.availability) endpoint_.availability(endpoint_.context, slot_, false);
    if (camss_.stopStream(slot_) != Result::Ok) return Result::Io;
    ring_.flush();
    const auto result = camss_.powerOff(slot_);
    if (result == Result::Ok) ownsSlot_ = false;
    return result;
}

Result AvCaptureBridge::queueIfe(Lease &lease, Surface &surface) {
    return open_ ? ring_.reserve(lease, surface) : Result::Unavailable;
}

Result AvCaptureBridge::ifeCompleted(Lease lease, uint64_t timestampNs) {
    return open_ ? ring_.complete(lease, slot_, timestampNs) : Result::Unavailable;
}

Result AvCaptureBridge::ifeFailed(Lease lease) {
    return open_ ? ring_.cancel(lease) : Result::Unavailable;
}

Result AvCaptureBridge::acquire(Frame &frame) {
    return open_ ? ring_.acquire(frame) : Result::Unavailable;
}

Result AvCaptureBridge::setControls(const Controls &controls) {
    if (!open_) return Result::Unavailable;
    if (controls.exposure > ExposureMode::Manual || controls.focus > FocusMode::Manual)
        return Result::Invalid;
    if (controls.exposure == ExposureMode::Manual &&
        (controls.exposureUs < limits_.minExposureUs || controls.exposureUs > limits_.maxExposureUs ||
         controls.iso < limits_.minIso || controls.iso > limits_.maxIso))
        return Result::Invalid;
    if (!endpoint_.controls) return Result::Unsupported;
    return endpoint_.controls(endpoint_.context, slot_, controls);
}

Result AvCaptureBridge::publishNext() {
    if (!open_) return Result::Unavailable;
    if (!endpoint_.publish) return Result::Unsupported;
    Frame frame{};
    const auto result = acquire(frame);
    if (result != Result::Ok) return result;
    const auto published = endpoint_.publish(endpoint_.context, frame);
    (void)release(frame.lease);
    return published;
}

} // namespace dodge::camera27
