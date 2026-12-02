// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeIrisVtBridge27.h"

namespace dodge::iris27 {
namespace {
uint32_t alignUp(uint32_t value, uint32_t alignment) {
    return (value + alignment - 1) & ~(alignment - 1);
}
uint32_t ceilDiv(uint32_t value, uint32_t divisor) { return (value + divisor - 1) / divisor; }
void append(SurfaceLayout &layout, uint32_t stride, uint32_t rows, bool compressed) {
    const uint32_t bytes = compressed ? alignUp(stride * rows, regs::PageBytes) : stride * rows;
    layout.planes[layout.count++] = {layout.bytes, stride, rows, bytes};
    layout.bytes += bytes;
}
uint32_t streamFor(BufferType type) {
    return type == BufferType::Raw || type == BufferType::Dpb ? regs::PixelStream : regs::NonPixelStream;
}
}

bool surfaceLayout(Format format, uint32_t width, uint32_t height, SurfaceLayout &layout) {
    layout = {};
    if (width < 64 || width > 4096 || height < 64 || height > 4096 || ((width | height) & 1u) ||
        uint64_t(width) * height > 4096u * 2304u) return false;
    if (format != Format::NV12 && format != Format::P010 &&
        format != Format::NV12Ubwc && format != Format::P010Ubwc) return false;

    layout.format = format;
    layout.width = width;
    layout.height = height;
    const bool ubwc = format == Format::NV12Ubwc || format == Format::P010Ubwc;
    const bool tenBit = format == Format::P010 || format == Format::P010Ubwc;
    const uint32_t stride = tenBit ? alignUp(ubwc ? ceilDiv(width * 4, 3) : width * 2, 256)
                                   : alignUp(width, 128);
    if (!ubwc) {
        append(layout, stride, alignUp(height, 32), false);
        append(layout, stride, alignUp(height / 2, 16), false);
    } else {
        const uint32_t tileWidth = tenBit ? 48 : 32, tileHeight = tenBit ? 4 : 8;
        const uint32_t metaStride = alignUp(ceilDiv(width, tileWidth), 64);
        append(layout, metaStride, alignUp(ceilDiv(height, tileHeight), 16), true);
        append(layout, stride, alignUp(height, tenBit ? 16 : 32), true);
        append(layout, metaStride, alignUp(ceilDiv(height / 2, tileHeight), 16), true);
        append(layout, stride, alignUp(height / 2, tenBit ? 16 : 32), true);
    }
    layout.bytes = alignUp(layout.bytes, regs::PageBytes);
    return true;
}

bool validateSurface(const SurfaceLayout &layout) {
    SurfaceLayout expected;
    if (!surfaceLayout(layout.format, layout.width, layout.height, expected) ||
        layout.count != expected.count || layout.bytes < expected.bytes ||
        layout.bytes > VtBridge::MaxPinnedBytes) return false;
    for (uint32_t i = 0; i < layout.count; ++i) {
        const auto &plane = layout.planes[i];
        const auto &needed = expected.planes[i];
        if (plane.offset != needed.offset || plane.stride != needed.stride ||
            plane.rows != needed.rows || plane.bytes != needed.bytes) return false;
    }
    return true;
}

Result VtBridge::open(uint64_t nowMs) {
    if (!ops_.pin || !ops_.unpin || !ops_.complete) return Result::Invalid;
    if (id_ || pinned_) return Result::State;
    faulted_ = false;
    return hfi_.open({this, receiveEvent, receiveBuffer}, id_, nowMs);
}

Result VtBridge::configure(const Parameters &params) {
    SurfaceLayout layout;
    if (!validate(params) || !surfaceLayout(params.format, params.width, params.height, layout))
        return Result::Invalid;
    if (pinned_) return Result::Busy;
    const auto pack = [&layout](uint32_t plane) {
        return layout.planes[plane].stride << 16 | layout.planes[plane].rows;
    };
    uint32_t geometry[4]{};
    if (layout.count == 2) {
        geometry[0] = pack(0);
        geometry[1] = pack(1);
    } else {
        geometry[0] = pack(1);
        geometry[1] = pack(3);
        geometry[2] = pack(0);
        geometry[3] = pack(2);
    }
    const auto result = hfi_.configure(id_, params, geometry);
    if (result == Result::Ok) {
        params_ = params;
        configured_ = true;
    }
    return result;
}

Result VtBridge::queueSurface(Handle handle, uint64_t timestamp) {
    return submit(handle, BufferType::Raw, 0, 0, timestamp, 0);
}

Result VtBridge::queueBitstream(Handle handle, uint32_t offset, uint32_t bytes, uint64_t timestamp, bool config) {
    if (config && (!bytes || params_.direction == Direction::Encode)) return Result::Invalid;
    return submit(handle, BufferType::Bitstream, offset, bytes, timestamp, config ? HostCodecConfig : 0);
}

Result VtBridge::queueInternal(Handle handle, BufferType type) {
    if (type < BufferType::Dpb || type > BufferType::Vpss) return Result::Invalid;
    return submit(handle, type, 0, 0, 0, 0);
}

Result VtBridge::submit(Handle handle, BufferType type, uint32_t offset, uint32_t bytes, uint64_t ts, uint32_t flags) {
    if (faulted_ || !configured_ || !hfi_.ready()) return Result::State;
    if (!handle) return Result::Invalid;
    const bool raw = type == BufferType::Raw;
    const bool internal = type >= BufferType::Dpb;
    const bool writes = internal || (raw == (params_.direction == Direction::Decode));
    if (!raw && !internal && ((!writes && !bytes) || (writes && (offset || bytes)))) return Result::Invalid;

    Slot *slot = nullptr;
    for (auto &entry : slots_) {
        if (entry.owner == Ownership::Free) {
            if (!slot) slot = &entry;
        } else if (entry.frame.handle == handle) {
            return Result::Busy;
        }
    }
    if (!slot || pinned_ >= MaxPinnedBytes) return Result::Busy;

    const uint32_t stream = streamFor(type);
    Mapping mapping{};
    SurfaceLayout layout{};
    if (!ops_.pin(ops_.context, handle, stream, writes, mapping, raw ? &layout : nullptr)) return Result::Hardware;
    Result result = Result::Invalid;
    if (raw && (!validateSurface(layout) || layout.format != params_.format ||
        layout.width != params_.width || layout.height != params_.height || layout.bytes > mapping.bytes)) {
        ops_.unpin(ops_.context, handle, stream, mapping);
        return result;
    }
    if (!mapping.bytes || mapping.bytes > MaxPinnedBytes - pinned_) {
        ops_.unpin(ops_.context, handle, stream, mapping);
        return Result::Busy;
    }
    if (raw && !writes) bytes = layout.bytes;
    if (sequence_ == UINT32_MAX) {
        ops_.unpin(ops_.context, handle, stream, mapping);
        return Result::Busy;
    }
    const uint32_t token = ++sequence_;
    const uint32_t capacity = raw ? layout.bytes : mapping.bytes;
    const Buffer buffer{type, token, mapping.address, 0, capacity, offset, bytes, ts, flags, {}};
    result = hfi_.queue(id_, buffer);
    if (result != Result::Ok) {
        ops_.unpin(ops_.context, handle, stream, mapping);
        return result;
    }
    const auto port = raw ? Port::Raw : Port::Bitstream;
    *slot = {mapping, {handle, token, offset, bytes, ts, port}, type, Ownership::Firmware, writes, capacity};
    pinned_ += mapping.bytes;
    return Result::Ok;
}

void VtBridge::retire(Slot &slot) {
    ops_.unpin(ops_.context, slot.frame.handle, streamFor(slot.type), slot.mapping);
    pinned_ -= slot.mapping.bytes;
    slot = {};
}

void VtBridge::retireAll() {
    for (auto &slot : slots_) if (slot.owner != Ownership::Free) retire(slot);
    cursor_ = queued_ = 0;
}

void VtBridge::receiveEvent(void *context, Event event, Result result) {
    auto &self = *static_cast<VtBridge *>(context);
    if (event == Event::Fault) self.faulted_ = true;
    if (event == Event::Stopped) {
        for (auto &slot : self.slots_) {
            if (slot.owner == Ownership::Firmware) self.retire(slot);
        }
    }
    if (event == Event::Closed || event == Event::Reset) {
        self.retireAll();
        self.id_ = 0;
        self.configured_ = false;
    }
    if (self.ops_.event) self.ops_.event(self.ops_.context, event, result);
}

bool VtBridge::receiveBuffer(void *context, Port port, const Buffer &buffer) {
    auto &self = *static_cast<VtBridge *>(context);
    for (uint32_t i = 0; i < MaxBuffers; ++i) {
        auto &slot = self.slots_[i];
        if (slot.owner != Ownership::Firmware || slot.frame.token != buffer.index) continue;
        const auto maxBytes = slot.capacity;
        if (buffer.type != slot.type || buffer.address != slot.mapping.address || buffer.addressOffset ||
            buffer.capacity != maxBytes || buffer.dataOffset > maxBytes ||
            buffer.bytes > maxBytes - buffer.dataOffset ||
            (slot.type < BufferType::Dpb && port != slot.frame.port)) return false;
        if (slot.type >= BufferType::Dpb) return true; // Held for stream lifetime.
        self.ops_.complete(self.ops_.context, slot.frame.handle, slot.writes);
        slot.frame.offset = buffer.dataOffset;
        slot.frame.bytes = buffer.bytes;
        slot.frame.timestamp = buffer.timestamp;
        slot.owner = Ownership::Ready;
        self.fifo_[(self.cursor_ + self.queued_) % MaxBuffers] = i;
        ++self.queued_;
        return true;
    }
    return false;
}

Result VtBridge::take(Frame &frame) {
    if (faulted_) return Result::State;
    if (!queued_) return Result::Empty;
    auto &slot = slots_[fifo_[cursor_]];
    frame = slot.frame;
    slot.owner = Ownership::Client;
    cursor_ = (cursor_ + 1) % MaxBuffers;
    --queued_;
    return Result::Ok;
}

Result VtBridge::release(uint32_t token) {
    for (auto &slot : slots_) {
        if (slot.owner == Ownership::Client && slot.frame.token == token) {
            retire(slot);
            return Result::Ok;
        }
    }
    return Result::Invalid;
}
}
