// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeIrisHfi27.h"

namespace dodge::iris27 {
struct Plane {
    uint32_t offset, stride, rows, bytes;
};
struct SurfaceLayout {
    Format format;
    uint32_t width, height, bytes, count;
    // Linear: Y, UV. UBWC: Y metadata, Y, UV metadata, UV.
    Plane planes[4];
};
bool surfaceLayout(Format, uint32_t width, uint32_t height, SurfaceLayout &);
bool validateSurface(const SurfaceLayout &);

using Handle = uint64_t;
struct Mapping {
    uint64_t address;
    uint32_t bytes;
};
struct SurfaceOps {
    void *context;
    // Import and retain an authorized IOSurface/bitstream object. The platform
    // pins its descriptor, maps the requested stream, and performs DMA sync.
    // Raw imports return authoritative plane metadata from the pinned object.
    bool (*pin)(void *, Handle, uint32_t stream, bool deviceWrites, Mapping &, SurfaceLayout *);
    void (*unpin)(void *, Handle, uint32_t stream, const Mapping &);
    void (*complete)(void *, Handle, bool deviceWrote); // Synchronize DMA before notification.
    void (*event)(void *, Event, Result);
};
struct Frame {
    Handle handle;
    uint32_t token, offset, bytes;
    uint64_t timestamp;
    Port port;
};

// A VideoToolbox session adapter. Allocate outside the kernel stack and serialize
// with the HFI workloop. Keep it alive until Closed or until reset has quiesced DMA.
class VtBridge {
public:
    static constexpr uint32_t MaxBuffers = 32;
    static constexpr uint32_t MaxPinnedBytes = 128 * 1024 * 1024;
    VtBridge(Hfi &hfi, SurfaceOps ops) : hfi_(hfi), ops_(ops) {}
    VtBridge(const VtBridge &) = delete;
    VtBridge &operator=(const VtBridge &) = delete;
    Result open(uint64_t nowMs);
    Result configure(const Parameters &);
    Result start(uint64_t nowMs) { return hfi_.start(id_, nowMs); }
    Result queueSurface(Handle, uint64_t timestamp);
    Result queueBitstream(Handle, uint32_t offset, uint32_t bytes, uint64_t timestamp,
                          bool codecConfig = false);
    Result queueInternal(Handle, BufferType);
    Result drain(uint64_t nowMs) { return hfi_.drain(id_, nowMs); }
    Result resumeSettings() { return hfi_.resumeSettings(id_); }
    Result stop(uint64_t nowMs) { return hfi_.stop(id_, nowMs); }
    Result close(uint64_t nowMs) { return hfi_.close(id_, nowMs); }
    Result take(Frame &);
    Result release(uint32_t token);
    uint32_t pinnedBytes() const { return pinned_; }
    SessionState state() const { return hfi_.state(id_); }
private:
    enum class Ownership { Free, Firmware, Ready, Client };
    struct Slot {
        Mapping mapping;
        Frame frame;
        BufferType type;
        Ownership owner;
        bool writes;
        uint32_t capacity;
    };
    static void receiveEvent(void *, Event, Result);
    static bool receiveBuffer(void *, Port, const Buffer &);
    Result submit(Handle, BufferType, uint32_t offset, uint32_t bytes, uint64_t ts, uint32_t flags);
    void retire(Slot &);
    void retireAll();
    Hfi &hfi_;
    SurfaceOps ops_;
    Parameters params_{};
    uint32_t id_{}, pinned_{}, sequence_{}, cursor_{}, queued_{};
    bool configured_{}, faulted_{};
    Slot slots_[MaxBuffers]{};
    uint32_t fifo_[MaxBuffers]{};
};
}
