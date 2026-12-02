// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeCamssCci27.h"

namespace dodge::camera27 {

enum class PixelFormat { Nv12, Raw10, Raw16 };

struct Format {
    PixelFormat pixel;
    uint32_t width, height;
};

struct Surface {
    uint32_t ioSurfaceId;
    uint64_t allocationBytes;
    uint64_t uvOffset;
    uint32_t stride, uvStride;
};

struct Lease {
    uint8_t index;
    uint64_t token;
};

struct Frame {
    Slot slot;
    Format format;
    Surface surface;
    uint64_t timestampNs, sequence;
    Lease lease;
};

// Serialize with the IFE completion handler. The caller owns IOSurface references and
// DMA mappings for the entire configuration. Only Free or unleased Ready surfaces are reused.
class FrameRing {
public:
    static constexpr size_t Capacity = 4;
    FrameRing() = default;
    FrameRing(const FrameRing &) = delete;
    FrameRing &operator=(const FrameRing &) = delete;
    Result configure(Format format, const Surface *surfaces, size_t count);
    Result reserve(Lease &lease, Surface &surface);
    Result complete(Lease lease, Slot slot, uint64_t timestampNs);
    Result cancel(Lease lease);
    Result acquire(Frame &frame);
    Result release(Lease lease);
    void flush(); // Call after IFE has stopped and drained all completion callbacks.
    uint64_t dropped() const { return dropped_; }

private:
    enum class State { Free, Dma, Ready, Client };
    struct Entry {
        State state;
        uint64_t token, sequence, timestampNs;
        Slot slot;
        Surface surface;
    };

    size_t oldest() const;
    Entry *match(Lease lease, State state);
    Entry entries_[Capacity]{};
    Format format_{};
    size_t count_{};
    uint64_t token_{}, sequence_{}, dropped_{};
};

enum class ExposureMode { Auto, Manual };
enum class FocusMode { Auto, Locked, Manual };
struct Controls {
    ExposureMode exposure;
    uint32_t exposureUs, iso;
    FocusMode focus;
    uint16_t focusPosition;
};
struct ControlLimits {
    uint32_t minExposureUs, maxExposureUs, minIso, maxIso;
};

// Userspace adapter contract. publish borrows the lease until it returns. For
// asynchronous CoreMedia samples use acquire/release and keep the lease until
// the client returns its IOSurface. Callbacks are serialized and non-reentrant.
struct MediaEndpoint {
    void *context;
    Result (*publish)(void *, const Frame &);
    Result (*controls)(void *, Slot, const Controls &);
    void (*availability)(void *, Slot, bool);
};

class AvCaptureBridge {
public:
    AvCaptureBridge(Camss &camss, MediaEndpoint endpoint, ControlLimits limits)
        : camss_(camss), endpoint_(endpoint), limits_(limits) {}
    AvCaptureBridge(const AvCaptureBridge &) = delete;
    AvCaptureBridge &operator=(const AvCaptureBridge &) = delete;
    Result open(Slot slot, Format format, const Surface *surfaces, size_t count);
    Result close();
    Result queueIfe(Lease &lease, Surface &surface);
    Result ifeCompleted(Lease lease, uint64_t timestampNs);
    Result ifeFailed(Lease lease);
    Result setControls(const Controls &controls);
    Result publishNext();
    Result acquire(Frame &frame);
    Result release(Lease lease) { return ring_.release(lease); }
    uint64_t dropped() const { return ring_.dropped(); }

private:
    Camss &camss_;
    MediaEndpoint endpoint_;
    ControlLimits limits_;
    FrameRing ring_;
    Slot slot_{};
    bool ownsSlot_{}, open_{};
};

} // namespace dodge::camera27
