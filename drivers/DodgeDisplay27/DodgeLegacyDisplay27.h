// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeDisplayFencePll.h"

namespace dodge_display27 {

class DodgeLegacyDisplay27 {
public:
    using Pipeline = DodgeDisplayFencePll;
    using Surface = DodgeDpuScanout::Surface;

    static constexpr uint32_t kBgra = 0x42475241, kOnePlaneBgra = 0x26424741;
    static constexpr int32_t kBadArgument = -536870206; // kIOReturnBadArgument
    static constexpr int32_t kUnsupported = -536870201; // kIOReturnUnsupported

    struct Layout24A446 {
        static constexpr size_t rect0 = 17, rect1 = 81, masks = 984, options = 996,
                                dimensions = 1008, surfaces = 2944, next = 3384, previous = 3392;
        static constexpr size_t current = 6720, head = 6728, tail = 6736, vsyncClients = 6840,
                                surfaceRoot = 6976, defaultSurface = 7000, width = 7152, height = 7156;
        static constexpr size_t requestBytes = previous + sizeof(uint64_t), instanceBytes = 0x1dd8;
    };
    struct Bytes { void *data; size_t size; };
    struct SurfaceInfo {
        Surface surface;
        uint32_t fourcc, planes;
    };
    struct Family {
        void *context;
        // Resolve a live IOSurface and its wired descriptor under the family gate.
        bool (*describeSurface)(void *, uintptr_t, SurfaceInfo &);
    };
    struct Timing {
        // Supplied by the presentation peer. 24A446 has no qualified in-request swap-info offsets.
        uint64_t requestedContinuousNs;
        uint32_t completionWord;
    };
    struct Refresh {
        uint64_t minimumFixed32, minimumAbsolute, maximumFixed32, maximumAbsolute;
    };
    // GopFramebuffer completion payload for presentation peers that consume it.
    // The 24A446 kernel family's optional completion-report method is distinct.
    struct SwapInfo {
        uint32_t swapId, reserved;
        uint64_t words[5];
    };
    static_assert(sizeof(SwapInfo) == 48, "GOP swap-info extent");

    DodgeLegacyDisplay27(DodgeAa569Panel::Io panel, DodgeDpuScanout::Io dpu,
                         DodgeDpuScanout::Route route, DodgeDpuScanout::Tables tables,
                         Pipeline::Hooks hooks, Family family)
        : panel_(panel), scanout_(dpu, route, tables), pipeline_(panel_, scanout_, hooks), family_(family) {}

    bool start(unsigned buffers = 3) { return pipeline_.start({}, buffers); }
    bool stop(bool sleep = false) { return pipeline_.stop(sleep); }
    bool setBrightness(uint32_t level, DodgeAa569Panel::BrightnessBits bits)
    {
        return pipeline_.setBrightness(level, bits);
    }

    bool validateSwap(const void *request, size_t bytes, Timing timing, Pipeline::Request &out) const;
    Pipeline::Submit submitSwap(const void *request, size_t bytes, Timing timing);
    Pipeline &events() { return pipeline_; }

    // Run under the family gate. On success the caller can call the original
    // completeCurrentSwap using the activated head.
    static bool activatePendingSwap(Bytes instance, Bytes request, Bytes nextRequest);
    static bool installDimensions(Bytes instance);
    static Refresh refresh(uint64_t (*nsToAbsolute)(uint64_t));
    static int32_t supportedFrameInfo(uint32_t index, uint32_t *count, char *key, uint32_t *mask);
    static int32_t collectCompletionReports(uint32_t swapId, void *data, uint32_t *count, uint32_t capacity);
    static bool makeSwapInfo(uint32_t swapId, const Pipeline::Completion &completion, SwapInfo &out);

private:
    DodgeAa569Panel panel_;
    DodgeDpuScanout scanout_;
    Pipeline pipeline_;
    Family family_;
};

} // namespace dodge_display27
