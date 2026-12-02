// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeLegacyDisplay27.h"

namespace dodge_display27 {

namespace {
using Abi = DodgeLegacyDisplay27::Layout24A446;
constexpr uint32_t kBackground = 1u << 31, kLayerMask = 0xf;

template <class T>
T load(const void *data, size_t offset)
{
    T value;
    __builtin_memcpy(&value, static_cast<const uint8_t *>(data) + offset, sizeof(value));
    return value;
}

template <class T>
void store(void *data, size_t offset, T value)
{
    __builtin_memcpy(static_cast<uint8_t *>(data) + offset, &value, sizeof(value));
}

bool fullFrame(const void *request, size_t offset)
{
    return !load<uint32_t>(request, offset) && !load<uint32_t>(request, offset + 4) &&
           load<uint32_t>(request, offset + 8) == DodgeAa569Panel::kWidth &&
           load<uint32_t>(request, offset + 12) == DodgeAa569Panel::kHeight;
}

bool requestMasks(const void *request, bool blank)
{
    const uint32_t updated = load<uint32_t>(request, Abi::masks);
    const uint32_t disabled = load<uint32_t>(request, Abi::masks + 4);
    const uint32_t background = load<uint32_t>(request, Abi::masks + 8);
    return updated && !((updated | disabled) & ~(kBackground | kLayerMask)) &&
           !(disabled & ~updated) && (updated & ~disabled) == (blank ? 0u : 1u) &&
           (!(updated & kBackground) ? !background :
            (disabled & kBackground) && background == 0xff000000u);
}
}

bool DodgeLegacyDisplay27::validateSwap(const void *request, size_t bytes, Timing timing,
                                        Pipeline::Request &out) const
{
    static_assert(sizeof(uintptr_t) == 8, "24A446 queue links use 64-bit pointers");
    if (!request || bytes < Layout24A446::requestBytes ||
        load<uint32_t>(request, Abi::dimensions) != DodgeAa569Panel::kWidth ||
        load<uint32_t>(request, Abi::dimensions + 4) != DodgeAa569Panel::kHeight)
        return false;
    for (unsigned i = 0; i < 3; ++i) {
        if (load<uint32_t>(request, Abi::options + i * 4) ||
            load<uintptr_t>(request, Abi::surfaces + (i + 1) * sizeof(uintptr_t)))
            return false;
    }
    const uintptr_t surface = load<uintptr_t>(request, Abi::surfaces);
    if (!requestMasks(request, surface == 0))
        return false;

    SurfaceInfo info = {};
    if (surface) {
        if (!family_.describeSurface || !fullFrame(request, Abi::rect0) || !fullFrame(request, Abi::rect1) ||
            !family_.describeSurface(family_.context, surface, info))
            return false;
        using PixelLayout = DodgeDpuScanout::Layout;
        if (!((info.fourcc == kBgra && !info.planes && info.surface.layout == PixelLayout::LinearBgra8888) ||
              (info.fourcc == kOnePlaneBgra && info.planes <= 1)) || !scanout_.supports(info.surface))
            return false;
    }
    out = {reinterpret_cast<uintptr_t>(request), info.surface, timing.requestedContinuousNs, timing.completionWord};
    return true;
}

DodgeLegacyDisplay27::Pipeline::Submit DodgeLegacyDisplay27::submitSwap(const void *request, size_t bytes,
                                                                       Timing timing)
{
    Pipeline::Request decoded;
    if (!validateSwap(request, bytes, timing, decoded))
        return Pipeline::Submit::Invalid;
    return pipeline_.submit(decoded);
}

bool DodgeLegacyDisplay27::activatePendingSwap(Bytes instance, Bytes request, Bytes nextRequest)
{
    if (!instance.data || instance.size < Abi::instanceBytes || !request.data || request.size < Abi::requestBytes)
        return false;
    const uintptr_t base = reinterpret_cast<uintptr_t>(instance.data);
    const uintptr_t first = reinterpret_cast<uintptr_t>(request.data);
    const uintptr_t next = load<uintptr_t>(request.data, Abi::next);
    const uintptr_t tail = load<uintptr_t>(instance.data, Abi::tail);
    if (load<uintptr_t>(instance.data, Abi::current) || load<uintptr_t>(instance.data, Abi::head) != first ||
        load<uintptr_t>(request.data, Abi::previous) != base + Abi::head)
        return false;
    if (next) {
        if (next == first || next != reinterpret_cast<uintptr_t>(nextRequest.data) ||
            nextRequest.size < Abi::requestBytes || tail == first + Abi::next ||
            load<uintptr_t>(nextRequest.data, Abi::previous) != first + Abi::next)
            return false;
        store(nextRequest.data, Abi::previous, base + Abi::head);
    } else {
        if (nextRequest.data || tail != first + Abi::next)
            return false;
        store(instance.data, Abi::tail, base + Abi::head);
    }
    store(instance.data, Abi::current, first);
    store(instance.data, Abi::head, next);
    return true;
}

bool DodgeLegacyDisplay27::installDimensions(Bytes instance)
{
    if (!instance.data || instance.size < Abi::instanceBytes)
        return false;
    store(instance.data, Abi::width, DodgeAa569Panel::kWidth);
    store(instance.data, Abi::height, DodgeAa569Panel::kHeight);
    return true;
}

DodgeLegacyDisplay27::Refresh DodgeLegacyDisplay27::refresh(uint64_t (*nsToAbsolute)(uint64_t))
{
    const uint64_t fixed = (1ull << 32) / DodgeAa569Panel::kRefreshHz;
    const uint64_t absolute = nsToAbsolute ? nsToAbsolute(DodgeLatchPll::kPeriodNs) : 0;
    return {fixed, absolute, fixed, absolute};
}

int32_t DodgeLegacyDisplay27::supportedFrameInfo(uint32_t, uint32_t *count, char *key, uint32_t *mask)
{
    if (!count || !key || !mask)
        return kBadArgument;
    *count = *mask = 0;
    __builtin_memset(key, 0, 64);
    return kUnsupported;
}

int32_t DodgeLegacyDisplay27::collectCompletionReports(uint32_t, void *, uint32_t *count, uint32_t)
{
    if (count)
        *count = 0;
    return kUnsupported;
}

bool DodgeLegacyDisplay27::makeSwapInfo(uint32_t swapId, const Pipeline::Completion &completion, SwapInfo &out)
{
    if (completion.result != Pipeline::Result::Presented && completion.result != Pipeline::Result::Blanked)
        return false;
    out = {swapId, 0, {completion.continuousNs, 0, completion.requestedContinuousNs,
                      completion.completionWord, 0}};
    return true;
}

} // namespace dodge_display27
