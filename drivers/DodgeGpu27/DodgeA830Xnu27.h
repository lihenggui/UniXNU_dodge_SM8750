// SPDX-License-Identifier: MIT
#pragma once

#ifdef KERNEL
#include "DodgeA830Submit27.h"
#include <IOKit/IOReturn.h>

class IOMemoryDescriptor;

namespace DodgeGpu27 {

// Call from the existing synchronous IOUserClient action under its command
// gate. The kernel supplies the task identity from the calling thread.
// The owning IOUserClient supplies its retained task when opening/closing the
// core client and keeps the platform's BO and queue methods on the same gate.
IOReturn externalMethod(DodgeA830Submit27 &, DodgeA830Submit27::Client &, unsigned selector,
                        const void *input, size_t inputBytes, void *output, size_t outputBytes);
IOReturn importSurfaceId(DodgeA830Submit27 &, DodgeA830Submit27::Client &, uint32_t id,
                         uint64_t iova, unsigned permissions, uint64_t *handle);
IOReturn clientMemoryForType(DodgeA830Submit27 &, const DodgeA830Submit27::Client &, uint32_t type,
                             uint32_t *options, IOMemoryDescriptor **retained);
constexpr uint32_t ManifestStatusFeatures = NativeAdrenoParamsSubmitManifest |
    NativeAdrenoParamsSubmitManifestSeed | NativeAdrenoParamsStatusPage;

} // namespace DodgeGpu27
#endif
