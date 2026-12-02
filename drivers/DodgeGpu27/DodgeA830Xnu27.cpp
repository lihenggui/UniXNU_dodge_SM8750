// SPDX-License-Identifier: MIT
#include "DodgeA830Xnu27.h"

#ifdef KERNEL
#include <kern/task.h>

namespace DodgeGpu27 {
namespace {
Task callingTask()
{
    task_t caller = current_task();
    return caller && caller != kernel_task ? reinterpret_cast<Task>(caller) : 0;
}

IOReturn toIOReturn(Result result)
{
    switch (result) {
    case Result::Ok: return kIOReturnSuccess;
    case Result::NoHardware: return kIOReturnNoDevice;
    case Result::Unsupported: return kIOReturnUnsupported;
    case Result::Invalid: return kIOReturnBadArgument;
    case Result::Denied: case Result::Alias: return kIOReturnNotPermitted;
    case Result::Busy: return kIOReturnBusy;
    case Result::Capacity: return kIOReturnNoResources;
    case Result::Timeout: return kIOReturnTimeout;
    case Result::Fault: return kIOReturnAborted;
    case Result::NotReady: return kIOReturnNotReady;
    case Result::Stale: return kIOReturnNotFound;
    }
    return kIOReturnError;
}
}

IOReturn externalMethod(DodgeA830Submit27 &gpu, DodgeA830Submit27::Client &client, unsigned selector,
                        const void *input, size_t bytes, void *output, size_t outBytes)
{
    return toIOReturn(gpu.dispatch(client, callingTask(), selector, input, bytes, output, outBytes));
}

IOReturn importSurfaceId(DodgeA830Submit27 &gpu, DodgeA830Submit27::Client &client, uint32_t id,
                         uint64_t iova, unsigned permissions, uint64_t *handle)
{
    return toIOReturn(gpu.importSurface(client, callingTask(), id, iova, permissions, handle));
}

IOReturn clientMemoryForType(DodgeA830Submit27 &gpu, const DodgeA830Submit27::Client &client,
                             uint32_t type, uint32_t *options, IOMemoryDescriptor **memory)
{
    if (memory) *memory = nullptr;
    if (!options || !memory) return kIOReturnBadArgument;
    StatusMapping mapping{};
    const auto result = gpu.mapStatus(client, callingTask(), type, &mapping);
    if (result == Result::Ok) {
        *options = mapping.options;
        *memory = static_cast<IOMemoryDescriptor *>(mapping.descriptor);
    }
    return toIOReturn(result);
}

} // namespace DodgeGpu27
#endif
