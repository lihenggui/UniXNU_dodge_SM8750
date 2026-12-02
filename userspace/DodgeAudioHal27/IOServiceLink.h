// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <IOKit/IOKitLib.h>
#include <mach/mach.h>

namespace dodge {
class IOServiceLink {
public:
    ~IOServiceLink() { close(); }
    IOServiceLink() = default;
    IOServiceLink(const IOServiceLink &) = delete;
    IOServiceLink &operator=(const IOServiceLink &) = delete;

    bool open(const char *serviceClass) {
        if (port_)
            return true;
        const io_service_t service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching(serviceClass));
        if (!service)
            return false;
        const auto result = IOServiceOpen(service, mach_task_self(), 0, &port_);
        IOObjectRelease(service);
        if (result != kIOReturnSuccess)
            port_ = IO_OBJECT_NULL;
        return port_ != IO_OBJECT_NULL;
    }
    void close() {
        if (port_)
            IOServiceClose(port_);
        port_ = IO_OBJECT_NULL;
    }
    kern_return_t call(uint32_t selector, const uint64_t *scalars = nullptr, uint32_t count = 0,
                       const void *input = nullptr, size_t inputBytes = 0, void *out = nullptr,
                       size_t *outBytes = nullptr, uint64_t *result = nullptr, uint32_t *resultCount = nullptr) {
        if (!port_)
            return kIOReturnNotOpen;
        return IOConnectCallMethod(port_, selector, scalars, count, input, inputBytes,
                                   result, resultCount, out, outBytes);
    }
private:
    io_connect_t port_ = IO_OBJECT_NULL;
};
}
