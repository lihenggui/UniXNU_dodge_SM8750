// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeHidLifecycle27.h"

#if defined(DODGE_INPUT27_XNU)
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOHIDDeviceTypes.h>
#include <ptrauth.h>
#include <libkern/c++/OSObject.h>
class IOHIDDevice;
#endif

namespace dodge::input27 {
namespace {

bool valid(const HidEndpoint &e) {
    return e.object && e.provider && e.start && e.stop && e.didTerminate;
}

} // namespace

void freeHidParent24A446(HidParent parent, void *object, const HidParentFree &free) {
    // The original free bodies dereference their own expansion before a
    // null check. Allocation occurs before that layer acquires resources.
    auto hasExpansion = [object](unsigned offset) {
        uint64_t expansion = 0;
        __builtin_memcpy(&expansion, static_cast<const uint8_t *>(object) + offset, sizeof(expansion));
        return expansion != 0;
    };
    if (parent == HidParent::Device) {
        if (hasExpansion(HidAbi24A446::deviceExpansionOffset)) free.complete(object);
        else free.ioServiceOnly(object);
    } else if (hasExpansion(HidAbi24A446::eventDriverExpansionOffset)) {
        free.complete(object);
    } else if (hasExpansion(HidAbi24A446::eventServiceExpansionOffset)) {
        free.eventServiceOnly(object);
    } else {
        free.ioServiceOnly(object);
    }
}

HidLifecycle::HidLifecycle(const HidBindings &b) : b_(b) {
    valid_ = b_.gate.enter && b_.gate.leave && b_.refs.retain && b_.refs.release && b_.workLoop &&
        valid(b_.device) && valid(b_.eventDriver) && b_.open && b_.close && b_.dispatch;
    if (!valid_) return;
    b_.refs.retain(b_.workLoop);
    b_.refs.retain(b_.device.provider);
    b_.refs.retain(b_.device.object);
    b_.refs.retain(b_.eventDriver.provider);
    b_.refs.retain(b_.eventDriver.object);
}

HidLifecycle::~HidLifecycle() {
    if (!valid_) return;
    stop();
    b_.refs.release(b_.eventDriver.object);
    b_.refs.release(b_.eventDriver.provider);
    b_.refs.release(b_.device.object);
    b_.refs.release(b_.device.provider);
    b_.refs.release(b_.workLoop);
}

void HidLifecycle::closeClient(uint32_t options) {
    void *client = client_;
    if (!client) return;
    client_ = nullptr;
    outside([&] {
        b_.close(b_.device.object, client, options);
        b_.refs.release(client);
    });
}

void HidLifecycle::drain() {
    if (calling_ || !stopping_) return;
    closeClient(openOptions_);
    const HidEndpoint *endpoints[] = {&b_.device, &b_.eventDriver};
    for (;;) {
        if (terminating_ && !terminated_) {
            // Mark each outbound call before dropping the gate so nested
            // didTerminate and synchronous completion cannot notify it twice.
            for (unsigned i = 2; i > 0; --i) {
                unsigned bit = 1u << (i - 1);
                if (!(started_ & bit) || (notified_ & bit)) continue;
                notified_ |= bit;
                const auto &ep = *endpoints[i - 1];
                bool localDefer = false;
                bool result = outside([&] { return ep.didTerminate(ep.object, ep.provider, terminateOptions_, &localDefer); });
                terminationResult_ = terminationResult_ && result;
                if (localDefer && !(completed_ & bit)) deferred_ |= bit;
            }
            if (deferred_) return;
            terminated_ = true;
        }
        if (!started_) break;
        unsigned index = (started_ & 2) ? 1 : 0;
        started_ &= ~(1u << index);
        const auto &ep = *endpoints[index];
        outside([&] { ep.stop(ep.object, ep.provider); });
        // An endpoint can request termination while its stop callback runs.
    }
    stopping_ = false;
}

HidResult HidLifecycle::start() {
    if (!valid_) return HidResult::Invalid;
    lock();
    HidResult result = HidResult::Busy;
    if (admissionClosed_) {
        result = HidResult::Inactive;
    } else if (!calling_ && !stopping_) {
        result = HidResult::Ok;
        if (!running_) {
            const HidEndpoint *endpoints[] = {&b_.device, &b_.eventDriver};
            for (unsigned i = 0; i < 2; ++i) {
                const auto &ep = *endpoints[i];
                started_ |= 1u << i;
                bool ok = outside([&] { return ep.start(ep.object, ep.provider); });
                if (!ok || stopping_ || admissionClosed_) {
                    if (!ok) stopping_ = true;
                    result = ok ? HidResult::Inactive : HidResult::Failed;
                    break;
                }
            }
            running_ = result == HidResult::Ok;
        }
    }
    drain();
    unlock();
    return result;
}

HidResult HidLifecycle::open(void *client, uint32_t options) {
    if (!valid_ || !client) return HidResult::Invalid;
    lock();
    HidResult result = HidResult::Inactive;
    if (running_) {
        if (calling_ || client_) {
            result = HidResult::Busy;
        } else {
            bool ok = outside([&] {
                b_.refs.retain(client);
                if (b_.open(b_.device.object, client, options)) return true;
                b_.refs.release(client);
                return false;
            });
            if (ok) {
                client_ = client;
                openOptions_ = options;
            }
            result = !running_ ? HidResult::Inactive : ok ? HidResult::Ok : HidResult::Failed;
        }
    }
    drain();
    unlock();
    return result;
}

HidResult HidLifecycle::close(void *client, uint32_t options) {
    if (!valid_ || !client) return HidResult::Invalid;
    lock();
    HidResult result = HidResult::Inactive;
    if (calling_) {
        result = HidResult::Busy;
    } else if (client_ == client) {
        closeClient(options);
        result = HidResult::Ok;
    }
    drain();
    unlock();
    return result;
}

int HidLifecycle::dispatch(const void *report, size_t bytes) {
    if (!valid_ || !report || !bytes) return int(HidResult::Invalid);
    lock();
    int result = int(HidResult::Inactive);
    if (running_) {
        result = calling_ ? int(HidResult::Busy) : outside([&] {
            return b_.dispatch(b_.device.object, b_.eventDriver.object, report, bytes);
        });
    }
    drain();
    unlock();
    return result;
}

HidResult HidLifecycle::stop() {
    if (!valid_) return HidResult::Invalid;
    lock();
    running_ = false;
    stopping_ = true;
    drain();
    auto result = stopping_ ? HidResult::Busy : HidResult::Ok;
    unlock();
    return result;
}

void HidLifecycle::willTerminate() {
    if (!valid_) return;
    lock();
    admissionClosed_ = true;
    running_ = false;
    unlock();
}

bool HidLifecycle::didTerminate(uint32_t options, bool &defer) {
    defer = false;
    if (!valid_) return false;
    lock();
    if (!terminating_) {
        terminateOptions_ = options;
        terminating_ = true;
        admissionClosed_ = true;
        running_ = false;
        stopping_ = true;
    }
    drain();
    bool pending = !terminated_ || stopping_;
    bool result = pending || terminationResult_;
    unlock();
    defer = pending;
    return result;
}

void HidLifecycle::completeTermination(HidParent endpoint) {
    unsigned index = static_cast<unsigned>(endpoint);
    if (!valid_ || index > 1) return;
    lock();
    unsigned bit = 1u << index;
    if (notified_ & bit) {
        completed_ |= bit;
        deferred_ &= ~bit;
        drain();
    }
    unlock();
}

#if defined(DODGE_INPUT27_XNU)
namespace {
// Take inherited member pointers in the derived access context. The pointers
// still target IOWorkLoop and work with the actual work loop supplied by IOKit.
class GateAccess : public IOWorkLoop {
public:
    static void lock(void *p) { (static_cast<IOWorkLoop *>(p)->*&GateAccess::closeGate)(); }
    static void unlock(void *p) { (static_cast<IOWorkLoop *>(p)->*&GateAccess::openGate)(); }
};

int dispatchXnuReport(void *device, void *eventDriver, const void *data, size_t size) {
    auto *service = static_cast<IOService *>(device);
    auto *driver = static_cast<IOService *>(eventDriver);
    if (service->isInactive() || driver->isInactive()) return kIOReturnNotReady;

    constexpr unsigned vptrDiscriminator = 0xcda1; // OSMetaClassBase on 24A446.
    const uintptr_t *vptr = nullptr;
    __builtin_memcpy(&vptr, device, sizeof(vptr));
    auto tableModifier = ptrauth_blend_discriminator(device, vptrDiscriminator);
    auto rawTable = ptrauth_strip(vptr, ptrauth_key_process_independent_data);
    if (!rawTable || ptrauth_sign_unauthenticated(rawTable, ptrauth_key_process_independent_data,
                                                  tableModifier) != vptr)
        return kIOReturnUnsupported;
    const auto *table = ptrauth_auth_data(vptr, ptrauth_key_process_independent_data, tableModifier);

    const auto *slot = table + HidAbi24A446::deviceReportSlot;
    auto modifier = ptrauth_blend_discriminator(slot, HidAbi24A446::deviceReportDiscriminator);
    auto signedEntry = reinterpret_cast<const void *>(*slot);
    auto raw = ptrauth_strip(signedEntry, ptrauth_key_function_pointer);
    if (!raw || ptrauth_sign_unauthenticated(raw, ptrauth_key_function_pointer, modifier) != signedEntry)
        return kIOReturnUnsupported;

    auto report = IOBufferMemoryDescriptor::withBytes(data, size, kIODirectionNone);
    if (!report) return kIOReturnNoMemory;
    using HandleReport = IOReturn (*)(IOHIDDevice *, IOMemoryDescriptor *, IOHIDReportType, IOOptionBits);
    const void *authenticated = ptrauth_auth_and_resign(signedEntry, ptrauth_key_function_pointer, modifier,
        ptrauth_key_function_pointer, ptrauth_type_discriminator(HandleReport));
    HandleReport submit;
    static_assert(sizeof(submit) == sizeof(authenticated));
    __builtin_memcpy(&submit, &authenticated, sizeof(submit));
    auto result = submit(static_cast<IOHIDDevice *>(device), report, kIOHIDReportTypeInput, 0);
    report->release();
    return result;
}
} // namespace

Gate hidXnuGate(IOWorkLoop &loop) {
    return {&loop, GateAccess::lock, GateAccess::unlock,
        [](void *p) { return static_cast<IOWorkLoop *>(p)->inGate(); }};
}

HidReferences hidXnuReferences() {
    return {
        [](void *p) { static_cast<OSObject *>(p)->retain(); },
        [](void *p) { static_cast<OSObject *>(p)->release(); }
    };
}

namespace {
bool checkedParent(IOService &service, const char *name, unsigned size) {
    for (auto *meta = service.getMetaClass(); meta; meta = meta->getSuperClass()) {
        if (!strcmp(meta->getClassName(), name)) return meta->getClassSize() == size;
    }
    return false;
}
} // namespace

bool bindHid24A446(IOWorkLoop &loop, const char *build, HidBindings &bindings) {
    auto *device = static_cast<IOService *>(bindings.device.object);
    auto *driver = static_cast<IOService *>(bindings.eventDriver.object);
    if (!build || strcmp(build, HidAbi24A446::build) || !device || !driver ||
        !checkedParent(*device, "IOHIDDevice", HidAbi24A446::deviceInstanceBytes) ||
        !checkedParent(*driver, "IOHIDEventDriver", HidAbi24A446::eventDriverInstanceBytes)) return false;
    bindings.gate = hidXnuGate(loop);
    bindings.refs = hidXnuReferences();
    bindings.workLoop = &loop;
    bindings.dispatch = dispatchXnuReport;
    return true;
}
#endif

} // namespace dodge::input27
