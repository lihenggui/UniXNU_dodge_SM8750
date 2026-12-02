// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "DodgeS3910Geni27.h"

class IOWorkLoop;

namespace dodge::input27 {

struct HidAbi24A446 {
    static constexpr char build[] = "24A446";
    static constexpr unsigned deviceInstanceBytes = 0xd0, deviceSlots = 207;
    static constexpr unsigned deviceReportSlot = 181, deviceReportDiscriminator = 0xd548;
    static constexpr unsigned eventDispatchSlot = 198, eventDriverSlots = 220;
    static constexpr unsigned deviceExpansionOffset = 200, eventServiceExpansionOffset = 192;
    static constexpr unsigned eventDriverExpansionOffset = 256, eventDriverInstanceBytes = 264;
};

enum class HidParent { Device, EventDriver };
struct HidParentFree {
    void (*complete)(void *);
    void (*eventServiceOnly)(void *);
    void (*ioServiceOnly)(void *);
};

// Use in a matched 24A446 subclass free() after its own resource cleanup.
// Every callback is a qualified base free call, never virtual dispatch to
// the subclass. The object must have the full matched parent layout.
void freeHidParent24A446(HidParent, void *object, const HidParentFree &);

struct HidReferences {
    void (*retain)(void *);
    void (*release)(void *);
};

// The native personality supplies typed 24A446 parent calls. Each endpoint
// has an independent lifetime and provider. Calls may reenter the manager or
// acquire the work-loop gate. A start attempt pairs with stop on partial failure.
struct HidEndpoint {
    void *object;
    void *provider;
    bool (*start)(void *, void *);
    void (*stop)(void *, void *);
    bool (*didTerminate)(void *, void *, uint32_t options, bool *defer);
};

struct HidBindings {
    Gate gate;
    HidReferences refs;
    void *workLoop;
    HidEndpoint device;
    HidEndpoint eventDriver;
    bool (*open)(void *device, void *client, uint32_t options);
    void (*close)(void *device, void *client, uint32_t options);
    int (*dispatch)(void *device, void *eventDriver, const void *report, size_t bytes);
};

enum class HidResult : int { Ok = 0, Invalid = -22, Busy = -16, Inactive = -19, Failed = -5 };

class HidLifecycle {
public:
    // Pins work loop, providers and endpoints until manager destruction.
    // An independent owner keeps the manager alive across every public call.
    // Retained endpoints must not own the manager.
    // If the caller holds a recursive gate, heldByCurrentThread must be
    // provided. Outbound calls temporarily release all its current levels.
    explicit HidLifecycle(const HidBindings &);
    ~HidLifecycle();
    HidLifecycle(const HidLifecycle &) = delete;
    HidLifecycle &operator=(const HidLifecycle &) = delete;
    HidResult start();
    HidResult open(void *client, uint32_t options = 0);
    HidResult close(void *client, uint32_t options = 0);
    int dispatch(const void *report, size_t bytes);
    HidResult stop();
    void willTerminate();
    // If a parent defers, it must call completeTermination when ready. The
    // personality should hold its owning reference while an endpoint defers.
    bool didTerminate(uint32_t options, bool &defer);
    void completeTermination(HidParent endpoint);
private:
    HidBindings b_;
    void *client_ = nullptr;
    uint32_t openOptions_ = 0, terminateOptions_ = 0;
    unsigned started_ = 0, notified_ = 0, deferred_ = 0, completed_ = 0;
    bool valid_ = false, calling_ = false, running_ = false;
    bool stopping_ = false, admissionClosed_ = false;
    bool terminating_ = false, terminated_ = false, terminationResult_ = true;
    void lock() const { b_.gate.enter(b_.gate.context); }
    void unlock() const { b_.gate.leave(b_.gate.context); }

    template <typename Action> auto outside(Action action) {
        calling_ = true;
        unsigned depth = 0;
        do {
            unlock();
            ++depth;
        } while (b_.gate.heldByCurrentThread && b_.gate.heldByCurrentThread(b_.gate.context));

        auto restore = [&] {
            while (depth) {
                lock();
                --depth;
            }
            calling_ = false;
        };
        if constexpr (__is_same(decltype(action()), void)) {
            action();
            restore();
        } else {
            auto result = action();
            restore();
            return result;
        }
    }
    void closeClient(uint32_t);
    void drain();
};

// Available in the kernel archive. Uses the pinned XNU IOWorkLoop and
// OSObject interfaces. The personality owns its original HID parent calls.
Gate hidXnuGate(IOWorkLoop &);
HidReferences hidXnuReferences();

// Supplies the native gate, retain/release and report submission. The build
// comes from the selected kernelcache profile. The personality supplies
// qualified parent methods for start, stop, open, close and didTerminate.
bool bindHid24A446(IOWorkLoop &, const char *build, HidBindings &);

} // namespace dodge::input27
