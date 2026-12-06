// SPDX-License-Identifier: BSD-2-Clause-Patent
// Deferred metaclass registration & host-mode startup for DodgeUsbXhciHost27.
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <kern/thread.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" bool dodge_usb_xhci_bring_up(void);
extern "C" bool dodge_usb_xhci_publish(void);
extern "C" void dodge_usb_xhci_log_status(void);
extern "C" void dodge_usb_xhci_static_init(void) __asm__("__GLOBAL__sub_I_DodgeUsbXhciHost27.cpp");

namespace {

void usbHostWorker(void *, wait_result_t) {
    IOLog("DodgeUsbXhci: worker starting (waiting for AppleUSBXHCI kext)\n");
    OSReturn loaded = kOSReturnError;
    for (unsigned attempt = 0; attempt < 40; ++attempt) {
        loaded = OSKextLoadKextWithIdentifier("com.apple.driver.usb.AppleUSBXHCI");
        if (loaded == kOSReturnSuccess || loaded == kOSKextReturnStartStopError) break;
        IOSleep(100);
    }
    IOLog("DodgeUsbXhci: load AppleUSBXHCI -> %#x\n", static_cast<unsigned>(loaded));
    if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) {
        thread_terminate(current_thread());
        return;
    }
    if (!dodge_usb_xhci_bring_up()) {
        IOLog("DodgeUsbXhci: hardware bring-up failed\n");
        thread_terminate(current_thread());
        return;
    }
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        IOLog("DodgeUsbXhci: OSMetaClass::preModLoad failed\n");
        thread_terminate(current_thread());
        return;
    }
    dodge_usb_xhci_static_init();
    if (OSMetaClass::postModLoad(handle) != kOSReturnSuccess) {
        IOLog("DodgeUsbXhci: OSMetaClass::postModLoad failed\n");
        thread_terminate(current_thread());
        return;
    }
    if (dodge_usb_xhci_publish()) {
        for (unsigned i = 0; i < 12; ++i) {
            IOSleep(2500);
            dodge_usb_xhci_log_status();
        }
    }
    thread_terminate(current_thread());
}

} // namespace

extern "C" void dodge_usb_xhci_probe(void) {
    unsigned enabled = 1;
    PE_parse_boot_argn("usb", &enabled, sizeof(enabled));
    if (!enabled) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(usbHostWorker, nullptr, &thread) == KERN_SUCCESS) {
        thread_deallocate(thread);
    }
}
