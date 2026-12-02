// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <kern/task.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include "OriginalAESABI.h"

extern kmod_info_t g_kernel_kmod_info;
extern "C" void aes_init() __asm__("__GLOBAL__sub_I_NativeAES.cpp");
extern "C" void key_store_init() __asm__("__GLOBAL__sub_I_NativeKeyStoreEvents.cpp");
extern "C" IOService *native_keyevents_allocate();

namespace {
uint64_t guestIdentity;
uint32_t guestLockState;
bool keyStoreEnabled;

uint64_t readGuestIdentity()
{
    uint64_t identity = 0;
    IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
    OSData *value = chosen ? OSDynamicCast(OSData, chosen->getProperty("unique-chip-id")) : nullptr;
    if (value && value->getLength() == sizeof(identity))
        memcpy(&identity, value->getBytesNoCopy(), sizeof(identity));
    OSSafeReleaseNULL(chosen);
    return identity;
}

void startProvider(IOService *service, IOService *parent, const char *name)
{
    if (!service || !parent || !service->init() || !service->attach(parent) || !service->start(parent))
        panic("Dodge QEMU services: %s failed to start", name);
}
}

extern "C" {
volatile uint32_t native_aks_calls, native_aks_opens, native_aks_refused;
volatile uint32_t dodge_qemu_aks_selector;
volatile int32_t dodge_qemu_aks_result = kIOReturnNotReady;
volatile uint32_t dodge_qemu_aes_899_roundtrip;
volatile int32_t dodge_qemu_aks_per_user[2] = {kIOReturnNotReady, kIOReturnNotReady};
__attribute__((noinline)) void dodge_qemu_services_ready() { __asm__ volatile("" ::: "memory"); }

bool native_aks_state_enabled() { return keyStoreEnabled; }
uint32_t native_aks_lock_state() { return guestLockState; }
void native_keyevents_open_refused() { __atomic_add_fetch(&native_aks_refused, 1, __ATOMIC_RELAXED); }
void native_aks_opened() { __atomic_add_fetch(&native_aks_opens, 1, __ATOMIC_RELAXED); }
void native_aks_call(uint32_t selector, int32_t result)
{
    __atomic_store_n(&dodge_qemu_aks_selector, selector, __ATOMIC_RELAXED);
    __atomic_store_n(&dodge_qemu_aks_result, result, __ATOMIC_RELAXED);
    __atomic_add_fetch(&native_aks_calls, 1, __ATOMIC_RELAXED);
}
size_t native_aks_device_id(uint8_t *out, size_t capacity)
{
    if (!keyStoreEnabled || !out || capacity < sizeof(guestIdentity)) return 0;
    memcpy(out, &guestIdentity, sizeof(guestIdentity));
    return sizeof(guestIdentity);
}

// Called after the QEMU platform and its signed root policy are established.
void dodge_qemu_services_start()
{
    uint32_t aks = 0;
    PE_parse_boot_argn("aks", &aks, sizeof(aks));
    guestIdentity = readGuestIdentity();
    keyStoreEnabled = aks == 1 && guestIdentity &&
        PE_parse_boot_argn("aks-sls", &guestLockState, sizeof(guestLockState)) && guestLockState == 3;

    OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOCryptoAcceleratorFamily");
    if (status) panic("Dodge QEMU services: IOCryptoAcceleratorFamily load failed %x", status);
    const OSSymbol *parentName = OSSymbol::withCString("IOAESAccelerator");
    const OSMetaClass *parent = parentName ? OSMetaClass::getMetaClassWithName(parentName) : nullptr;
    OSSafeReleaseNULL(parentName);
    if (!parent || parent->getClassSize() != 0x120)
        panic("Dodge QEMU services: the original AES superclass is unavailable");
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) panic("Dodge QEMU services: cannot register the virtual service classes");
    aes_init();
    if (keyStoreEnabled) key_store_init();
    status = OSMetaClass::postModLoad(handle);
    if (status) panic("Dodge QEMU services: metaclass registration failed %x", status);

    auto *aes = static_cast<IOAESAccelerator *>(OSDynamicCast(IOService, OSMetaClass::allocClassWithName("NativeAES")));
    startProvider(aes, IOService::getResourceService(), "SoftwareAES");
    IOService *store = keyStoreEnabled ? native_keyevents_allocate() : nullptr;
    if (store) {
        startProvider(store, IOService::getPlatform(), "AppleKeyStoreState");
    } else if (keyStoreEnabled) {
        panic("Dodge QEMU services: AppleKeyStoreState allocation failed");
    }

    uint32_t test = 0;
    if (store && PE_parse_boot_argn("dodge-qemu-smp-test", &test, sizeof(test)) && test == 1) {
        uint8_t clear[16] = "QEMU AES 0x899";
        uint8_t sealed[16]{}, decoded[16]{};
        IOAESKeyData key{128, {}, 0x899};
        IOAESIV encryptIV{}, decryptIV{};
        if (aes->isKeySupported(key.selector) &&
            !aes->performAES(clear, sealed, kernel_task, sizeof(clear), &encryptIV, IOAESEncrypt, &key, nullptr, nullptr) &&
            !aes->performAES(sealed, decoded, kernel_task, sizeof(clear), &decryptIV, IOAESDecrypt, &key, nullptr, nullptr) &&
            memcmp(clear, sealed, sizeof(clear)) && !memcmp(decoded, clear, sizeof(clear)))
            dodge_qemu_aes_899_roundtrip = 1;
        IOUserClient *client = nullptr;
        if (store->newUserClient(kernel_task, nullptr, 0, &client) == kIOReturnSuccess && client) {
            uint64_t perUser = uint64_t(int64_t(-501));
            uint8_t output[160]{};
            for (unsigned index = 0; index < 2; ++index) {
                IOExternalMethodArguments args{};
                args.scalarInput = &perUser;
                args.scalarInputCount = 1;
                args.structureOutput = output;
                args.structureOutputSize = sizeof(output);
                dodge_qemu_aks_per_user[index] = client->externalMethod(index == 0 ? 17 : 35, &args, nullptr, nullptr, nullptr);
            }
            client->clientClose();
            client->release();
        }
    }
    OSSafeReleaseNULL(store);
    aes->release();
    dodge_qemu_services_ready();
}
}
