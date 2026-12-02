// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/storage/IOBlockStorageDevice.h>
#include <libkern/OSKextLib.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void source_storage_base_init() __asm__("__GLOBAL__sub_I_IOBlockStorageDevice.cpp");
extern "C" void source_storage_virtio_init() __asm__("__GLOBAL__sub_I_NativeVirtioBlock.cpp");
extern "C" void source_storage_ram_init() __asm__("__GLOBAL__sub_I_NativeRamBlock.cpp");
extern "C" bool native_source_root_policies_load();
extern "C" void dodge_qemu_services_start();
extern "C" void dodge_qemu_desktop_start();

static const OSMetaClass *storageParent;

extern "C" const OSMetaClass *native_source_storage_parent()
{
    if (!storageParent) panic("Dodge QEMU storage: original storage family is unavailable");
    return storageParent;
}

static void startDisk(const char *className, IOService *provider)
{
    IOService *disk = OSDynamicCast(IOService, OSMetaClass::allocClassWithName(className));
    if (!disk || !disk->init() || !disk->attach(provider) || !disk->start(provider))
        panic("Dodge QEMU storage: %s failed to start", className);
    disk->release(); // The provider owns the attached service.
}

extern "C" IOPlatformDevice *dodge_qemu_virtio_nub(const char *path, const char *role)
{
    IORegistryEntry *entry = IORegistryEntry::fromPath(path, gIODTPlane);
    OSData *compatible = entry ? OSDynamicCast(OSData, entry->getProperty("compatible")) : nullptr;
    if (!compatible || compatible->getLength() != sizeof("virtio,mmio") ||
        memcmp(compatible->getBytesNoCopy(), "virtio,mmio", sizeof("virtio,mmio")) ||
        !entry->getProperty(role) || !entry->getProperty("dma-coherent"))
        panic("Dodge QEMU storage: invalid MMIO node %s", path);
    IOPlatformDevice *nub = OSDynamicCast(IOPlatformDevice, entry);
    if (nub) {
        nub->retain();
    } else {
        // Preserve the DT links when the platform left a plain registry entry.
        nub = new IOPlatformDevice;
        if (!nub || !nub->init(entry, gIODTPlane))
            panic("Dodge QEMU storage: unable to publish MMIO node %s", path);
    }
    entry->release();
    auto *platform = IOService::getPlatform();
    if (!platform) panic("Dodge QEMU storage: missing platform expert");
    if (!nub->getProvider()) {
        if (!nub->attach(platform))
            panic("Dodge QEMU storage: unable to attach MMIO node %s", path);
        nub->registerService();
    }
    if (nub->getProvider() != platform)
        panic("Dodge QEMU storage: MMIO node %s has the wrong provider", path);
    return nub;
}

extern "C" void dodge_qemu_source_storage_start()
{
    unsigned enabled = 0;
    if (!PE_parse_boot_argn("dodge-qemu-root", &enabled, sizeof(enabled)) || enabled != 1) return;

    IORegistryEntry *bus = IORegistryEntry::fromPath("/arm-io", gIODTPlane);
    OSData *type = bus ? OSDynamicCast(OSData, bus->getProperty("device_type")) : nullptr;
    bool qemu = type && type->getLength() == sizeof("qemu-virt") &&
        !memcmp(type->getBytesNoCopy(), "qemu-virt", sizeof("qemu-virt"));
    OSSafeReleaseNULL(bus);
    if (!qemu) panic("Dodge QEMU storage: virtual platform is required");

    OSReturn status = OSKextLoadKextWithIdentifier("com.apple.iokit.IOStorageFamily");
    if (status != kOSReturnSuccess) panic("Dodge QEMU storage: IOStorageFamily load failed %x", status);
    const OSSymbol *name = OSSymbol::withCString("IOBlockStorageDevice");
    storageParent = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
    OSSafeReleaseNULL(name);
    if (!storageParent || storageParent->getClassSize() != sizeof(IOBlockStorageDevice))
        panic("Dodge QEMU storage: original IOBlockStorageDevice size differs from the source class");

    if (!native_source_root_policies_load()) panic("Dodge QEMU storage: root policy authentication failed");
    status = OSKextLoadKextWithIdentifier("com.apple.filesystems.apfs");
    if (status != kOSReturnSuccess) panic("Dodge QEMU storage: APFS load failed %x", status);

    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) panic("Dodge QEMU storage: cannot begin metaclass registration");
    source_storage_base_init();
    source_storage_virtio_init();
    source_storage_ram_init();
    status = OSMetaClass::postModLoad(handle);
    if (status != kOSReturnSuccess) panic("Dodge QEMU storage: metaclass registration failed %x", status);

    IOService *platform = IOService::getPlatform();
    if (!platform) panic("Dodge QEMU storage: missing platform expert");
    const char *paths[] = {"/arm-io/virtio-mmio-0", "/arm-io/virtio-mmio-1", "/arm-io/virtio-mmio-2"};
    for (unsigned index = 0; index < sizeof(paths) / sizeof(paths[0]); ++index) {
        const char *role = index == 0 ? "dodge,qemu-store" : "dodge,qemu-verified-root";
        auto *nub = dodge_qemu_virtio_nub(paths[index], role);
        if (index != 0) startDisk("NativeVirtioBlock", nub);
        nub->release();
    }
    startDisk("NativeRamBlock", platform);
    dodge_qemu_desktop_start();
    dodge_qemu_services_start();
}
