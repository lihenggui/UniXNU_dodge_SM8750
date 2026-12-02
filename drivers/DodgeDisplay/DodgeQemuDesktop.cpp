// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <kern/task.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>

extern kmod_info_t g_kernel_kmod_info;
extern "C" void gop_init() __asm__("__GLOBAL__sub_I_NativeGOPPresenter.cpp");
extern "C" IOService *native_gop_presenter_create();
extern "C" IOPlatformDevice *dodge_qemu_virtio_nub(const char *, const char *);
extern "C" void vcputc(char);

extern "C" {
volatile uint32_t dodge_qemu_desktop_geometry[3];
volatile uint32_t dodge_qemu_hid_ready;
volatile uint32_t dodge_qemu_hid_errors;
volatile uint32_t dodge_qemu_hid_key_down, dodge_qemu_hid_key_up;
volatile uint32_t dodge_qemu_hid_x, dodge_qemu_hid_y, dodge_qemu_hid_frames;
__attribute__((noinline)) void dodge_qemu_desktop_ready() { __asm__ volatile("" ::: "memory"); }
}

namespace {
constexpr uint16_t queueSize = 32;
constexpr uint32_t featureOK = 8, driverOK = 4, failed = 128;
constexpr uint32_t inputDevice = 18;
constexpr uint16_t keyType = 1, absoluteType = 3, syncType = 0;
constexpr uint16_t keyA = 30;

struct Descriptor { uint64_t address; uint32_t length; uint16_t flags, next; };
struct Completion { uint32_t id, length; };
struct InputEvent { uint16_t type, code; uint32_t value; };
struct InputQueue {
    Descriptor descriptors[queueSize];
    struct { uint16_t flags, index, ring[queueSize], usedEvent; } available;
    struct { uint16_t flags, index; Completion ring[queueSize]; uint16_t availableEvent; } used;
    InputEvent events[queueSize];
};
static_assert(sizeof(InputQueue) <= 4096);
static_assert(sizeof(InputEvent) == 8);

struct Input {
    IOMemoryMap *mapping = nullptr;
    IOBufferMemoryDescriptor *dma = nullptr;
    volatile uint32_t *regs = nullptr;
    volatile InputQueue *queue = nullptr;
    uint16_t consumed = 0;
    bool tablet = false;

    uint32_t read(unsigned offset) const { return regs[offset / sizeof(uint32_t)]; }
    void write(unsigned offset, uint32_t value) const
    {
        regs[offset / sizeof(uint32_t)] = value;
        __asm__ volatile("dsb oshst" ::: "memory");
    }
    void address(unsigned offset, uint64_t physical) const
    {
        write(offset, uint32_t(physical));
        write(offset + 4, uint32_t(physical >> 32));
    }
    bool start(IOService *node, bool isTablet)
    {
        mapping = node->mapDeviceMemoryWithIndex(0, kIOMapInhibitCache);
        if (!mapping || mapping->getLength() < 0x200) return false;
        regs = reinterpret_cast<volatile uint32_t *>(mapping->getVirtualAddress());
        if (!regs || read(0) != 0x74726976 || read(4) != 2 || read(8) != inputDevice) return false;
        auto options = IOOptionBits(kIODirectionInOut) | IOOptionBits(kIOMemoryPhysicallyContiguous);
        dma = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, options, 4096, 4096);
        if (!dma) return false;
        IOByteCount extent = 0;
        const uint64_t physical = dma->getPhysicalSegment(0, &extent);
        auto *memory = static_cast<InputQueue *>(dma->getBytesNoCopy());
        if (!physical || physical % 4096 || extent < 4096 || !memory) return false;
        memset(memory, 0, sizeof(*memory));
        memory->available.flags = 1; // Poll the event queue without MMIO interrupts.
        for (uint16_t index = 0; index < queueSize; ++index) {
            memory->descriptors[index] = {physical + offsetof(InputQueue, events) + index * sizeof(InputEvent),
                                          sizeof(InputEvent), 2, 0};
            memory->available.ring[index] = index;
        }
        memory->available.index = queueSize;
        write(0x70, 0);
        if (read(0x70)) return false;
        write(0x70, 1);
        write(0x70, 3);
        write(0x14, 1);
        if (!(read(0x10) & 1)) return false; // VIRTIO_F_VERSION_1.
        write(0x24, 0);
        write(0x20, 0);
        write(0x24, 1);
        write(0x20, 1);
        write(0x70, 3 | featureOK);
        if (!(read(0x70) & featureOK)) return false;
        write(0x30, 0); // Event queue.
        if (read(0x34) < queueSize || read(0x44)) return false;
        write(0x38, queueSize);
        address(0x80, physical + offsetof(InputQueue, descriptors));
        address(0x90, physical + offsetof(InputQueue, available));
        address(0xa0, physical + offsetof(InputQueue, used));
        __asm__ volatile("dmb osh" ::: "memory");
        write(0x44, 1);
        write(0x70, 3 | featureOK | driverOK);
        if ((read(0x70) & (featureOK | driverOK | failed)) != (featureOK | driverOK)) return false;
        queue = memory;
        tablet = isTablet;
        write(0x50, 0);
        return true;
    }

    bool drain()
    {
        if (!queue) return false;
        const uint16_t used = queue->used.index;
        const uint16_t count = uint16_t(used - consumed);
        if (!count) return true;
        if (count > queueSize) return false;
        __asm__ volatile("dmb oshld" ::: "memory");
        uint16_t available = queue->available.index;
        while (consumed != used) {
            auto &completion = queue->used.ring[consumed % queueSize];
            const uint32_t id = completion.id;
            if (id >= queueSize || completion.length != sizeof(InputEvent)) return false;
            auto &event = queue->events[id];
            const InputEvent sample{event.type, event.code, event.value};
            if (!tablet && sample.type == keyType && sample.code == keyA) {
                if (sample.value == 1) dodge_qemu_hid_key_down = dodge_qemu_hid_key_down + 1;
                if (sample.value == 0) dodge_qemu_hid_key_up = dodge_qemu_hid_key_up + 1;
            }
            if (tablet && sample.type == absoluteType) {
                if (sample.code == 0) dodge_qemu_hid_x = sample.value;
                if (sample.code == 1) dodge_qemu_hid_y = sample.value;
            }
            if (tablet && sample.type == syncType && sample.code == 0)
                dodge_qemu_hid_frames = dodge_qemu_hid_frames + 1;
            queue->available.ring[available++ % queueSize] = uint16_t(id);
            ++consumed;
        }
        __asm__ volatile("dmb oshst" ::: "memory");
        queue->available.index = available;
        __asm__ volatile("dmb oshst" ::: "memory");
        write(0x50, 0);
        return true;
    }
};

Input inputs[2];
IOWorkLoop *inputWorkLoop;

void pollInput(OSObject *, IOTimerEventSource *timer)
{
    if (!inputs[0].drain() || !inputs[1].drain()) {
        dodge_qemu_hid_errors = dodge_qemu_hid_errors + 1;
        return;
    }
    timer->setTimeoutMS(10);
}
}

extern "C" void dodge_qemu_desktop_start()
{
    uint32_t enabled = 0;
    if (!PE_parse_boot_argn("dodge-qemu-desktop", &enabled, sizeof(enabled)) || enabled != 1) return;
    PE_Video video{};
    if (PE_current_console(&video) || !video.v_baseAddr || video.v_depth != 32 || video.v_rotate ||
        !video.v_width || !video.v_height || video.v_width > 16384 || video.v_height > 16384 ||
        video.v_rowBytes < 4 * video.v_width || video.v_rowBytes > UINT64_MAX / video.v_height)
        panic("Dodge QEMU desktop: invalid GOP handoff");

    auto *parent = IOService::getResourceService();
    auto *nub = new IOService;
    auto *range = IODeviceMemory::withRange(video.v_baseAddr, video.v_rowBytes * video.v_height);
    auto *ranges = OSArray::withCapacity(1);
    if (!parent || !nub || !range || !ranges || !nub->init() || !ranges->setObject(range))
        panic("Dodge QEMU desktop: cannot bind GOP memory");
    nub->setName("NativeGOPFramebuffer");
    nub->setDeviceMemory(ranges);
    ranges->release();
    range->release();
    if (!nub->attach(parent) || !nub->start(parent)) panic("Dodge QEMU desktop: cannot publish GOP memory");
    nub->registerService();
    auto handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) panic("Dodge QEMU desktop: cannot register display class");
    gop_init();
    if (OSMetaClass::postModLoad(handle)) panic("Dodge QEMU desktop: display metaclass registration failed");
    auto *presenter = native_gop_presenter_create();
    if (!presenter || !presenter->init() || !presenter->attach(nub) || !presenter->start(nub))
        panic("Dodge QEMU desktop: presenter startup failed");
    presenter->release();
    nub->release();
    dodge_qemu_desktop_geometry[0] = video.v_width;
    dodge_qemu_desktop_geometry[1] = video.v_height;
    dodge_qemu_desktop_geometry[2] = video.v_rowBytes;
    PE_Video console = video;
    console.v_baseAddr |= 1; // initialize_screen expects bit 0 set for a physical address once VM is up.
    PE_initialize_console(&console, kPETextMode);
    PE_initialize_console(nullptr, kPEAcquireScreen);
    PE_initialize_console(nullptr, kPEEnableScreen);
    for (char c : "XNU GOP framebuffer ready\r\n") if (c) vcputc(c);
    __asm__ volatile("dsb oshst" ::: "memory");

    const char *paths[] = {"/arm-io/virtio-input-0", "/arm-io/virtio-input-1"};
    for (unsigned index = 0; index < 2; ++index) {
        auto *device = dodge_qemu_virtio_nub(paths[index], "dodge,qemu-input");
        OSData *role = OSDynamicCast(OSData, device->getProperty("dodge,qemu-input"));
        uint32_t deviceIndex = UINT32_MAX;
        if (role && role->getLength() == sizeof(deviceIndex))
            memcpy(&deviceIndex, role->getBytesNoCopy(), sizeof(deviceIndex));
        if (deviceIndex != index || device->getResources() != kIOReturnSuccess ||
            !inputs[index].start(device, index == 1))
            panic("Dodge QEMU desktop: VirtIO input queue %u startup failed", index);
        device->release();
        dodge_qemu_hid_ready = dodge_qemu_hid_ready | (1U << index);
    }
    inputWorkLoop = IOWorkLoop::workLoop();
    auto *timer = IOTimerEventSource::timerEventSource(parent, pollInput);
    if (!inputWorkLoop || !timer || inputWorkLoop->addEventSource(timer) != kIOReturnSuccess)
        panic("Dodge QEMU desktop: input poll setup failed");
    timer->setTimeoutMS(10);
    timer->release();
    dodge_qemu_desktop_ready();
}
