// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBoardXnu27.h"
#include "DodgeUserClients27.h"
#include "DodgeAdtAuditInput27.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <libkern/libkern.h>
#include <libkern/crypto/sha2.h>
#include <libkern/c++/OSData.h>
#include <pexpert/device_tree.h>
#include <pexpert/pexpert.h>

namespace dodge::board27 {
bool checkAbsent(Subsystem);

namespace {

struct BootProof {
    Result result;
    uint32_t mmioMaps;
    uint32_t mmioReads;
    uint32_t mmioWrites;
    uint32_t runs;
    uint32_t adtNodesMatched;
    uint32_t adtBytes;
    uint32_t services;
    uint32_t adtCpusMatched;
};
static_assert(sizeof(BootProof) == 60);
static_assert(sizeof(DodgeAdtAuditLayout) / sizeof(DodgeAdtAuditLayout[0]) == Count);

BootPolicy bootPolicy() {
    unsigned ufsBlock = 0, usbRoot = 0;
    PE_parse_boot_argn("dodge-ufs-block", &ufsBlock, sizeof(ufsBlock));
    PE_parse_boot_argn("dodge-usb-root", &usbRoot, sizeof(usbRoot));
    return {ufsBlock == 1, usbRoot == 1};
}

Property property(Node node, const char *name) {
    const void *value = nullptr;
    unsigned size = 0;
    if (!node || SecureDTGetProperty(static_cast<DTEntry>(node), name, &value, &size) != kSuccess)
        return {};
    return {value, size};
}

bool sameProperty(Property a, const OSData *b) {
    return a.data ? b && a.size == b->getLength() && !memcmp(a.data, b->getBytesNoCopy(), a.size) : !b;
}

Node findNode(Node root, const Descriptor &descriptor) {
    constexpr unsigned MaxDepth = 16;
    constexpr unsigned MaxNodes = 4096;
    // One iterator per active scope lets us discard disabled subtrees without
    // recursive calls or assumptions about the bootloader's child names.
    OpaqueDTEntryIterator scopes[MaxDepth];
    unsigned depth = 0, visited = 0;
    NodeMatch match(descriptor);
    if (SecureDTInitEntryIterator(static_cast<DTEntry>(root), &scopes[0]) != kSuccess)
        return nullptr;
    for (;;) {
        DTEntry node;
        const int result = SecureDTIterateEntries(&scopes[depth], &node);
        if (result == kIterationDone) {
            if (depth == 0) break;
            --depth;
            continue;
        }
        if (result != kSuccess || ++visited > MaxNodes) return nullptr;
        if (!isEnabled(property(node, "status"))) continue;
        match.consider(node, property(node, "compatible"));
        if (depth + 1 == MaxDepth ||
            SecureDTInitEntryIterator(node, &scopes[++depth]) != kSuccess)
            return nullptr;
    }
    return match.selected();
}

uint32_t auditProductionTree(DTEntry virtualRoot, uint32_t &auditedBytes, uint32_t &auditedCpus) {
    if (!containsCompatible(property(virtualRoot, "compatible"), "qemu,virt")) return 0;
    const Property blob = property(virtualRoot, "dodge-production-adt");
    if (!blob.data || blob.size != DodgeAdtAuditBytes) return 0;
    // SecureDT accepts a search point inside the live tree's bounds. Verify
    // the complete packaged blob before handing an opaque property to it.
    SHA256_CTX hash;
    uint8_t digest[32];
    SHA256_Init(&hash);
    SHA256_Update(&hash, blob.data, blob.size);
    SHA256_Final(digest, &hash);
    if (memcmp(digest, DodgeAdtAuditSha256, sizeof(digest))) return 0;

    const auto productionRoot = static_cast<DTEntry>(blob.data);
    DTEntry container = nullptr;
    if (!isDodge(property(productionRoot, "compatible")) ||
        SecureDTLookupEntry(productionRoot, "/dodge-hardware", &container) != kSuccess)
        return 0;
    uint64_t ram = 0;
    const Property installed = property(container, "dodge-installed-ram");
    if (installed.size != sizeof(ram)) return 0;
    memcpy(&ram, installed.data, sizeof(ram));
    if (ram != (24ull << 30)) return 0;

    DTEntry cpus = nullptr, psci = nullptr;
    if (SecureDTLookupEntry(productionRoot, "/cpus", &cpus) != kSuccess ||
        SecureDTLookupEntry(productionRoot, "/psci", &psci) != kSuccess)
        return 0;
    const Property cpuOn = property(psci, "cpu-on");
    uint32_t function = 0;
    if (cpuOn.size != sizeof(function) || !containsCompatible(property(psci, "method"), "smc")) return 0;
    memcpy(&function, cpuOn.data, sizeof(function));
    if (function != 0xc4000003) return 0;

    OpaqueDTEntryIterator children;
    if (SecureDTInitEntryIterator(cpus, &children) != kSuccess) return 0;
    DTEntry cpu = nullptr;
    for (unsigned index = 0; index < sizeof(DodgeAdtAuditCpuAffinities) / sizeof(uint32_t); ++index) {
        if (SecureDTIterateEntries(&children, &cpu) != kSuccess) return 0;
        const Property reg = property(cpu, "reg");
        uint32_t mpidr = 0;
        if (reg.size != sizeof(mpidr) || !isEnabled(property(cpu, "status")) ||
            !containsCompatible(property(cpu, "device_type"), "cpu") ||
            !containsCompatible(property(cpu, "state"), index ? "waiting" : "running") ||
            !containsCompatible(property(cpu, "enable-method"), "psci"))
            return 0;
        memcpy(&mpidr, reg.data, sizeof(mpidr));
        if (mpidr != DodgeAdtAuditCpuAffinities[index]) return 0;
        ++auditedCpus;
    }
    if (SecureDTIterateEntries(&children, &cpu) != kIterationDone) return 0;

    uint32_t matched = 0;
    for (const auto &entry : descriptors()) {
        DTEntry node = nullptr;
        if (SecureDTLookupEntry(container, entry.name, &node) != kSuccess ||
            findNode(container, entry) != node)
            continue;
        const Property compatible = property(node, "compatible");
        const auto &layout = DodgeAdtAuditLayout[static_cast<unsigned>(entry.id)];
        const Property resources[] = {
            property(node, "reg"), property(node, "interrupts"), property(node, "smmu-stream"),
        };
        if (compatible.size != strlen(entry.compatible) + 1 ||
            !containsCompatible(compatible, entry.compatible) ||
            resources[0].size != layout.reg || resources[1].size != layout.interrupts ||
            resources[2].size != layout.streams)
            continue;
        SHA256_Init(&hash);
        for (const auto &resource : resources)
            if (resource.size) SHA256_Update(&hash, resource.data, resource.size);
        SHA256_Final(digest, &hash);
        if (!memcmp(digest, layout.sha256, sizeof(digest))) ++matched;
    }
    auditedBytes = static_cast<uint32_t>(blob.size);
    return matched;
}

} // namespace

extern "C" {
__attribute__((used)) BootProof dodge_board_glue27_boot_proof;
}

#define super IOService
OSDefineMetaClassAndStructors(DodgeBoardGlue27, IOService)

bool DodgeBoardGlue27::start(IOService *provider) {
    DTEntry root = nullptr;
    if (!super::start(provider) || SecureDTLookupEntry(nullptr, "/", &root) != kSuccess ||
        !isDodge(property(root, "compatible"))) return false;
    root_ = root;

    registry_ = new (registryStorage_) Registry({
        this,
        [](void *context, const Descriptor &entry) {
            return findNode(static_cast<DodgeBoardGlue27 *>(context)->root_, entry);
        },
        [](void *context, const Descriptor &entry, Node node) {
            auto &self = *static_cast<DodgeBoardGlue27 *>(context);
            if (!self.setProperty(entry.name, true)) return false;
            self.routes_[static_cast<unsigned>(entry.id)] = node;
            return true;
        },
        [](void *context, const Descriptor &entry) {
            auto &self = *static_cast<DodgeBoardGlue27 *>(context);
            self.routes_[static_cast<unsigned>(entry.id)] = nullptr;
            self.removeProperty(entry.name);
        },
        checkAbsent,
    });
    dodge_board_glue27_boot_proof.result = registry_->start(true, property(root, "compatible"), bootPolicy());
    registerService();
    return true;
}

void DodgeBoardGlue27::clearRegistry() {
    if (registry_) {
        registry_->~Registry();
        registry_ = nullptr;
    }
    root_ = nullptr;
}

void DodgeBoardGlue27::stop(IOService *provider) {
    clearRegistry();
    super::stop(provider);
}

void DodgeBoardGlue27::free() {
    clearRegistry();
    super::free();
}
#undef super

bool DodgeBoardGlue27::matches(Subsystem id, IOService *provider) const {
    const unsigned index = static_cast<unsigned>(id);
    if (!provider || provider->isInactive() || !provider->inPlane(gIODTPlane) || index >= Count)
        return false;
    const Node node = routes_[index];
    if (!node) return false;
    const auto compatible = provider->copyProperty("compatible");
    const auto status = provider->copyProperty("status");
    const auto reg = provider->copyProperty("reg");
    const auto *statusData = OSDynamicCast(OSData, status);
    const auto *regData = OSDynamicCast(OSData, reg);
    const bool same = (!status || (statusData &&
           isEnabled({statusData->getBytesNoCopy(), statusData->getLength()}))) &&
           sameProperty(property(node, "compatible"), OSDynamicCast(OSData, compatible)) &&
           (!reg || regData) && sameProperty(property(node, "reg"), regData);
    if (compatible) compatible->release();
    if (status) status->release();
    if (reg) reg->release();
    return same;
}

IOReturn DodgeBoardGlue27::map(Subsystem id, IOService *provider, unsigned range, MmioWindow &window) {
    if (window.mapping_) return kIOReturnBusy;
    if (!matches(id, provider)) return kIOReturnNotReady;
    IOMemoryDescriptor *memory = provider->getDeviceMemoryWithIndex(range);
    if (!memory || memory->getLength() < 4 || memory->getLength() > UINT32_MAX)
        return kIOReturnBadArgument;
    __atomic_add_fetch(&dodge_board_glue27_boot_proof.mmioMaps, 1, __ATOMIC_RELAXED);
    auto mapping = memory->createMappingInTask(kernel_task, 0, kIOMapAnywhere | kIOMapInhibitCache);
    if (!mapping) return kIOReturnNoResources;
    if (!mapping->getVirtualAddress() || (mapping->getVirtualAddress() & 3) ||
        mapping->getLength() != memory->getLength()) {
        mapping->release();
        return kIOReturnNoResources;
    }
    window.bytes_ = static_cast<uint32_t>(mapping->getLength());
    window.mapping_ = mapping;
    return kIOReturnSuccess;
}

void MmioWindow::reset() {
    if (mapping_) mapping_->release();
    mapping_ = nullptr;
    bytes_ = 0;
}

bool MmioWindow::valid(uint32_t offset) const {
    return mapping_ && !(offset & 3) && offset <= bytes_ && 4 <= bytes_ - offset;
}

uint32_t MmioWindow::read(void *context, uint32_t offset) {
    const auto &window = *static_cast<MmioWindow *>(context);
    if (!window.valid(offset)) return UINT32_MAX;
    __atomic_add_fetch(&dodge_board_glue27_boot_proof.mmioReads, 1, __ATOMIC_RELAXED);
    const auto address = window.mapping_->getVirtualAddress() + offset;
    const uint32_t value = *reinterpret_cast<volatile uint32_t *>(address);
    sm8750::deviceBarrier();
    return value;
}

void MmioWindow::write(void *context, uint32_t offset, uint32_t value) {
    const auto &window = *static_cast<MmioWindow *>(context);
    if (!window.valid(offset)) return;
    __atomic_add_fetch(&dodge_board_glue27_boot_proof.mmioWrites, 1, __ATOMIC_RELAXED);
    const auto address = window.mapping_->getVirtualAddress() + offset;
    sm8750::deviceBarrier();
    *reinterpret_cast<volatile uint32_t *>(address) = value;
    sm8750::deviceBarrier();
}

void MmioWindow::delay(void *, unsigned us) { IODelay(us); }

sm8750::Mmio MmioWindow::callbacks() {
    return mapping_ ? sm8750::Mmio{this, bytes_, read, write, delay} : sm8750::Mmio{};
}

IOReturn DodgeBoardGlue27::installInterrupt(Subsystem id, IOService *provider, int source,
                                          OSObject *owner, IOInterruptEventSource::Action action,
                                          IOWorkLoop *loop, IOInterruptEventSource *&out) {
    if (out || !owner || !action || !loop || source < 0) return kIOReturnBadArgument;
    if (!matches(id, provider)) return kIOReturnNotReady;
    int type = 0;
    const auto result = provider->getInterruptType(source, &type);
    if (result != kIOReturnSuccess) return result;
    auto event = IOInterruptEventSource::interruptEventSource(owner, action, provider, source);
    if (!event) return kIOReturnNoResources;
    const auto status = loop->addEventSource(event);
    if (status != kIOReturnSuccess) {
        event->release();
        return status;
    }
    event->enable();
    out = event;
    return kIOReturnSuccess;
}

void DodgeBoardGlue27::removeInterrupt(IOWorkLoop *loop, IOInterruptEventSource *event) {
    event->disable();
    loop->removeEventSource(event);
    event->release();
}

sm8750::Status DodgeBoardGlue27::clock(sm8750::ClockController &controller, sm8750::Branch branch,
                                     bool enable, unsigned polls) {
    if (!root_) return sm8750::Status::uninitialized;
    return enable ? controller.enable(branch, polls) : controller.disable(branch, polls);
}

sm8750::Status DodgeBoardGlue27::gpio(sm8750::Tlmm &controller, unsigned pin, bool &level) {
    return root_ ? controller.read(pin, level) : sm8750::Status::uninitialized;
}

} // namespace dodge::board27

extern "C" void dodge_usb_xhci_probe(void) __attribute__((weak));

extern "C" void dodge_board_glue27_init() {
    using namespace dodge::board27;
    auto &proof = dodge_board_glue27_boot_proof;
    if (proof.runs) return;
    proof.runs = 1;

    unsigned enabled = 1;
    PE_parse_boot_argn("dodge-drivers", &enabled, sizeof(enabled));
    unsigned audit = 0;
    PE_parse_boot_argn("dodge-adt-audit", &audit, sizeof(audit));
    const auto policy = bootPolicy();
    if (policy.ufs_blocked)
        IOLog("DodgeBoardGlue27: internal UFS probe blocked by dodge-ufs-block=1\n");
    DTEntry root = nullptr;
    if (enabled) (void)SecureDTLookupEntry(nullptr, "/", &root);
    const Property compatible = property(root, "compatible");
    if (!enabled || !isDodge(compatible)) {
        Registry registry({nullptr, nullptr, nullptr, nullptr, checkAbsent});
        proof.result = registry.start(enabled != 0, compatible, policy);
        if (!enabled)
            IOLog("DodgeBoardGlue27: 17/17 subsystems registered; probes disabled\n");
        else if (proof.result.skipped == AllSubsystems)
            IOLog("DodgeBoardGlue27: 17/17 subsystems registered; hardware=absent (QEMU/virt graceful skip)\n");
        else
            IOLog("DodgeBoardGlue27: hardware=absent; failed cold probes=0x%x\n", proof.result.failed);
        if (enabled) {
            if (audit == 1)
                proof.adtNodesMatched = auditProductionTree(root, proof.adtBytes, proof.adtCpusMatched);
            proof.services = dodge_user_clients27_register();
        }
        return;
    }

    IOService *parent = IOService::getServiceRoot();
    auto *service = new DodgeBoardGlue27;
    bool started = false;
    if (service) {
        if (parent && service->init() && service->attach(parent)) {
            started = service->start(parent);
            if (!started) service->detach(parent);
        }
        service->release();
    }
    if (!started) {
        const uint32_t guarded = policy.ufs_blocked ? UfsSubsystem : 0;
        proof.result = {Count, BoardState::Present, guarded, 0, AllSubsystems & ~guarded, policy};
    }
    IOLog("DodgeBoardGlue27: %u/17 subsystems registered; hardware=present routed=0x%x skipped=0x%x failed=0x%x\n",
          proof.result.registered, proof.result.routed, proof.result.skipped, proof.result.failed);
    proof.services = dodge_user_clients27_register();
    if (policy.usb_root && dodge_usb_xhci_probe) dodge_usb_xhci_probe();
}
