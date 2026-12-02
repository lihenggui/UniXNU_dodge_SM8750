// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "../drivers/DodgeBoardGlue27/DodgeBoardRegistry27.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <memory>

using namespace dodge::board27;

namespace {

template <size_t N>
Property property(const char (&value)[N]) { return {value, N}; }

constexpr char Dodge[] = "J820AP\0oneplus,dodge\0qcom,sm8750";
constexpr char Qemu[] = "J820AP\0qemu,virt";

struct Model {
    struct Mapping { unsigned index; };
    std::array<std::unique_ptr<Mapping>, Count> mappings{};
    uint32_t present = AllSubsystems;
    uint32_t refuse = 0;
    unsigned lookups = 0, maps = 0, unmaps = 0;
    unsigned detachOrder[Count]{};

    RegistryOps ops();
};

uint32_t coldChecks;
uint32_t coldFailure;

bool checkAbsent(Subsystem id) {
    const uint32_t bit = 1u << static_cast<unsigned>(id);
    assert((coldChecks & bit) == 0);
    coldChecks |= bit;
    return (coldFailure & bit) == 0;
}

RegistryOps Model::ops() {
    return {
        this,
        [](void *raw, const Descriptor &entry) -> Node {
            auto &self = *static_cast<Model *>(raw);
            ++self.lookups;
            NodeMatch match(entry);
            for (const auto &node : descriptors()) {
                const uint32_t bit = 1u << static_cast<unsigned>(node.id);
                if (!(self.present & bit)) continue;
                match.consider(&node, {node.compatible, std::strlen(node.compatible) + 1});
            }
            return match.selected();
        },
        [](void *raw, const Descriptor &entry, Node node) {
            auto &self = *static_cast<Model *>(raw);
            const unsigned index = static_cast<unsigned>(entry.id);
            assert(node == &entry && !self.mappings[index]);
            if (self.refuse & (1u << index)) return false;
            self.mappings[index] = std::make_unique<Mapping>(Mapping{index});
            ++self.maps;
            return true;
        },
        [](void *raw, const Descriptor &entry) {
            auto &self = *static_cast<Model *>(raw);
            const unsigned index = static_cast<unsigned>(entry.id);
            assert(self.mappings[index] && self.mappings[index]->index == index);
            self.mappings[index].reset();
            self.detachOrder[self.unmaps++] = index;
        },
        checkAbsent,
    };
}

void checkDescriptors() {
    static const char *const names[] = {
        "Sm8750Platform", "Ufs", "Power", "Security27", "Display27", "Gpu27", "Video27",
        "Input27", "HapticsIr27", "Usb27", "Wifi27", "Bluetooth27", "Baseband27", "Audio27",
        "Sensors27", "Camera27", "NfcFp27",
    };
    static_assert(sizeof(names) / sizeof(names[0]) == Count);
    for (unsigned index = 0; index < Count; ++index) {
        const auto &entry = descriptors()[index];
        assert(static_cast<unsigned>(entry.id) == index);
        assert(!std::strcmp(entry.name, names[index]) && entry.compatible);
    }
}

void checkMatching() {
    assert(isDodge(property(Dodge)));
    assert(!isDodge(property(Qemu)));
    assert(!isDodge(property("oneplus,dodge\0qcom,sm8750-extended")));
    assert(!isDodge(property("oneplus,dodge\0qcom,sm8750\0qemu,virt")));
    assert(!isDodge(property("qcom,sm8750")));
    assert(!isDodge(property("oneplus,dodge")));
    assert(!isDodge(property("oneplus,dodge\0\0qcom,sm8750")));
    assert(!isDodge({Dodge, sizeof(Dodge) - 1}));
    assert(!containsCompatible({Dodge, 1025}, "qcom,sm8750"));
    assert(!containsCompatible(property(Dodge), nullptr));
    assert(isEnabled({}) && isEnabled(property("ok")) && isEnabled(property("okay")));
    assert(!isEnabled(property("disabled")) && !isEnabled(property("reserved")));
    assert(!isEnabled(property("ok\0")) && !isEnabled({"okay", 4}));

    const auto &ufs = descriptors()[static_cast<unsigned>(Subsystem::Ufs)];
    const auto &platform = descriptors()[static_cast<unsigned>(Subsystem::Sm8750Platform)];
    NodeMatch match(ufs);
    match.consider(&ufs, property("qcom,sm8750-ufshc-extra"));
    assert(match.selected() == nullptr);
    match.consider(&platform, property("qcom,ufshc"));
    assert(match.selected() == &platform);
    match.consider(&ufs, property("qcom,sm8750-ufshc\0qcom,ufshc"));
    assert(match.selected() == &ufs);
    match.consider(&platform, property("qcom,sm8750-ufshc"));
    assert(match.selected() == nullptr);
}

void checkRouting() {
    Model model;
    {
        Registry registry(model.ops());
        auto result = registry.start(true, property(Dodge));
        assert(result.registered == Count && result.board == BoardState::Present);
        assert(result.routed == AllSubsystems && result.skipped == 0 && result.failed == 0);
        assert(model.lookups == Count && model.maps == Count && coldChecks == 0);
    }
    assert(model.unmaps == Count);
    for (unsigned index = 0; index < Count; ++index)
        assert(!model.mappings[index] && model.detachOrder[index] == Count - 1 - index);
}

void checkAbsentAndDisabled() {
    Model model;
    Registry registry(model.ops());
    const auto result = registry.start(true, property(Qemu));
    assert(result.registered == Count && result.board == BoardState::Absent);
    assert(result.skipped == AllSubsystems && result.routed == 0 && result.failed == 0);
    assert(coldChecks == AllSubsystems && model.lookups == 0 && model.maps == 0);
    coldChecks = 0;
    const auto disabled = registry.start(false, property(Dodge));
    assert(disabled.registered == Count && disabled.board == BoardState::Disabled);
    assert(disabled.skipped == 0 && disabled.routed == 0 && disabled.failed == 0);
    assert(coldChecks == 0 && model.lookups == 0 && model.maps == 0 && model.unmaps == 0);
}

void checkUfsBootPolicy() {
    Model model;
    Registry registry(model.ops());
    auto blocked = registry.start(true, property(Dodge), {1, 1});
    assert(blocked.registered == Count && blocked.policy.ufs_blocked && blocked.policy.usb_root);
    assert(blocked.routed == (AllSubsystems & ~UfsSubsystem));
    assert(blocked.skipped == UfsSubsystem && blocked.failed == 0);
    assert(model.lookups == Count - 1 && model.maps == Count - 1 && coldChecks == 0);
    assert(!model.mappings[static_cast<unsigned>(Subsystem::Ufs)]);
    assert(model.mappings[static_cast<unsigned>(Subsystem::Usb27)]);

    registry.stop();
    assert(model.unmaps == Count - 1);
    model.unmaps = 0;
    const auto unblocked = registry.start(true, property(Dodge), {0, 1});
    assert(unblocked.registered == Count && !unblocked.policy.ufs_blocked && unblocked.policy.usb_root);
    assert(unblocked.routed == AllSubsystems && unblocked.skipped == 0 && unblocked.failed == 0);
    assert(model.lookups == 2 * Count - 1 && model.maps == 2 * Count - 1 && coldChecks == 0);
    assert(model.mappings[static_cast<unsigned>(Subsystem::Ufs)]);
    assert(model.mappings[static_cast<unsigned>(Subsystem::Usb27)]);
}

void checkPartialFailureAndRestart() {
    Model model;
    model.present = 0xf;
    model.refuse = 0x2;
    coldFailure = 0x10;
    Registry registry(model.ops());
    const auto result = registry.start(true, property(Dodge));
    assert(result.routed == 0xd && result.failed == 0x12 && result.skipped == (AllSubsystems & ~0x1fu));
    assert(coldChecks == (AllSubsystems & ~0xfu) && model.maps == 3);
    const auto disabled = registry.start(false, property(Dodge));
    assert(disabled.board == BoardState::Disabled && model.unmaps == model.maps);
    registry.stop();
    assert(model.unmaps == 3);
    coldChecks = 0;
    coldFailure = 0;
}

} // namespace

int main() {
    checkDescriptors();
    checkMatching();
    checkRouting();
    checkAbsentAndDisabled();
    checkUfsBootPolicy();
    checkPartialFailureAndRestart();
    std::puts("PASS 6 board registry suites");
}
