// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBoardRegistry27.h"

namespace dodge::board27 {
namespace {

constexpr Descriptor Table[] = {
    {Subsystem::Sm8750Platform, "Sm8750Platform", "qcom,sm8750-gcc", "qcom,sun-gcc"},
    {Subsystem::Ufs, "Ufs", "qcom,sm8750-ufshc", "qcom,ufshc"},
    {Subsystem::Power, "Power", "oplus,mms_gauge", "qcom,pmic-glink"},
    {Subsystem::Security27, "Security27", "qcom,trng", nullptr},
    {Subsystem::Display27, "Display27", "qcom,sm8750-mdss", "qcom,mdss_mdp"},
    {Subsystem::Gpu27, "Gpu27", "qcom,adreno-gpu-gen8-0-1", "qcom,kgsl-3d0"},
    {Subsystem::Video27, "Video27", "qcom,sm8750-vidc", "qcom,kera-vidc"},
    {Subsystem::Input27, "Input27", "synaptics,tcm-spi-hbp", nullptr},
    {Subsystem::HapticsIr27, "HapticsIr27", "qcom,pmih010x-swr-haptics", "oplus,kookong_ir_spi"},
    {Subsystem::Usb27, "Usb27", "qcom,dwc-usb3-msm", "snps,dwc3"},
    {Subsystem::Wifi27, "Wifi27", "qcom,cnss-peach", nullptr},
    {Subsystem::Bluetooth27, "Bluetooth27", "qcom,peach-bt", nullptr},
    {Subsystem::Baseband27, "Baseband27", "qcom,sun-modem-pas", nullptr},
    {Subsystem::Audio27, "Audio27", "qcom,sun-adsp-pas", "qcom,kera-adsp-pas"},
    {Subsystem::Sensors27, "Sensors27", "oplus,sensor-devinfo", "qcom,sun-slpi-pas"},
    {Subsystem::Camera27, "Camera27", "qcom,cam-req-mgr", "qcom,cam-cpas"},
    {Subsystem::NfcFp27, "NfcFp27", "nxp,sn-vbat", "oplus,fp_spi"},
};

constexpr bool ordered() {
    for (unsigned index = 0; index < Count; ++index)
        if (static_cast<unsigned>(Table[index].id) != index) return false;
    return true;
}
static_assert(sizeof(Table) / sizeof(Table[0]) == Count && Count == 17 && ordered());

bool equal(const char *data, size_t size, const char *expected) {
    for (size_t index = 0; index < size; ++index)
        if (expected[index] == '\0' || expected[index] != data[index]) return false;
    return expected[size] == '\0';
}

} // namespace

const Descriptor (&descriptors())[Count] { return Table; }

bool containsCompatible(Property property, const char *compatible) {
    constexpr size_t MaxCompatibleBytes = 1024;
    if (!property.data || !property.size || property.size > MaxCompatibleBytes || !compatible)
        return false;
    const auto *bytes = static_cast<const char *>(property.data);
    bool found = false;
    for (size_t begin = 0; begin < property.size;) {
        size_t end = begin;
        while (end < property.size && bytes[end]) ++end;
        if (begin == end || end == property.size) return false;
        found |= equal(bytes + begin, end - begin, compatible);
        begin = end + 1;
    }
    return found;
}

bool isDodge(Property root) {
    return containsCompatible(root, "qcom,sm8750") && containsCompatible(root, "oneplus,dodge") &&
           !containsCompatible(root, "qemu,virt");
}

bool isEnabled(Property status) {
    if (!status.data) return status.size == 0;
    if (status.size != 3 && status.size != 5) return false;
    const auto *bytes = static_cast<const char *>(status.data);
    return bytes[status.size - 1] == '\0' &&
           equal(bytes, status.size - 1, status.size == 3 ? "ok" : "okay");
}

void NodeMatch::consider(Node node, Property compatible) {
    if (containsCompatible(compatible, descriptor_.compatible)) {
        multiplePrimary_ |= primary_ != nullptr;
        primary_ = node;
    } else if (containsCompatible(compatible, descriptor_.alternate)) {
        multipleAlternate_ |= alternate_ != nullptr;
        alternate_ = node;
    }
}

Node NodeMatch::selected() const {
    if (primary_) return multiplePrimary_ ? nullptr : primary_;
    return multipleAlternate_ ? nullptr : alternate_;
}

Result Registry::start(bool enabled, Property root, BootPolicy policy) {
    stop();
    result_.registered = Count;
    result_.policy = policy;
    result_.board = !enabled ? BoardState::Disabled : isDodge(root) ? BoardState::Present : BoardState::Absent;
    if (!enabled) return result_;
    for (const auto &entry : Table) {
        const uint32_t bit = 1u << static_cast<unsigned>(entry.id);
        if (entry.id == Subsystem::Ufs && policy.ufs_blocked) {
            result_.skipped |= UfsSubsystem;
            continue;
        }
        Node node = result_.board == BoardState::Present && ops_.find ? ops_.find(ops_.context, entry) : nullptr;
        if (node) {
            if (ops_.attach && ops_.detach && ops_.attach(ops_.context, entry, node))
                result_.routed |= bit;
            else
                result_.failed |= bit;
        } else if (ops_.checkAbsent && ops_.checkAbsent(entry.id)) {
            result_.skipped |= bit;
        } else {
            result_.failed |= bit;
        }
    }
    return result_;
}

void Registry::stop() {
    for (unsigned index = Count; index != 0; --index) {
        const auto &entry = Table[index - 1];
        if (result_.routed & (1u << (index - 1))) ops_.detach(ops_.context, entry);
    }
    result_ = {};
}

} // namespace dodge::board27
