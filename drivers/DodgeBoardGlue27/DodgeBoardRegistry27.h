// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::board27 {

enum class Subsystem : uint8_t {
    Sm8750Platform, Ufs, Power, Security27, Display27, Gpu27, Video27, Input27,
    HapticsIr27, Usb27, Wifi27, Bluetooth27, Baseband27, Audio27, Sensors27,
    Camera27, NfcFp27, Count
};
constexpr unsigned Count = static_cast<unsigned>(Subsystem::Count);
constexpr uint32_t AllSubsystems = (1u << Count) - 1;
constexpr uint32_t UfsSubsystem = 1u << static_cast<unsigned>(Subsystem::Ufs);

struct Property {
    const void *data;
    size_t size;
};

bool containsCompatible(Property, const char *);
bool isDodge(Property root);
bool isEnabled(Property status);

struct Descriptor {
    Subsystem id;
    const char *name;
    const char *compatible;
    const char *alternate;
};
const Descriptor (&descriptors())[Count];

using Node = const void *; // Borrowed from the immutable runtime ADT.

class NodeMatch {
public:
    explicit NodeMatch(const Descriptor &descriptor) : descriptor_(descriptor) {}
    void consider(Node, Property compatible);
    Node selected() const;

private:
    const Descriptor &descriptor_;
    Node primary_ = nullptr, alternate_ = nullptr;
    bool multiplePrimary_ = false, multipleAlternate_ = false;
};

struct RegistryOps {
    void *context;
    Node (*find)(void *, const Descriptor &);
    bool (*attach)(void *, const Descriptor &, Node);
    void (*detach)(void *, const Descriptor &);
    bool (*checkAbsent)(Subsystem);
};

enum class BoardState : uint32_t { Disabled, Absent, Present };

struct BootPolicy {
    uint32_t ufs_blocked = 0;
    uint32_t usb_root = 0;
};

struct Result {
    uint32_t registered;
    BoardState board;
    uint32_t skipped;
    uint32_t routed;
    uint32_t failed;
    BootPolicy policy;
};
static_assert(sizeof(Result) == 28);

class Registry {
public:
    explicit Registry(RegistryOps ops) : ops_(ops) {}
    Registry(const Registry &) = delete;
    Registry &operator=(const Registry &) = delete;
    ~Registry() { stop(); }

    Result start(bool enabled, Property root, BootPolicy policy = {});
    void stop();

private:
    RegistryOps ops_;
    Result result_{};
};

} // namespace dodge::board27
