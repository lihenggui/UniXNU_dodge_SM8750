// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeUsbDwc327.h"

namespace dodge::usb27 {

struct Bytes { const uint8_t *data; size_t size; };

struct CompositeIdentity {
    const char *serial;
    uint8_t serialLength;
    // Optional function descriptor chain for platform-owned interfaces 1+.
    // The platform supplies the endpoints and speed-specific descriptors.
    Bytes extraFunctions;
};

Result compositeDescriptor(const SetupPacket &, Speed, const CompositeIdentity &,
                           uint8_t *out, size_t capacity, size_t &written);

enum class MuxProtocol : uint32_t { Version = 0, Control = 1, Setup = 2, Tcp = 6 };
enum class MuxState : uint8_t { Offline, Version, Setup, Ready, Fault };
struct MuxFrame {
    MuxProtocol protocol;
    Bytes payload;
    uint16_t txSequence, rxSequence;
};
enum class FrameResult { NeedMore, Frame, Invalid, Offline };
constexpr uint16_t kLockdownPort = 62078;

// Device-side USB wire protocol. Storage is borrowed until disconnect or the
// next feed. Native usbmux/lockdownd owns TCP, pairing, trust and session TLS.
class MuxSession {
public:
    Result connect(uint8_t *storage, size_t capacity, bool deviceConfigured);
    void disconnect();
    FrameResult feed(Bytes input, size_t &consumed, MuxFrame &);
    Result versionReply(uint8_t *, size_t capacity, size_t &written);
    Result encode(MuxProtocol, Bytes payload, uint8_t *, size_t capacity, size_t &written);
    MuxState state() const { return state_; }
    uint32_t version() const { return version_; }

private:
    uint8_t *storage_ = nullptr;
    size_t capacity_ = 0, used_ = 0;
    MuxState state_ = MuxState::Offline;
    uint32_t version_ = 0;
    uint16_t tx_ = 0, peer_ = 0xffff;
};

// Lockdown plist framing on a mux TCP stream. The caller performs plist
// serialization and service authorization and owns any unconsumed bytes.
FrameResult decodeLockdown(Bytes input, Bytes &plist, size_t &consumed);
Result encodeLockdown(Bytes plist, uint8_t *out, size_t capacity, size_t &written);

} // namespace dodge::usb27
