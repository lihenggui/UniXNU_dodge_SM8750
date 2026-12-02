// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUsbLockdown27.h"

namespace dodge::usb27 {
namespace {
constexpr uint32_t kMuxMagic = 0xfeedface;
constexpr size_t kMuxLimit = 65536, kPlistLimit = 1024 * 1024;
constexpr uint8_t kDeviceHs[] = {18, 1, 0, 2, 0, 0, 0, 64, 0xac, 5, 0xab, 0x12, 0, 1, 1, 2, 3, 1};
constexpr uint8_t kDeviceSs[] = {18, 1, 0, 3, 0, 0, 0, 9,  0xac, 5, 0xab, 0x12, 0, 1, 1, 2, 3, 1};
constexpr uint8_t kQualifier[] = {10, 6, 0, 2, 0, 0, 0, 64, 1, 0};
constexpr uint8_t kBos[] = {5, 15, 22, 0, 2, 7, 16, 2, 2, 0, 0, 0, 10, 16, 3, 0, 0x0c, 0, 2, 0, 0, 0};
constexpr uint8_t kLanguage[] = {4, 3, 9, 4};

uint16_t be16(const uint8_t *p) {
    return uint16_t((uint16_t(p[0]) << 8) | p[1]);
}
uint32_t be32(const uint8_t *p) {
    return (uint32_t(be16(p)) << 16) | be16(p + 2);
}
void put16(uint8_t *p, uint16_t value) {
    p[0] = uint8_t(value >> 8);
    p[1] = uint8_t(value);
}
void put32(uint8_t *p, uint32_t value) {
    put16(p, uint16_t(value >> 16));
    put16(p + 2, uint16_t(value));
}

void moveBytes(uint8_t *out, const uint8_t *in, size_t count) {
    if (uintptr_t(out) <= uintptr_t(in)) {
        for (size_t i = 0; i < count; ++i) out[i] = in[i];
    } else {
        while (count) {
            --count;
            out[count] = in[count];
        }
    }
}

bool interfaces(Bytes extra, uint8_t &count) {
    count = 1;
    if (extra.size > 4096 || (extra.size && !extra.data)) return false;
    if (extra.size && (extra.size < 2 || (extra.data[1] != 4 && extra.data[1] != 11))) return false;
    for (size_t offset = 0; offset < extra.size;) {
        const auto *p = extra.data + offset;
        if (extra.size - offset < 2 || p[0] < 2 || p[0] > extra.size - offset) return false;
        if (p[1] == 4) {
            if (p[0] < 9 || !p[2]) return false;
            if (!p[3]) {
                if (count == 255 || p[2] != count) return false;
                ++count;
            } else if (p[2] != count - 1) return false;
        }
        if (p[1] == 5 && (p[0] < 7 || (p[2] & 0x7f) <= 1)) return false;
        offset += p[0];
    }
    return !extra.size || count > 1;
}

Result copyDescriptor(Bytes bytes, uint16_t requested, uint8_t *out, size_t capacity, size_t &written) {
    const size_t count = bytes.size < requested ? bytes.size : requested;
    if (count > capacity || (count && !out)) return Result::Full;
    moveBytes(out, bytes.data, count);
    written = count;
    return Result::Ok;
}

bool validTcp(Bytes data) {
    if (data.size < 20) return false;
    const unsigned length = (data.data[12] >> 4) * 4u;
    return length >= 20 && length <= data.size && be16(data.data) && be16(data.data + 2);
}
} // namespace

Result compositeDescriptor(const SetupPacket &setup, Speed speed, const CompositeIdentity &identity,
                           uint8_t *out, size_t capacity, size_t &written) {
    written = 0;
    if (setup.type != 0x80 || setup.request != 6 || (speed != Speed::High && speed != Speed::Super))
        return Result::Invalid;
    const unsigned type = setup.value >> 8, index = setup.value & 255;
    const bool ss = speed == Speed::Super;
    if (type != 3 && (index || setup.index)) return Result::Invalid;
    if (type == 1) return copyDescriptor({ss ? kDeviceSs : kDeviceHs, sizeof kDeviceHs}, setup.length, out, capacity, written);
    if (type == 6 && !ss)
        return copyDescriptor({kQualifier, sizeof kQualifier}, setup.length, out, capacity, written);
    if (type == 15 && ss) return copyDescriptor({kBos, sizeof kBos}, setup.length, out, capacity, written);
    if (type == 2) {
        uint8_t interfacesCount;
        if (!interfaces(identity.extraFunctions, interfacesCount)) return Result::Invalid;
        uint8_t config[44] = {9, 2, 0, 0, interfacesCount, 1, 0, 0x80, 50,
                              9, 4, 0, 0, 2, 0xff, 0xfe, 2, 0};
        size_t first = 18;
        constexpr uint8_t endpoints[] = {0x01, 0x81};
        for (uint8_t address : endpoints) {
            const uint8_t ep[] = {7, 5, address, 2, 0, uint8_t(ss ? 4 : 2), 0, 6, 48, 0, 0, 0, 0};
            const size_t count = ss ? sizeof ep : 7;
            moveBytes(config + first, ep, count);
            first += count;
        }
        const size_t total = first + identity.extraFunctions.size;
        config[2] = uint8_t(total);
        config[3] = uint8_t(total >> 8);
        if (ss) config[8] = 13;
        const size_t count = total < setup.length ? total : setup.length;
        if (count > capacity || (count && !out)) return Result::Full;
        const size_t head = first < count ? first : count;
        if (count > head) moveBytes(out + head, identity.extraFunctions.data, count - head);
        moveBytes(out, config, head);
        written = count;
        return Result::Ok;
    }
    if (type != 3) return Result::Invalid;
    if (!index && !setup.index)
        return copyDescriptor({kLanguage, sizeof kLanguage}, setup.length, out, capacity, written);
    if (setup.index != 0x0409 || index < 1 || index > 3) return Result::Invalid;
    const char *text = index == 1 ? "Apple Inc." : index == 2 ? "iPad" : identity.serial;
    const size_t length = index == 1 ? 10 : index == 2 ? 4 : identity.serialLength;
    if (!text || !length || length > 126) return Result::Invalid;
    uint8_t utf16[254]{};
    utf16[0] = uint8_t(2 + 2 * length);
    utf16[1] = 3;
    for (size_t i = 0; i < length; ++i) {
        if (text[i] < 0x20 || text[i] > 0x7e) return Result::Invalid;
        utf16[2 + 2 * i] = uint8_t(text[i]);
    }
    return copyDescriptor({utf16, utf16[0]}, setup.length, out, capacity, written);
}

Result MuxSession::connect(uint8_t *storage, size_t capacity, bool configured) {
    if (state_ != MuxState::Offline) return Result::Busy;
    if (!configured) return Result::Unavailable;
    if (!storage || capacity < 20 || capacity > kMuxLimit) return Result::Invalid;
    storage_ = storage;
    capacity_ = capacity;
    state_ = MuxState::Version;
    return Result::Ok;
}

void MuxSession::disconnect() {
    *this = {};
}

FrameResult MuxSession::feed(Bytes input, size_t &consumed, MuxFrame &frame) {
    consumed = 0;
    frame = {};
    if (state_ == MuxState::Offline) return FrameResult::Offline;
    if (state_ == MuxState::Fault) return FrameResult::Invalid;
    if ((input.size && !input.data) || (state_ == MuxState::Version && version_)) return FrameResult::Invalid;
    const size_t header = version_ < 2 ? 8 : 16;
    const auto gather = [&](size_t target) {
        const size_t available = input.size - consumed;
        const size_t missing = target - used_;
        const size_t count = available < missing ? available : missing;
        if (count) moveBytes(storage_ + used_, input.data + consumed, count);
        used_ += count;
        consumed += count;
        return used_ == target;
    };
    if (used_ < 8 && !gather(8)) return FrameResult::NeedMore;
    const size_t length = be32(storage_ + 4);
    const auto protocol = MuxProtocol(be32(storage_));
    if (length < header || length > capacity_) goto malformed;
    if (!gather(length)) return FrameResult::NeedMore;
    if (header == 16 && be32(storage_ + 8) != kMuxMagic) goto malformed;
    frame = {protocol, {storage_ + header, length - header},
             header == 16 ? be16(storage_ + 12) : uint16_t(0),
             header == 16 ? be16(storage_ + 14) : uint16_t(0)};
    if (state_ == MuxState::Version) {
        if (protocol != MuxProtocol::Version || frame.payload.size != 12) goto malformed;
        version_ = be32(frame.payload.data);
        if ((version_ != 1 && version_ != 2) || be32(frame.payload.data + 8)) goto malformed;
    } else if (state_ == MuxState::Setup) {
        if (protocol != MuxProtocol::Setup || frame.payload.size != 1 || frame.payload.data[0] != 7)
            goto malformed;
        state_ = MuxState::Ready;
    } else if (protocol != MuxProtocol::Control &&
               (protocol != MuxProtocol::Tcp || !validTcp(frame.payload))) goto malformed;
    if (header == 16) peer_ = frame.txSequence;
    used_ = 0;
    return FrameResult::Frame;

malformed:
    state_ = MuxState::Fault;
    used_ = 0;
    frame = {};
    return FrameResult::Invalid;
}

Result MuxSession::versionReply(uint8_t *out, size_t capacity, size_t &written) {
    written = 0;
    if (state_ != MuxState::Version || !version_) return Result::Unavailable;
    if (!out || capacity < 20) return Result::Full;
    put32(out, 0);
    put32(out + 4, 20);
    put32(out + 8, version_);
    put32(out + 12, 0);
    put32(out + 16, 0);
    written = 20;
    state_ = version_ == 2 ? MuxState::Setup : MuxState::Ready;
    return Result::Ok;
}

Result MuxSession::encode(MuxProtocol protocol, Bytes payload, uint8_t *out, size_t capacity, size_t &written) {
    written = 0;
    if (state_ != MuxState::Ready) return Result::Unavailable;
    const size_t header = version_ == 2 ? 16 : 8;
    if (payload.size > kMuxLimit - header || (payload.size && !payload.data) ||
        (protocol != MuxProtocol::Control && (protocol != MuxProtocol::Tcp || !validTcp(payload))))
        return Result::Invalid;
    if (!out || capacity < header + payload.size) return Result::Full;
    moveBytes(out + header, payload.data, payload.size);
    put32(out, uint32_t(protocol));
    put32(out + 4, uint32_t(header + payload.size));
    if (header == 16) {
        put32(out + 8, kMuxMagic);
        put16(out + 12, tx_++);
        put16(out + 14, peer_);
    }
    written = header + payload.size;
    return Result::Ok;
}

FrameResult decodeLockdown(Bytes input, Bytes &plist, size_t &consumed) {
    plist = {};
    consumed = 0;
    if (input.size && !input.data) return FrameResult::Invalid;
    if (input.size < 4) return FrameResult::NeedMore;
    const size_t length = be32(input.data);
    if (!length || length > kPlistLimit) return FrameResult::Invalid;
    if (input.size - 4 < length) return FrameResult::NeedMore;
    plist = {input.data + 4, length};
    consumed = length + 4;
    return FrameResult::Frame;
}

Result encodeLockdown(Bytes plist, uint8_t *out, size_t capacity, size_t &written) {
    written = 0;
    if (!plist.data || !plist.size || plist.size > kPlistLimit) return Result::Invalid;
    if (!out || capacity < plist.size + 4) return Result::Full;
    moveBytes(out + 4, plist.data, plist.size);
    put32(out, uint32_t(plist.size));
    written = plist.size + 4;
    return Result::Ok;
}

} // namespace dodge::usb27
