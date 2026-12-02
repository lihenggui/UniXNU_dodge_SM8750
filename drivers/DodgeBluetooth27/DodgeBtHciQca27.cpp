// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBtHciQca27.h"

namespace dodge::bt {
namespace {
constexpr uint8_t sleepInd = 0xfe, wakeInd = 0xfd, wakeAck = 0xfc;
constexpr size_t segmentSize = 243;
constexpr uint16_t edl = 0xfc00;
constexpr uint8_t getVersion = 0x19, downloadTlv = 0x1e;

unsigned le16(const uint8_t *p) { return p[0] | unsigned(p[1]) << 8; }
uint32_t le32(const uint8_t *p) { return le16(p) | uint32_t(le16(p + 2)) << 16; }

size_t header(uint8_t type) {
    switch (static_cast<H4>(type)) {
    case H4::Command:
    case H4::Sco: return 4;
    case H4::Acl:
    case H4::Iso: return 5;
    case H4::Event: return 3;
    }
    return 0;
}

size_t frameSize(const uint8_t *p, size_t prefix) {
    if (p[0] == uint8_t(H4::Acl))
        return prefix + le16(p + 3);
    if (p[0] == uint8_t(H4::Iso))
        return prefix + (le16(p + 3) & 0x3fff);
    return prefix + p[prefix - 1];
}

bool tlv(Bytes image, uint8_t type, size_t min, size_t max) {
    return image.data && image.size >= min && image.size <= max && image.data[0] == type &&
           (le32(image.data) >> 8) == image.size - 4;
}

bool firmwareTags(const Firmware &fw, size_t (&tags)[3]) {
    if (!fw.soc || !tlv(fw.rampatch, 1, 28, 524288) || !tlv(fw.nvm, 2, 4, 65536))
        return false;
    const auto *patch = fw.rampatch.data;
    const auto dataSize = le32(patch + 8);
    if (!dataSize || dataSize > fw.rampatch.size - 28 ||
        le32(patch + 4) < dataSize || le32(patch + 4) > fw.rampatch.size - 4 ||
        patch[12] != 1 || (patch[14] != 0 && patch[14] != 3) ||
        !le16(patch + 16) || !le16(patch + 18) || !le16(patch + 20))
        return false;

    unsigned zero = 0, ones = 0;
    for (uint8_t byte : fw.address) {
        zero += byte == 0;
        ones += byte == 255;
    }
    const unsigned lap = le32(fw.address) & 0xffffff;
    if (zero == 6 || ones == 6 || (lap >= 0x9e8b00 && lap <= 0x9e8b3f))
        return false;

    for (size_t at = 4; at < fw.nvm.size;) {
        if (fw.nvm.size - at < 12)
            return false;
        const unsigned tag = le16(fw.nvm.data + at);
        const unsigned size = le16(fw.nvm.data + at + 2);
        at += 12;
        if (size > fw.nvm.size - at)
            return false;
        if (tag == 2 || tag == 17 || tag == 27) {
            const unsigned index = tag == 2 ? 0 : (tag == 17 ? 1 : 2);
            if (tags[index] || (tag == 2 ? size != 6 : size < 2))
                return false;
            tags[index] = at + (index != 0);
        }
        at += size;
    }
    return tags[0] && tags[1] && tags[2];
}
} // namespace

void Hci::Queue::push(Bytes frame) {
    Packet &slot = frames[(head + count) % depth];
    slot.size = frame.size;
    __builtin_memcpy(slot.data, frame.data, frame.size);
    ++count;
}

void Hci::Queue::pop() {
    head = (head + 1) % depth;
    --count;
}

Status Hci::fail(Status status) {
    ready_ = false;
    faulted_ = true;
    scratch_.size = target_ = 0;
    rx_.clear();
    tx_.clear();
    return status;
}

Status Hci::stop() {
    ready_ = false;
    scratch_.size = target_ = 0;
    rx_.clear();
    tx_.clear();
    wake_ = Wake::Awake;
    peerAsleep_ = false;
    Status status = board_.stop();
    faulted_ = status != Status::Ok;
    return status;
}

Status Hci::recover(const Firmware &firmware, Rate rate) {
    const Status status = stop();
    return status == Status::Ok ? start(firmware, rate) : status;
}

Status Hci::write(Bytes frame) {
    const Status status = board_.write(frame.data, frame.size);
    return status == Status::Ok ? status : fail(status);
}

Status Hci::parseByte(uint8_t byte) {
    if (!scratch_.size) {
        target_ = header(byte);
        if (!target_ || byte == uint8_t(H4::Command))
            return Status::Protocol;
    }
    scratch_.data[scratch_.size++] = byte;
    if (scratch_.size == header(scratch_.data[0])) {
        target_ = frameSize(scratch_.data, target_);
        if (target_ > sizeof(scratch_.data))
            return Status::Protocol;
    }
    return Status::Ok;
}

Status Hci::complete(uint16_t opcode, int subcommand, size_t length, Reply policy) {
    const uint64_t now = board_.now(), wait = policy == Reply::Baud ? 100 : 3000;
    const uint64_t deadline = now > UINT64_MAX - wait ? UINT64_MAX : now + wait;
    scratch_.size = 0;
    for (unsigned bytes = 0; bytes < 65536; ++bytes) {
        uint8_t byte = 0;
        Status status = board_.now() >= deadline ? Status::Timeout : board_.read(deadline, byte);
        if (status == Status::Timeout && policy == Reply::Baud)
            return scratch_.size ? Status::Protocol : Status::Ok;
        if (status != Status::Ok)
            return status;
        if (!scratch_.size && (byte == wakeInd || byte == wakeAck || byte == sleepInd)) {
            if (byte == wakeInd && (status = write({&wakeAck, 1})) != Status::Ok)
                return status;
            continue;
        }
        if ((status = parseByte(byte)) != Status::Ok)
            return status;
        if (scratch_.size != target_)
            continue;
        const auto *p = scratch_.data;
        if (p[0] == uint8_t(H4::Event)) {
            if (p[1] == 0x10)
                return Status::Io;
            if (p[1] == 0x0f && target_ == 7 && le16(p + 5) == opcode && p[3])
                return Status::Protocol;
            if (p[1] == 0x0e && target_ >= 6 && le16(p + 4) == opcode) {
                if (target_ != length || !p[3] || (subcommand >= 0 && p[7] != subcommand))
                    return Status::Protocol;
                if (!p[6] || (policy == Reply::Baud && p[6] == 1))
                    return Status::Ok;
                // Peach may report an earlier segment while awaiting the final ACK.
                if (policy != Reply::Patch)
                    return Status::Protocol;
            }
        }
        scratch_.size = 0;
    }
    return Status::Timeout;
}

Status Hci::download(Bytes image, bool nvm, const Firmware &fw, uint8_t baud,
                     const size_t (&tags)[3]) {
    for (size_t offset = 0; offset < image.size;) {
        const size_t remaining = image.size - offset;
        const size_t count = remaining < segmentSize ? remaining : segmentSize;
        uint8_t packet[6 + segmentSize]{1, 0, 0xfc, uint8_t(count + 2), downloadTlv, uint8_t(count)};
        for (size_t i = 0; i < count; ++i) {
            const size_t index = offset + i;
            uint8_t byte = image.data[index];
            if (nvm) {
                if (index >= tags[0] && index - tags[0] < sizeof(fw.address))
                    byte = fw.address[index - tags[0]];
                if (index == tags[1])
                    byte = baud;
                if (index == tags[2])
                    byte |= 1;
            }
            packet[6 + i] = byte;
        }
        Status status = write({packet, count + 6});
        if (status != Status::Ok)
            return status;
        offset += count;
        if (nvm || image.data[14] == 0 || offset == image.size) {
            const Reply policy = !nvm && image.data[14] == 3 ? Reply::Patch : Reply::Required;
            status = complete(edl, downloadTlv, 8, policy);
            if (status != Status::Ok)
                return status;
        }
    }
    return Status::Ok;
}

Status Hci::bootstrapWake() {
    scratch_.size = 0;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        Status status = write({&wakeInd, 1});
        if (status != Status::Ok)
            return status;
        const uint64_t now = board_.now();
        const uint64_t deadline = now > UINT64_MAX - 100 ? UINT64_MAX : now + 100;
        for (unsigned bytes = 0; bytes < 65536 && board_.now() < deadline; ++bytes) {
            uint8_t byte = 0;
            status = board_.read(deadline, byte);
            if (status == Status::Timeout)
                break;
            if (status != Status::Ok)
                return status;
            if (!scratch_.size) {
                if (byte == wakeAck)
                    return Status::Ok;
                if (byte == wakeInd) {
                    status = write({&wakeAck, 1});
                    if (status != Status::Ok)
                        return status;
                    continue;
                }
                if (byte == sleepInd)
                    continue;
            }
            if ((status = parseByte(byte)) != Status::Ok)
                return status;
            if (scratch_.size == target_) {
                if (scratch_.data[0] == uint8_t(H4::Event) && scratch_.data[1] == 0x10)
                    return Status::Io;
                scratch_.size = 0;
            }
        }
    }
    return Status::Timeout;
}

Status Hci::start(const Firmware &fw, Rate rate) {
    if (!board_.present())
        return Status::Unavailable;
    if (ready_ || faulted_)
        return Status::Busy;
    uint8_t baud = 0;
    size_t tags[3]{};
    if (!baudCode(rate, baud) || !firmwareTags(fw, tags))
        return Status::Invalid;
    Status status = board_.start();
    if (status != Status::Ok)
        return status == Status::Io ? fail(status) : status;

    const uint8_t query[]{1, 0, 0xfc, 1, getVersion};
    const uint8_t reset[]{1, 3, 0x0c, 0};
    const uint8_t address[]{1, 9, 0x10, 0};
    if ((status = write({query, sizeof(query)})) != Status::Ok ||
        (status = complete(edl, getVersion, 21)) != Status::Ok)
        return fail(status);
    const auto *version = scratch_.data;
    if ((version[8] != 12 && version[8] != 0) ||
        le32(version + 9) != le16(fw.rampatch.data + 16) ||
        le16(version + 15) != le16(fw.rampatch.data + 18) || le32(version + 17) != fw.soc)
        return fail(Status::Protocol);
    if ((status = board_.ramp(rate)) != Status::Ok ||
        (status = complete(0xfc48, -1, 7, Reply::Baud)) != Status::Ok ||
        (status = download(fw.rampatch, false, fw, baud, tags)) != Status::Ok ||
        (status = download(fw.nvm, true, fw, baud, tags)) != Status::Ok ||
        (status = write({reset, sizeof(reset)})) != Status::Ok ||
        (status = complete(0x0c03, -1, 7)) != Status::Ok ||
        (status = bootstrapWake()) != Status::Ok ||
        (status = write({address, sizeof(address)})) != Status::Ok ||
        (status = complete(0x1009, -1, 13)) != Status::Ok)
        return fail(status);
    for (unsigned i = 0; i < sizeof(fw.address); ++i)
        if (scratch_.data[7 + i] != fw.address[i])
            return fail(Status::Protocol);
    scratch_.size = target_ = 0;
    ++generation_;
    ready_ = true;
    return Status::Ok;
}

Status Hci::submit(Bytes frame) {
    if (!ready_)
        return Status::Unavailable;
    if (!frame.data || !frame.size || frame.data[0] == uint8_t(H4::Event))
        return Status::Invalid;
    const size_t prefix = header(frame.data[0]);
    if (!prefix || frame.size < prefix || frame.size > maxH4Frame ||
        frame.size != frameSize(frame.data, prefix))
        return Status::Invalid;
    if (tx_.full())
        return Status::Busy;
    tx_.push(frame);
    return Status::Ok;
}

Status Hci::receive(Packet &packet) {
    if (!ready_)
        return Status::Unavailable;
    if (!rx_.count)
        return Status::Busy;
    const Packet &front = rx_.front();
    packet.size = front.size;
    __builtin_memcpy(packet.data, front.data, front.size);
    rx_.pop();
    return Status::Ok;
}

Status Hci::control(uint8_t byte) {
    Status status = Status::Ok;
    if (byte == sleepInd || byte == wakeInd) {
        peerAsleep_ = byte == sleepInd;
        status = board_.armWake(peerAsleep_);
        if (status == Status::Ok && !peerAsleep_)
            status = write({&wakeAck, 1});
    } else if (wake_ == Wake::Waking) {
        wake_ = Wake::Awake;
    }
    return status;
}

Status Hci::ingest(Bytes bytes, size_t &consumed) {
    consumed = 0;
    if (!ready_)
        return Status::Unavailable;
    if (!bytes.data && bytes.size)
        return Status::Invalid;
    while (consumed < bytes.size) {
        const uint8_t byte = bytes.data[consumed];
        if (!scratch_.size && (byte == sleepInd || byte == wakeInd || byte == wakeAck)) {
            ++consumed;
            const Status status = control(byte);
            if (status != Status::Ok)
                return fail(status);
            continue;
        }
        if (rx_.full())
            return Status::Busy;
        ++consumed;
        const Status status = parseByte(byte);
        if (status != Status::Ok)
            return fail(status);
        if (scratch_.size == target_) {
            if (scratch_.data[0] == uint8_t(H4::Event) && scratch_.data[1] == 0x10)
                return fail(Status::Io);
            rx_.push({scratch_.data, scratch_.size});
            scratch_.size = 0;
        }
    }
    return Status::Ok;
}

Status Hci::pump() {
    if (!ready_)
        return Status::Unavailable;
    if (!tx_.count)
        return Status::Ok;
    if (wake_ != Wake::Awake) {
        const uint64_t now = board_.now();
        if (wake_ == Wake::Asleep)
            wakeAttempts_ = 0;
        else if (now - wakeAt_ < 100)
            return Status::Busy;
        if (wakeAttempts_ == 3)
            return fail(Status::Timeout);
        const Status status = write({&wakeInd, 1});
        if (status != Status::Ok)
            return status;
        ++wakeAttempts_;
        wakeAt_ = now;
        wake_ = Wake::Waking;
        return Status::Busy;
    }
    while (tx_.count) {
        const Packet &packet = tx_.front();
        const Status status = write({packet.data, packet.size});
        if (status != Status::Ok)
            return status;
        tx_.pop();
    }
    return Status::Ok;
}

Status Hci::sleep() {
    if (!ready_)
        return Status::Unavailable;
    if (tx_.count || wake_ == Wake::Waking)
        return Status::Busy;
    if (wake_ == Wake::Asleep)
        return Status::Ok;
    const Status status = write({&sleepInd, 1});
    if (status == Status::Ok)
        wake_ = Wake::Asleep;
    return status;
}

Status Hci::uartError() { return ready_ ? fail(Status::Io) : Status::Unavailable; }

} // namespace dodge::bt
