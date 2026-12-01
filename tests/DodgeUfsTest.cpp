// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUfs/Model.h"
#include "DodgeUfsRegs.h"
#include "DodgeUfsScsiRpmb.h"
#include "DodgeUfsWindows.h"
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <openssl/core_names.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <string>
#include <thread>
#include <zlib.h>

using namespace dodge::ufs;
using model::Block;
using model::Model;

namespace {

void expect(Status got, Status wanted = Status::Ok) {
    if (got != wanted) {
        std::cerr << "Unexpected status " << int(got) << ", expected " << int(wanted) << '\n';
        std::abort();
    }
}

Command tur(unsigned queue = 0) {
    Command cmd{};
    cmd.upiu[0] = 1;
    cmd.queue = uint8_t(queue);
    return cmd;
}

Command rawData(uint8_t opcode, uint32_t lba, const void *out = nullptr) {
    auto command = tur();
    command.direction = out ? Direction::Out : Direction::In;
    command.upiu[1] = out ? 0x20 : 0x40;
    command.bytes = PageBytes;
    command.out = out;
    wire::putBe32(command.upiu + 12, PageBytes);
    command.upiu[16] = opcode;
    wire::putBe32(command.upiu + 18, lba);
    command.upiu[24] = 1;
    return command;
}

void prdt() {
    static_assert(reg::Host.base == 0x1d84000 && reg::Host.bytes == 0x3000);
    static_assert(reg::McqDoorbells.base == 0x1da5000 && reg::McqDoorbells.bytes == 0x2000 &&
                  reg::McqVendor.base == 0x1da4000 && reg::McqVendor.bytes == 16);
    static_assert(reg::Phy.base == 0x1d80000 && reg::AppsSmmu == 0x15000000 &&
                  reg::StreamId == 0x60 && reg::StreamMask == 0);
    Prd list[MaxPrds]{};
    uint16_t used = 0;
    const Segment segments[]{{0x1ffc, 12}, {0x8000, 4096}, {0x18000, 4}};
    expect(buildPrdt(segments, 3, 4112, false, list, MaxPrds, used));
    assert(used == 4 && list[0].iova == 0x1ffc && list[0].bytesMinusOne == 3 &&
           list[1].iova == 0x2000 && list[1].bytesMinusOne == 7 && list[2].bytesMinusOne == 4095);
    expect(buildPrdt(segments, 3, 4112, false, list, 3, used), Status::Invalid);
    assert(!used);
    expect(buildPrdt(segments, 3, 4108, false, list, MaxPrds, used), Status::Invalid);
    expect(buildPrdt(segments, 3, 4116, false, list, MaxPrds, used), Status::Invalid);
    const Segment maximum{0x100001004, MaxTransfer};
    expect(buildPrdt(&maximum, 1, MaxTransfer, true, list, MaxPrds, used));
    assert(used == MaxPrds && list[used - 1].bytesMinusOne == 3);
    expect(buildPrdt(&maximum, 1, MaxTransfer, false, list, MaxPrds, used), Status::Invalid);
    for (const Segment bad : {Segment{0, 8}, {0x1002, 8}, {0xfffffffc, 8}, {UINT64_MAX - 3, 8}, {0x2000, 0}})
        expect(buildPrdt(&bad, 1, 8, bad.iova > UINT32_MAX, list, MaxPrds, used), Status::Invalid);
}

void queues(Mode mode) {
    Model m(mode == Mode::Legacy);
    Controller c(m.platform());
    expect(c.start(model::config(mode, mode != Mode::Legacy)));
    assert(c.mode() == mode && m.setInit == 1 && m.links == 1 && c.state() == State::Ready);
    assert(m.mmio[model::Host + 0x24] == (mode == Mode::Legacy ? 0 : 0x171884));
    Scsi scsi(c);
    uint32_t attribute = 0;
    expect(c.getAttribute(reg::PaPowerMode, 0, attribute));
    assert(attribute == 0x11);
    expect(c.getAttribute(reg::PaTxGear, 0, attribute, true));
    assert(attribute == 5);
    expect(c.getAttribute(0xffff, 0, attribute), Status::Device);
    MediaIdentity identity{};
    expect(scsi.inquiry(0, identity));
    assert(std::string(identity.location) == "Internal" && std::string(identity.medium) == "Solid State" &&
           std::string(identity.vendor) == "DODGE   " && std::string(identity.bus) == "UFS");
    Capacity capacity{};
    expect(scsi.readCapacity16(5, capacity));
    assert(capacity.blocks == model::CapacityBlocks && capacity.blockBytes == PageBytes);
    uint8_t desc[32]{};
    uint16_t actual = 0;
    expect(scsi.readDescriptor(2, 5, desc, sizeof(desc), actual));
    assert(actual == 8 && desc[0] == 8 && desc[1] == 2 && desc[2] == 5);
    m.badDescriptor = true;
    expect(scsi.readDescriptor(2, 1, desc, sizeof(desc), actual), Status::Protocol);
    assert(!actual && desc[2] == 5);
    expect(scsi.readDescriptor(2, 1, desc, 2, actual), Status::Device);

    const unsigned queue = mode == Mode::Mcq ? 1 : 0;
    for (unsigned cycle = 0; cycle < 16; ++cycle) {
        Ticket first, second, third, fourth;
        expect(c.submit(tur(queue), first));
        expect(c.submit(tur(0), second));
        expect(c.submit(tur(queue), third));
        expect(c.reap(first, nullptr), Status::Busy);
        m.complete(2);
        expect(c.serviceInterrupt());
        expect(c.reap(third, nullptr));
        expect(c.submit(tur(queue), fourth));
        assert(fourth.generation != third.generation);
        expect(c.reap(third, nullptr), Status::Invalid);
        m.tick(10);
        for (auto ticket : {first, second, fourth}) expect(c.reap(ticket, nullptr));
    }
    if (mode == Mode::Mcq) {
        assert(m.rings[0].wraps > 1 && m.rings[1].wraps > 1 && m.legacyWrites == 0);
        Ticket t[4];
        for (unsigned i = 0; i < 3; ++i) expect(c.submit(tur(1), t[i]));
        expect(c.submit(tur(1), t[3]), Status::Busy);
        expect(c.submit(tur(0), t[3]));
        m.tick(10);
        for (auto ticket : t) expect(c.reap(ticket, nullptr));
    } else {
        Ticket t[MaxTags];
        for (unsigned i = 0; i < MaxTags - 1; ++i) expect(c.submit(tur(), t[i]));
        expect(c.submit(tur(), t[MaxTags - 1]), Status::Busy);
        m.tick(10);
        for (unsigned i = 0; i < MaxTags - 1; ++i) expect(c.reap(t[i], nullptr));
        assert(m.legacyWrites > 60);
    }
    expect(c.stop());
    assert(m.dma.empty() && m.allocations == m.releases);
}

void blockIo() {
    Model m;
    Controller c(m.platform());
    expect(c.start(model::config(Mode::Auto, false)));
    Scsi s(c);
    std::vector<uint8_t> original(MaxTransfer), readback(MaxTransfer, 0xff);
    for (unsigned i = 0; i < original.size(); ++i) original[i] = uint8_t((i * 31) ^ (i >> 12));
    expect(s.write10(3, 200, 256, PageBytes, original.data()));
    assert(m.dmaPrds == 256 && m.durable.empty() && m.cached.size() == 256);
    expect(s.read10(3, 200, 256, PageBytes, readback.data()));
    assert(m.dmaPrds == 256 && readback == original);
    expect(s.write10(4, 1, 1, PageBytes, original.data()));
    expect(s.synchronizeCache10(3));
    assert(m.flushes == 1 && m.cached.size() == 1 && m.durable.size() == 256);
    expect(c.recover());
    assert(m.cached.empty());
    expect(s.read10(3, 200, 256, PageBytes, readback.data()));
    assert(readback == original);
    expect(s.write10(3, 501, 1, PageBytes, original.data(), true));
    assert(m.cached.empty() && m.durable.count({3, 501}));
    expect(s.read10(0, UINT32_MAX, 2, PageBytes, readback.data()), Status::Invalid);
    expect(s.write10(0, 1, 257, PageBytes, original.data()), Status::Invalid);

    Block sample{}, target{};
    sample.fill(0xa5);
    Ticket ticket;
    expect(c.submit(rawData(0x2a, 1, sample.data()), ticket));
    sample.fill(0);
    m.tick(10);
    expect(c.reap(ticket, nullptr));
    expect(s.read10(0, 1, 1, PageBytes, target.data()));
    assert(target[0] == 0xa5);
    m.shortData = true;
    expect(s.read10(0, 1, 1, PageBytes, target.data()), Status::Protocol);
    assert(target[0] == 0xa5);
    m.checkCondition = true;
    expect(s.read10(0, 1, 1, PageBytes, target.data()), Status::Device);
    assert(target[0] == 0xa5);
    expect(c.stop());
}

void recovery(Mode mode) {
    Model m;
    Controller c(m.platform());
    expect(c.start(model::config(mode)));
    Scsi s(c);
    Block buffer{};
    buffer.fill(0xab);
    Ticket completed, aborted;
    expect(c.submit(tur(), completed));
    m.complete(0);
    m.hangNext = true;
    expect(c.submit(rawData(0x28, 4), aborted));
    m.hangNext = true;
    expect(s.write10(0, 13, 1, PageBytes, buffer.data()), Status::Timeout);
    assert(m.setInit == 2 && m.resets == 2 && m.links == 2 && m.jobs.empty() && m.cached.empty());
    expect(c.reap(aborted, buffer.data()), Status::Aborted);
    assert(buffer[0] == 0xab);
    expect(c.reap(completed, nullptr));
    expect(s.testUnitReady(0));
    m.hangNext = true;
    expect(c.submit(rawData(0x28, 4), aborted));
    expect(c.wait(aborted, buffer.data()), Status::Timeout);
    assert(c.state() == State::Ready && buffer[0] == 0xab);
    expect(c.reap(aborted, buffer.data()), Status::Invalid);

    if (mode == Mode::Mcq) m.badCqe = true;
    else m.badTag = true;
    expect(s.testUnitReady(0), Status::Protocol);
    assert(c.state() == State::Ready);
    expect(s.testUnitReady(0));

    m.hangNext = true;
    expect(c.submit(rawData(0x28, 4), aborted));
    const auto allocations = m.dma.size();
    m.stuck = true;
    m.mmio[model::Host + 0x20] |= 0x20000;
    expect(c.serviceInterrupt(), Status::Transport);
    assert(c.state() == State::Faulted);
    expect(c.recover(), Status::Transport);
    assert(c.state() == State::Quarantined && m.dma.size() == allocations && m.jobs.size() == 1);
    expect(c.reap(aborted, buffer.data()), Status::Aborted);
    assert(m.dma.size() == allocations && buffer[0] == 0xab);
    expect(c.stop(), Status::Transport);
    assert(m.dma.size() == allocations);
    m.fenceSucceeds = true;
    expect(c.recover());
    assert(c.state() == State::Ready && m.dma.size() == allocations - 1 && m.fences == 3);
    expect(c.reap(aborted, buffer.data()), Status::Invalid);
    expect(s.testUnitReady(0));
    m.hangNext = true;
    expect(c.submit(rawData(0x28, 4), aborted));
    expect(c.stop());
    assert(m.dma.empty() && m.jobs.empty());
    expect(c.reap(aborted, buffer.data()), Status::Invalid);
}

void startupFailures() {
    auto cfg = model::config(Mode::Mcq);
    Model m;
    Controller c(m.platform());
    m.prepareFail = true;
    expect(c.start(cfg), Status::NotReady);
    m.prepareFail = false;
    m.linkFail = true;
    expect(c.recover(), Status::Device);
    m.linkFail = false;
    m.forceUicTimeout = true;
    expect(c.recover(), Status::Timeout);
    m.forceUicTimeout = false;
    m.mmio[model::Host + 4] = 0x00e10007;
    expect(c.recover(), Status::Unsupported);
    m.mmio[model::Host + 4] = 0x00e00007;
    m.failAllocation = 3;
    expect(c.recover(), Status::NoMemory);
    expect(c.recover());
    expect(c.stop());

    Model small(true);
    Controller legacy(small.platform());
    small.invalidDma = true;
    expect(legacy.start(model::config(Mode::Legacy)), Status::NoMemory);
    assert(small.allocations == small.releases);
    expect(legacy.recover());
    expect(legacy.stop());

    Model caps;
    Controller fallback(caps.platform());
    caps.mmio[model::Host] &= ~(1U << 30);
    expect(fallback.start(model::config(Mode::Auto)));
    assert(fallback.mode() == Mode::Legacy);
    expect(fallback.stop());
    caps.mmio[model::Host] &= ~(1U << 29);
    expect(fallback.start(model::config(Mode::Auto)), Status::Unsupported);
    expect(fallback.stop());
}

bool checkMac(void *, uint8_t region, const RpmbFrame *frames, unsigned count) {
    uint8_t digest[32];
    model::frameMac(region, frames->bytes, count, digest);
    return wire::equal(digest, frames[count - 1].bytes + 196, sizeof(digest));
}

void rpmb() {
    Model m;
    Controller c(m.platform());
    expect(c.start(model::config(Mode::Mcq)));
    Scsi s(c);
    constexpr uint8_t Region = 2;
    RpmbAuthenticator auth{nullptr, checkMac};
    RpmbFrame request[2]{}, result[2]{};
    wire::putBe16(request[0].bytes + 510, 2);
    std::memset(request[0].bytes + 484, 0xa5, 16);
    expect(s.rpmbFrames(Region, request, 1, result, 1, auth));
    assert(wire::be32(result[0].bytes + 500) == 7);
    for (unsigned i = 0; i < 2; ++i) {
        auto *p = request[i].bytes;
        std::memset(p + 228, 0xaa + i, 256);
        wire::putBe32(p + 500, 7);
        wire::putBe16(p + 504, 5);
        wire::putBe16(p + 506, 2);
        wire::putBe16(p + 510, 3);
    }
    model::frameMac(Region, request[0].bytes, 2, request[1].bytes + 196);
    expect(s.rpmbFrames(Region, request, 2, result, 1, auth));
    assert(wire::be32(result[0].bytes + 500) == 8 && m.rpmbCounter == 8);
    expect(s.rpmbFrames(Region, request, 2, result, 1, auth), Status::Device);
    assert(m.rpmbCounter == 8);
    const auto issued = m.log.size();
    request[1].bytes[196] ^= 1;
    expect(s.rpmbFrames(Region, request, 2, result, 1, auth), Status::Refused);
    assert(m.log.size() == issued);

    request[0] = {};
    wire::putBe16(request[0].bytes + 504, 5);
    wire::putBe16(request[0].bytes + 506, 2);
    wire::putBe16(request[0].bytes + 510, 4);
    std::memset(request[0].bytes + 484, 0x55, 16);
    expect(s.rpmbFrames(Region, request, 1, result, 2, auth));
    assert(result[0].bytes[228] == 0xaa && result[1].bytes[228] == 0xab);
    for (auto fault : {Model::RpmbFault::Mac, Model::RpmbFault::Nonce, Model::RpmbFault::DeviceResult}) {
        m.rpmbFault = fault;
        uint16_t code = 0;
        const bool deviceError = fault == Model::RpmbFault::DeviceResult;
        expect(s.rpmbFrames(Region, request, 1, result, 2, auth, &code),
               deviceError ? Status::Device : Status::Refused);
        assert(wire::zero(result[0].bytes, 512) && wire::zero(result[1].bytes, 512) && code == (deviceError ? 0x80 : 0));
    }
    m.rpmbFault = Model::RpmbFault::Counter;
    RpmbFrame newer{};
    wire::putBe32(newer.bytes + 500, 8);
    wire::putBe16(newer.bytes + 504, 5);
    wire::putBe16(newer.bytes + 506, 1);
    wire::putBe16(newer.bytes + 510, 3);
    model::frameMac(Region, newer.bytes, 1, newer.bytes + 196);
    expect(s.rpmbFrames(Region, &newer, 1, result, 1, auth), Status::Refused);
    assert(m.rpmbCounter == 9);
    m.rpmbFault = Model::RpmbFault::None;
    const uint8_t out[12]{0xb5, 0xec, Region, 1, 0, 0, 0, 0, 2, 0, 0, 0};
    const uint8_t in[12]{0xa2, 0xec, Region, 1, 0, 0, 0, 0, 2, 0, 0, 0};
    request[0] = {};
    wire::putBe16(request[0].bytes + 510, 2);
    request[0].bytes[484] = 9;
    expect(s.rpmbScsi(out, sizeof(out), Direction::Out, request, 512));
    expect(s.rpmbScsi(in, sizeof(in), Direction::In, result, 512));
    assert(checkMac(nullptr, Region, result, 1));
    expect(s.rpmbScsi(in, sizeof(in), Direction::Out, result, 512), Status::Invalid);
    expect(s.rpmbScsi(in, sizeof(in), Direction::In, result, 511), Status::Invalid);
    expect(s.rpmbScsi(in, 1, Direction::In, result, 512), Status::Invalid);
    Reply sense{};
    m.checkCondition = true;
    expect(s.rpmbScsi(out, sizeof(out), Direction::Out, request, 512, &sense), Status::Device);
    assert(sense.upiu[7] == 2 && sense.upiu[34] == 0x70);
    m.hangNext = true;
    const auto before = m.log.size();
    expect(s.rpmbFrames(Region, request, 1, result, 1, auth), Status::Timeout);
    assert(m.log.size() == before && c.state() == State::Ready);
    expect(s.rpmbFrames(Region, request, 1, result, 1, auth));

    // Two SCSI clients sharing a controller must issue separate RPMB exchanges.
    const auto start = m.log.size();
    auto thread = [&] {
        Scsi client(c);
        RpmbFrame input{}, response{};
        wire::putBe16(input.bytes + 510, 2);
        input.bytes[484] = 1;
        for (unsigned i = 0; i < 12; ++i)
            expect(client.rpmbFrames(Region, &input, 1, &response, 1, auth));
    };
    std::thread first(thread), second(thread);
    first.join();
    second.join();
    for (unsigned i = start; i < m.log.size(); ++i)
        assert(m.log[i].first == RpmbLun && m.log[i].second == ((i - start) % 2 ? 0xa2U : 0xb5U));
    expect(c.stop());
}

void putLe(uint8_t *p, uint64_t value, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) p[i] = uint8_t(value >> (8 * i));
}

uint32_t crc(const void *data, size_t bytes) {
    return uint32_t(crc32(0, static_cast<const Bytef *>(data), uint32_t(bytes)));
}

constexpr uint64_t First = 16, Last = 1960000;
constexpr uint8_t RootLun = 4;

void gptHeader(Block &block, bool backup, const Block &entries) {
    auto *p = block.data();
    std::memset(p, 0, PageBytes);
    std::memcpy(p, "EFI PART", 8);
    putLe(p + 8, 0x10000, 4);
    putLe(p + 12, 92, 4);
    putLe(p + 24, backup ? model::CapacityBlocks - 1 : 1, 8);
    putLe(p + 32, backup ? 1 : model::CapacityBlocks - 1, 8);
    putLe(p + 40, 4, 8);
    putLe(p + 48, model::CapacityBlocks - 3, 8);
    p[56] = 3;
    putLe(p + 72, backup ? model::CapacityBlocks - 2 : 2, 8);
    putLe(p + 80, 32, 4);
    putLe(p + 84, 128, 4);
    putLe(p + 88, crc(entries.data(), entries.size()), 4);
    putLe(p + 16, crc(p, 92), 4);
}

void gptFixture(Model &m, bool overlap = false, bool readOnly = false) {
    Block entries{};
    entries[0] = 1;
    entries[16] = 2;
    putLe(entries.data() + 32, First, 8);
    putLe(entries.data() + 40, Last, 8);
    if (readOnly) putLe(entries.data() + 48, UINT64_C(1) << 60, 8);
    for (unsigned i = 0; i < 6; ++i) entries[56 + 2 * i] = "unixnu"[i];
    entries[128] = 1;
    entries[128 + 16] = 4;
    putLe(entries.data() + 128 + 32, Last + (overlap ? 0 : 1), 8);
    putLe(entries.data() + 128 + 40, Last + 8, 8);
    gptHeader(m.durable[{RootLun, 1}], false, entries);
    gptHeader(m.durable[{RootLun, model::CapacityBlocks - 1}], true, entries);
    m.durable[{RootLun, 2}] = m.durable[{RootLun, model::CapacityBlocks - 2}] = entries;
}

EVP_PKEY *fixtureKey = nullptr;
uint8_t publicKey[VR_KEY_BYTES]{};

int sha256(const void *data, size_t bytes, uint8_t digest[32]) {
    return SHA256(static_cast<const unsigned char *>(data), bytes, digest) != nullptr;
}

EVP_PKEY_CTX *rsaContext(bool sign) {
    auto *ctx = EVP_PKEY_CTX_new(fixtureKey, nullptr);
    assert(ctx && (sign ? EVP_PKEY_sign_init(ctx) : EVP_PKEY_verify_init(ctx)) == 1);
    assert(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) == 1);
    assert(EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1);
    return ctx;
}

int verifySignature(const uint8_t key[VR_KEY_BYTES], const uint8_t hash[32], const uint8_t signature[384]) {
    if (!wire::equal(key, publicKey, VR_KEY_BYTES)) return 0;
    auto *ctx = rsaContext(false);
    const int valid = EVP_PKEY_verify(ctx, signature, 384, hash, 32);
    EVP_PKEY_CTX_free(ctx);
    return valid == 1;
}

void generateKey() {
    auto *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    assert(ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 3072) == 1);
    assert(EVP_PKEY_keygen(ctx, &fixtureKey) == 1);
    EVP_PKEY_CTX_free(ctx);
    BIGNUM *modulus = nullptr;
    assert(EVP_PKEY_get_bn_param(fixtureKey, OSSL_PKEY_PARAM_RSA_N, &modulus) == 1);
    memcpy(publicKey, "VROOTKEY", 8);
    assert(BN_bn2binpad(modulus, publicKey + 8, 384) == 384);
    BN_free(modulus);
    publicKey[392] = publicKey[394] = 1;
}

using Manifest = std::array<uint8_t, VR_HEADER_BYTES + VR_SIGNATURE_BYTES + 32>;
Manifest makeManifest(const Block &block, unsigned bytes, uint8_t uuid) {
    Manifest manifest{};
    auto *p = manifest.data();
    std::memcpy(p, "VROOT01", 7);
    putLe(p + 8, 1, 4);
    putLe(p + 12, VR_HEADER_BYTES, 4);
    putLe(p + 16, VR_BLOCK_BYTES, 4);
    putLe(p + 24, bytes, 8);
    putLe(p + 32, 1, 8);
    p[40] = uuid;
    assert(sha256(block.data(), bytes, p + 56));
    memcpy(p + VR_HEADER_BYTES + VR_SIGNATURE_BYTES, p + 56, 32);
    assert(sha256(p + VR_HEADER_BYTES + VR_SIGNATURE_BYTES, 32, p + 88));
    assert(sha256(publicKey, sizeof(publicKey), p + 120));
    putLe(p + 152, 2, 8);
    uint8_t digest[32];
    assert(sha256(p, VR_HEADER_BYTES, digest));
    auto *ctx = rsaContext(true);
    size_t length = 384;
    assert(EVP_PKEY_sign(ctx, p + VR_HEADER_BYTES, &length, digest, sizeof(digest)) == 1 && length == 384);
    EVP_PKEY_CTX_free(ctx);
    return manifest;
}

Block seedHeader(const OverlayPolicy &seed) {
    Block block{};
    auto *p = block.data();
    memcpy(p, "SHNGDATA", 8);
    putLe(p + 8, 1, 4);
    putLe(p + 12, 64, 4);
    putLe(p + 16, seed.seedPages, 8);
    memcpy(p + 24, seed.seedSha256, 32);
    putLe(p + 60, crc(p, 60), 4);
    return block;
}

void windows() {
    Model m;
    Controller c(m.platform());
    expect(c.start(model::config(Mode::Mcq)));
    Scsi scsi(c);
    std::vector<uint8_t> scratch(GptScratchBytes);
    Gpt gpt;
    gptFixture(m, true);
    expect(gpt.read(scsi, RootLun, scratch.data(), scratch.size()), Status::Protocol);
    assert(gpt.count() == 0);
    gptFixture(m);
    m.durable[{RootLun, 1}][16] ^= 1;
    expect(gpt.read(scsi, RootLun, scratch.data(), scratch.size()), Status::Protocol);
    gptFixture(m);
    m.durable[{RootLun, model::CapacityBlocks - 2}][2048] = 1;
    expect(gpt.read(scsi, RootLun, scratch.data(), scratch.size()), Status::Protocol);
    gptFixture(m);
    expect(gpt.read(scsi, RootLun, scratch.data(), scratch.size()));
    assert(gpt.count() == 2 && gpt.diskId().bytes[0] == 3 && gpt.partition(0)->id.bytes[0] == 2);

    generateKey();
    vr_crypto crypto{sha256, verifySignature};
    auto &os = m.durable[{RootLun, First + 8}];
    auto &sys = m.durable[{RootLun, First + 10}];
    os.fill(0xc1);
    sys.fill(0xc2);
    const auto osManifest = makeManifest(os, PageBytes, 8);
    const auto systemManifest = makeManifest(sys, PageBytes - 512, 10);
    RootPolicy policy{{gpt.diskId(), gpt.partition(0)->id}, 12, publicKey, 2,
        {8, osManifest.data(), osManifest.size(), {8}},
        {10, systemManifest.data(), systemManifest.size(), {10}}};
    Windows w(scsi);
    OverlayPolicy seed{3, {1, 2, 3}};
    expect(w.openOverlay(seed, scratch.data(), PageBytes), Status::NotReady);
    auto foreign = policy;
    foreign.location.disk.bytes[0] ^= 1;
    expect(w.bindRoot(gpt, foreign, crypto), Status::Refused);
    foreign = policy;
    foreign.minimumGeneration = 3;
    expect(w.bindRoot(gpt, foreign, crypto), Status::Refused);
    foreign = policy;
    foreign.systemOs.offsetBlocks = foreign.os.offsetBlocks;
    expect(w.bindRoot(gpt, foreign, crypto), Status::Refused);
    auto corrupted = systemManifest;
    corrupted[VR_HEADER_BYTES] ^= 1;
    foreign = policy;
    foreign.systemOs.manifest = corrupted.data();
    expect(w.bindRoot(gpt, foreign, crypto), Status::Refused);
    expect(w.bindRoot(gpt, policy, crypto));
    assert(w.authenticates(Volume::Os, policy.os.expectedUuid) &&
           !w.authenticates(Volume::SystemOs, policy.os.expectedUuid));
    assert(w.mediaBytes(Volume::Os) == PageBytes && w.mediaBytes(Volume::SystemOs) == PageBytes - 512);
    Block read{};
    expect(w.read(Volume::Os, 0, 1, read.data()));
    assert(read == os);
    expect(w.read(Volume::SystemOs, 0, 1, read.data()));
    assert(read[PageBytes - 513] == 0xc2 && wire::zero(read.data() + PageBytes - 512, 512));
    os[20] ^= 1;
    expect(w.read(Volume::Os, 0, 1, read.data()), Status::Refused);
    assert(wire::zero(read.data(), read.size()));
    const auto log = m.log.size();
    for (auto volume : {Volume::Os, Volume::SystemOs}) {
        expect(w.write(volume, 0, 1, read.data()), Status::ReadOnly);
        expect(w.write(volume, 0, 1, read.data(), true), Status::ReadOnly);
        expect(w.flush(volume), Status::ReadOnly);
        expect(w.read(volume, 1, 1, read.data()), Status::Invalid);
    }
    assert(m.log.size() == log);

    Extent extent{};
    const auto &p = *gpt.partition(0);
    expect(overlayExtent(p, 12, seed.seedPages, extent));
    assert(extent.blocks == 5 && extent.first + extent.blocks == Last + 1 - LogReserveBlocks);
    Extent bad{};
    expect(overlayExtent(p, extent.first - First - RootGuardBlocks, seed.seedPages, bad));
    expect(overlayExtent(p, extent.first - First - RootGuardBlocks + 1, seed.seedPages, bad), Status::Refused);
    expect(overlayExtent(p, UINT64_MAX, seed.seedPages, bad), Status::Refused);
    expect(overlayExtent(p, 12, (Last - First + 1) / 4, bad), Status::Refused);
    expect(overlayExtent(p, 12, UINT64_MAX, bad), Status::Invalid);
    auto reversed = p;
    reversed.first = reversed.last + 1;
    expect(overlayExtent(reversed, 12, seed.seedPages, bad), Status::Invalid);
    expect(w.openOverlay(seed, scratch.data(), PageBytes), Status::Refused);
    auto &header = m.durable[{RootLun, extent.first}];
    auto &bitmap = m.durable[{RootLun, extent.first + 1}];
    auto wrongSeed = seed;
    wrongSeed.seedSha256[0] ^= 1;
    header = seedHeader(wrongSeed);
    expect(w.openOverlay(seed, scratch.data(), PageBytes), Status::Refused);
    header = seedHeader(seed);
    bitmap[0] = 8;
    expect(w.openOverlay(seed, scratch.data(), PageBytes), Status::Refused);
    bitmap[0] = 0;
    expect(w.openOverlay(seed, scratch.data(), PageBytes));
    assert(w.mediaBytes(Volume::Data) == 5 * PageBytes);
    expect(w.write(Volume::Data, 0, 1, seedHeader(wrongSeed).data()), Status::Refused);
    expect(w.write(Volume::Data, UINT64_MAX, 1, read.data()), Status::Invalid);
    expect(w.write(Volume::Data, extent.blocks - 1, 2, read.data()), Status::Invalid);
    read.fill(0x72);
    expect(w.write(Volume::Data, 2, 1, read.data()));
    expect(w.flush(Volume::Data));
    expect(c.recover());
    expect(w.openOverlay(seed, scratch.data(), PageBytes), Status::Busy);
    Block readback{};
    expect(w.read(Volume::Data, 2, 1, readback.data()));
    assert(readback == read && !m.durable.count({RootLun, extent.first + extent.blocks}));
    gptFixture(m, false, true);
    expect(gpt.read(scsi, RootLun, scratch.data(), scratch.size()));
    Windows ro(scsi);
    expect(ro.bindRoot(gpt, policy, crypto));
    expect(ro.openOverlay(seed, scratch.data(), PageBytes), Status::ReadOnly);
    EVP_PKEY_free(fixtureKey);
    fixtureKey = nullptr;
    expect(c.stop());
}

void captures(int argc, char **argv) {
    assert(argc == 19);
    for (int i = 1; i < argc; i += 3) {
        std::ifstream stream(argv[i], std::ios::binary);
        assert(stream);
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
        assert(bytes.size() >= 3 * PageBytes);
        Gpt table;
        const auto *header = bytes.data() + PageBytes;
        const auto blocks = std::stoull(argv[i + 1]);
        const auto entries = wire::le64(header + 72) * PageBytes;
        assert(entries < bytes.size());
        expect(table.parsePrimary(header, PageBytes, bytes.data() + entries, bytes.size() - entries, blocks));
        assert(table.count() == std::stoul(argv[i + 2]));
    }
}

} // namespace

int main(int argc, char **argv) {
    prdt();
    std::cout << "PASS PRDT 4 KiB scatter/gather and bounds\n";
    queues(Mode::Legacy);
    std::cout << "PASS legacy doorbell, tag reuse, discovery and UIC\n";
    queues(Mode::Mcq);
    std::cout << "PASS MCQ multi-queue wraparound and interrupt completion\n";
    blockIo();
    std::cout << "PASS SCSI multi-segment I/O, cache flush and FUA durability\n";
    for (auto mode : {Mode::Legacy, Mode::Mcq}) recovery(mode);
    std::cout << "PASS timeouts, transport reset, aborts and DMA quarantine\n";
    startupFailures();
    std::cout << "PASS startup errors and capability handling\n";
    rpmb();
    std::cout << "PASS RPMB W-LUN authenticated frames, counters and error handling\n";
    windows();
    std::cout << "PASS mirrored GPT, VerifiedRoot and persistent overlay bounds\n";
    captures(argc, argv);
    std::cout << "PASS six captured GPT tables\n";
}
