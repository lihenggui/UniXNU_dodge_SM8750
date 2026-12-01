// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeKeyStoreAesPolicy.h"
#include "DodgeRpmbRollback.h"
#include "DodgeSeedAtomicSync.h"
#include "DodgeTrng27.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <string_view>
#include <vector>

using namespace dodge::security27;

namespace {

unsigned passed;
#define CHECK(expression) do { \
    if (!(expression)) { \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression); \
        std::abort(); \
    } \
} while (false)

void test(const char *name, void (*run)()) {
    run();
    ++passed;
    std::printf("PASS %s\n", name);
}

using Bytes = std::vector<uint8_t>;
using Seed = std::array<uint8_t, PrngSeedBytes>;

bool sha256(const void *bytes, size_t size, uint8_t out[32]) {
    unsigned written = 0;
    return EVP_Digest(bytes, size, out, &written, EVP_sha256(), nullptr) == 1 && written == 32;
}

bool zero(const void *data, size_t size) {
    const auto *bytes = static_cast<const uint8_t *>(data);
    return std::all_of(bytes, bytes + size, [](uint8_t value) { return value == 0; });
}

template <class T>
bool zero(const T &value) {
    return zero(&value, sizeof(value));
}

struct TrngModel {
    std::vector<uint32_t> words;
    size_t cursor = 0;
    unsigned reads = 0, delays = 0;
    bool shortRead = false;

    TrngIo io() {
        return {this,
            [](void *context, unsigned offset, uint32_t &word) {
                auto &model = *static_cast<TrngModel *>(context);
                ++model.reads;
                if (offset == 4) {
                    word = model.shortRead || model.cursor < model.words.size();
                    return true;
                }
                CHECK(offset == 0);
                if (model.cursor == model.words.size()) return false;
                word = model.words[model.cursor++];
                return true;
            },
            [](void *context, unsigned duration) {
                CHECK(duration == 200);
                ++static_cast<TrngModel *>(context)->delays;
            }};
    }
};

void trngValid() {
    TrngModel model{{0x11223344, 0x01020304, 2, 3, 4, 5, 6, 7, 8}};
    DodgeTrng27 trng(model.io());
    DodgeTrng27::Session session;
    CHECK(trng.open(0, 0, session) == TrngResult::Ok);
    Seed sample;
    CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::Ok);
    CHECK(sample[0] == 4 && sample[1] == 3 && sample[2] == 2 && sample[3] == 1);
    CHECK(sample[28] == 8 && model.cursor == 9 && model.delays == 0);
    model.words.insert(model.words.end(), {9, 10, 11, 12, 13, 14, 15, 16});
    CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::Ok && sample[0] == 9);
}

void trngAuthorization() {
    TrngModel model{{1, 2}};
    DodgeTrng27 trng(model.io()), other(model.io());
    DodgeTrng27::Session session;
    Seed sample;
    sample.fill(0xa5);
    CHECK(trng.open(501, 0, session) == TrngResult::NotPrivileged);
    CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::NotPrivileged && zero(sample));
    CHECK(trng.open(0, 1, session) == TrngResult::Invalid);
    CHECK(trng.open(0, 0, session) == TrngResult::Ok);
    CHECK(other.read(session, sample.data(), sample.size()) == TrngResult::NotPrivileged);
    CHECK(trng.read(session, sample.data(), 31) == TrngResult::Invalid);
    session.close();
    CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::NotPrivileged && !model.reads);
}

void trngHealth() {
    for (auto words : {std::vector<uint32_t>{9, 4, 4}, {0, 0}, {UINT32_MAX, UINT32_MAX}, {4, 2, 0}, {4, 2, UINT32_MAX}}) {
        TrngModel model{words};
        DodgeTrng27 trng(model.io());
        DodgeTrng27::Session session;
        Seed sample;
        CHECK(trng.open(0, 0, session) == TrngResult::Ok);
        sample.fill(0xa5);
        CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::HealthFailure && zero(sample));
        const unsigned reads = model.reads;
        CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::HealthFailure && model.reads == reads);
        CHECK(trng.open(0, 0, session) == TrngResult::HealthFailure);
    }

    TrngModel model{{90, 1, 2, 3, 4, 5, 6, 7, 8, 8}};
    DodgeTrng27 trng(model.io());
    DodgeTrng27::Session session;
    Seed sample;
    CHECK(trng.open(0, 0, session) == TrngResult::Ok);
    CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::Ok);
    CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::HealthFailure && zero(sample));
}

void trngPartial() {
    for (bool shortRead : {false, true}) {
        TrngModel model{{16, 17, 18}};
        model.shortRead = shortRead;
        DodgeTrng27 trng(model.io());
        DodgeTrng27::Session session;
        Seed sample;
        CHECK(trng.open(0, 0, session) == TrngResult::Ok);
        sample.fill(0xa5);
        CHECK(trng.read(session, sample.data(), sample.size()) ==
              (shortRead ? TrngResult::IoError : TrngResult::Timeout));
        CHECK(zero(sample) && model.delays == (shortRead ? 0u : 50u));
        // A partial request cannot reset the continuous test's reference.
        model.words.push_back(18);
        CHECK(trng.read(session, sample.data(), sample.size()) == TrngResult::HealthFailure);
    }
}

void trngMmioMapping() {
    std::array<uint32_t, 1024> registers{};
    registers[0] = 33;
    registers[1] = 1;
    TrngMapping mapping{registers.data(), sizeof(registers), [](unsigned) { CHECK(false); }};
    CHECK(TrngPhysical == 0x10c3000);
    auto io = trngMmio(mapping);
    uint32_t word = 0;
    CHECK(io.read32(io.context, 4, word) && word == 1);
    CHECK(io.read32(io.context, 0, word) && word == 33);
    CHECK(!io.read32(io.context, 8, word));
    mapping.bytes -= 4;
    CHECK(!io.read32(io.context, 0, word));
}

uint32_t be(const uint8_t *data, size_t width) {
    uint32_t value = 0;
    while (width--) value = value * 256 + *data++;
    return value;
}

void put(uint8_t *data, size_t width, uint32_t value) {
    while (width) {
        data[--width] = uint8_t(value & 255);
        value /= 256;
    }
}

struct RpmbModel {
    enum Fault {
        None, CounterMac, DataMac, WriteMac, CounterReplay, DataReplay, LowerCounter, CounterExpired,
        BadResult, WrongAddress, BadWriteCounter, LostResult, WrongReadback, ReusedChallenge, ShortTransfer,
    } fault = None;

    static constexpr uint16_t Address = 0x123;
    static constexpr uint8_t Region = 2;
    const std::array<uint8_t, 32> key{0x98, 0xfe, 0x43};
    std::array<uint8_t, 256> block{};
    RpmbFrame pending{}, result{}, oldCounter{}, oldData{};
    uint32_t counter = 0, issuedChallenges = 0;
    unsigned reads = 0, writes = 0;
    bool locked = false, unavailable = false;
    std::vector<uint16_t> commands;

    void mac(const RpmbFrame &frame, uint8_t out[32]) const {
        const auto *wire = reinterpret_cast<const uint8_t *>(&frame);
        unsigned size = 0;
        CHECK(HMAC(EVP_sha256(), key.data(), key.size(), wire + 228, 284, out, &size) == out && size == 32);
    }

    bool transfer(uint8_t lun, const uint8_t cdb[12], RpmbFrame &frame) {
        CHECK(locked && lun == 0xc4);
        const uint8_t want[] = {cdb[0], 0xec, Region, 1, 0, 0, 0, 0, 2, 0, 0, 0};
        CHECK(std::memcmp(cdb, want, sizeof(want)) == 0);
        if (fault == ShortTransfer) return false;
        if (cdb[0] == 0xa2) {
            frame = pending;
            ++reads;
            return !(fault == LostResult && be(frame.message, 2) == 0x300);
        }
        CHECK(cdb[0] == 0xb5);
        pending = {};
        const unsigned message = be(frame.message, 2);
        commands.push_back(uint16_t(message));
        if (message == 2) {
            std::copy_n(frame.nonce, 16, pending.nonce);
            put(pending.message, 2, 0x200);
            put(pending.writeCounter, 4, fault == LowerCounter ? counter - 1 : counter);
            if (fault == CounterExpired) put(pending.result, 2, 0x80);
            mac(pending, pending.mac);
            if (fault == CounterMac) pending.mac[31] ^= 1;
            if (fault == CounterReplay) pending = oldCounter;
            else oldCounter = pending;
        } else if (message == 4) {
            CHECK(be(frame.address, 2) == Address && be(frame.blockCount, 2) == 1);
            std::copy_n(frame.nonce, 16, pending.nonce);
            std::copy(block.begin(), block.end(), pending.data);
            put(pending.message, 2, 0x400);
            put(pending.address, 2, fault == WrongAddress ? Address - 1 : Address);
            put(pending.blockCount, 2, 1);
            if (fault == BadResult) put(pending.result, 2, 6);
            if (fault == WrongReadback && commands.size() > 1 && commands[commands.size() - 2] == 5)
                pending.data[31] ^= 1;
            mac(pending, pending.mac);
            if (fault == DataMac) pending.data[40] ^= 1;
            if (fault == DataReplay) pending = oldData;
            else oldData = pending;
        } else if (message == 3) {
            uint8_t expected[32];
            mac(frame, expected);
            CHECK(!std::memcmp(expected, frame.mac, sizeof(expected)));
            CHECK(be(frame.address, 2) == Address && be(frame.blockCount, 2) == 1 && zero(frame.nonce));
            CHECK(be(frame.writeCounter, 4) == counter && counter != UINT32_MAX);
            std::copy_n(frame.data, block.size(), block.begin());
            ++counter;
            ++writes;
            result = {};
            put(result.message, 2, 0x300);
            put(result.address, 2, Address);
            put(result.writeCounter, 4, fault == BadWriteCounter ? counter + 1 : counter);
            mac(result, result.mac);
            if (fault == WriteMac) result.mac[0] ^= 1;
        } else {
            CHECK(message == 5);
            pending = result;
        }
        return true;
    }

    RpmbIo io() {
        return {this,
            [](void *context) {
                auto &model = *static_cast<RpmbModel *>(context);
                CHECK(!model.locked);
                return !model.unavailable && (model.locked = true);
            },
            [](void *context) {
                auto &model = *static_cast<RpmbModel *>(context);
                CHECK(model.locked);
                model.locked = false;
            },
            [](void *context, uint8_t lun, const uint8_t cdb[12], RpmbFrame &frame) {
                return static_cast<RpmbModel *>(context)->transfer(lun, cdb, frame);
            },
            [](void *context, uint8_t nonce[16]) {
                auto &model = *static_cast<RpmbModel *>(context);
                const uint32_t serial = model.fault == ReusedChallenge ? 42 : ++model.issuedChallenges;
                std::memset(nonce, 0x55, 16);
                put(nonce + 4, 4, serial);
                return true;
            },
            [](void *context, const void *bytes, size_t size, uint8_t mac[32]) {
                const auto &model = *static_cast<RpmbModel *>(context);
                CHECK(size == 284);
                unsigned written = 0;
                return HMAC(EVP_sha256(), model.key.data(), model.key.size(),
                            static_cast<const uint8_t *>(bytes), size, mac, &written) == mac && written == 32;
            }};
    }

    DodgeRpmbRollback policy() { return {io(), Region, Address, 5}; }
};

void rpmbPersistence() {
    RpmbModel model;
    auto policy = model.policy();
    RpmbBootState state{};
    CHECK(policy.commitBoot(5, state) == RpmbResult::Unprovisioned && zero(state));
    CHECK(policy.provision(4, state) == RpmbResult::Rollback && !model.writes);
    model.commands.clear();
    CHECK(policy.provision(5, state) == RpmbResult::Ok);
    CHECK(model.commands == (std::vector<uint16_t>{2, 4, 3, 5, 4}));
    CHECK(state.generation == 5 && state.writeCounter == 1 && be(state.bootNonce, 4) == 1);
    CHECK(policy.provision(5, state) == RpmbResult::AlreadyProvisioned && zero(state));
    CHECK(policy.commitBoot(7, state) == RpmbResult::Ok && state.writeCounter == 2);
    const RpmbBootState prior = state;
    auto rebooted = model.policy();
    CHECK(rebooted.commitBoot(6, state) == RpmbResult::Rollback && zero(state));
    CHECK(model.writes == 2);
    CHECK(rebooted.commitBoot(7, state) == RpmbResult::Ok && state.generation == 7 && state.writeCounter == 3);
    CHECK(std::memcmp(prior.bootNonce, state.bootNonce, 16) != 0 && !model.locked);
}

void rpmbRefusals() {
    using Model = RpmbModel;
    struct Case { Model::Fault fault; RpmbResult result; };
    for (const Case &testCase : {
            Case{Model::CounterMac, RpmbResult::Authentication}, {Model::DataMac, RpmbResult::Authentication},
            {Model::WriteMac, RpmbResult::Authentication}, {Model::CounterReplay, RpmbResult::Replay},
            {Model::DataReplay, RpmbResult::Replay}, {Model::LowerCounter, RpmbResult::Counter},
            {Model::CounterExpired, RpmbResult::Counter}, {Model::BadResult, RpmbResult::DeviceRejected},
            {Model::WrongAddress, RpmbResult::DeviceRejected}, {Model::BadWriteCounter, RpmbResult::Counter},
            {Model::WrongReadback, RpmbResult::Replay}, {Model::ReusedChallenge, RpmbResult::Replay},
            {Model::ShortTransfer, RpmbResult::IoError}}) {
        Model model;
        auto policy = model.policy();
        RpmbBootState state{};
        CHECK(policy.provision(8, state) == RpmbResult::Ok);
        model.fault = testCase.fault;
        CHECK(policy.commitBoot(8, state) == testCase.result && zero(state) && !model.locked);
    }
}

void rpmbAmbiguousWrite() {
    RpmbModel model;
    auto policy = model.policy();
    RpmbBootState state{};
    CHECK(policy.provision(5, state) == RpmbResult::Ok);
    model.fault = RpmbModel::LostResult;
    CHECK(policy.commitBoot(6, state) == RpmbResult::IoError && zero(state) && model.writes == 2);
    model.fault = RpmbModel::None;
    auto rebooted = model.policy();
    CHECK(rebooted.commitBoot(5, state) == RpmbResult::Rollback);
    CHECK(rebooted.commitBoot(6, state) == RpmbResult::Ok && state.writeCounter == 3);
    model.unavailable = true;
    CHECK(policy.commitBoot(7, state) == RpmbResult::Busy && zero(state));
}

void rpmbRecordValidation() {
    RpmbModel model;
    auto policy = model.policy();
    RpmbBootState state{};
    CHECK(policy.provision(5, state) == RpmbResult::Ok);
    const auto old = model.block;
    CHECK(policy.commitBoot(9, state) == RpmbResult::Ok);
    const auto current = model.block;
    model.block.fill(0);
    CHECK(policy.commitBoot(9, state) == RpmbResult::Replay);
    model.block = old;
    CHECK(policy.commitBoot(9, state) == RpmbResult::Replay);
    model.block = current;
    model.block[23] ^= 1;
    CHECK(policy.commitBoot(9, state) == RpmbResult::InvalidRecord);
    model.block = current;
    auto rebooted = model.policy();
    model.counter = 1;
    CHECK(rebooted.commitBoot(9, state) == RpmbResult::Counter);
    model.counter = UINT32_MAX;
    CHECK(rebooted.commitBoot(9, state) == RpmbResult::Counter && zero(state));
}

struct SeedDisk {
    struct File {
        bool exists = false, synced = false;
        SeedFileInfo info{true, 0, 0, 0600, 1, 0, 0};
        Bytes contents;
    };

    enum Slot { Main, Backup, Temp };
    using Files = std::array<File, 3>;
    Files live{}, durable{};
    std::vector<std::string_view> events;
    unsigned operations = 0, cutAt = 0;
    bool powerLost = false, tempOpen = false, keepUnsyncedRename = false, failFullSync = false;
    bool failPrimaryRead = false;

    static Slot slot(const char *name) {
        if (std::string_view(name) == "prng.seed") return Main;
        if (std::string_view(name) == "prng.seed.last-good") return Backup;
        CHECK(std::string_view(name) == ".prng.seed.dodge27.tmp");
        return Temp;
    }

    bool operation(std::string_view name) {
        if (powerLost) return false;
        events.push_back(name);
        if (++operations == cutAt) {
            powerLost = true;
            return false;
        }
        return true;
    }

    void reboot() {
        live = durable;
        tempOpen = powerLost = false;
        cutAt = operations = 0;
        events.clear();
    }

    void legacyWrite(const Seed &seed) {
        live[Main] = {};
        live[Main].exists = live[Main].synced = true;
        live[Main].contents.assign(seed.begin(), seed.end());
        durable = live;
    }

    SeedFileIo io() {
        return {this, sha256,
            [](void *context, const char *name, uint8_t *bytes, size_t capacity, SeedFileInfo &info) {
                auto &disk = *static_cast<SeedDisk *>(context);
                const Slot which = slot(name);
                CHECK(which != Temp);
                if (disk.powerLost || (disk.failPrimaryRead && which == Main)) return SeedRead::IoError;
                const auto &file = disk.live[which];
                if (!file.exists) return SeedRead::Missing;
                info = file.info;
                info.length = file.contents.size();
                info.bytesRead = std::min(capacity, file.contents.size());
                std::copy_n(file.contents.begin(), info.bytesRead, bytes);
                return SeedRead::Ok;
            },
            [](void *context, const char *name) {
                auto &disk = *static_cast<SeedDisk *>(context);
                CHECK(slot(name) == Temp);
                if (!disk.operation("unlink temp")) return false;
                CHECK(!disk.tempOpen);
                disk.live[Temp] = {};
                return true;
            },
            [](void *context, const char *name, uint32_t mode) {
                auto &disk = *static_cast<SeedDisk *>(context);
                CHECK(slot(name) == Temp && !disk.live[Temp].exists && mode == 0600);
                if (!disk.operation("create temp")) return false;
                disk.tempOpen = disk.live[Temp].exists = true;
                return true;
            },
            [](void *context, const uint8_t *bytes, size_t size) -> size_t {
                auto &disk = *static_cast<SeedDisk *>(context);
                CHECK(disk.tempOpen);
                const size_t written = disk.operation("write temp") ? size : size / 2;
                disk.live[Temp].contents.assign(bytes, bytes + written);
                return written;
            },
            [](void *context, unsigned long command) {
                auto &disk = *static_cast<SeedDisk *>(context);
                CHECK(disk.tempOpen && command == 51);
                if (!disk.operation("F_FULLFSYNC") || disk.failFullSync) return false;
                disk.live[Temp].synced = true;
                disk.durable[Temp] = disk.live[Temp];
                return true;
            },
            [](void *context) {
                auto &disk = *static_cast<SeedDisk *>(context);
                CHECK(disk.tempOpen);
                disk.tempOpen = false;
                return disk.operation("close temp");
            },
            [](void *context, const char *temporary, const char *name) {
                auto &disk = *static_cast<SeedDisk *>(context);
                CHECK(slot(temporary) == Temp && slot(name) != Temp);
                CHECK(!disk.tempOpen && disk.live[Temp].exists && disk.live[Temp].synced);
                const Slot destination = slot(name);
                if (!disk.operation(destination == Main ? "rename primary" : "rename fallback")) return false;
                disk.live[destination] = disk.live[Temp];
                disk.live[Temp] = {};
                if (disk.keepUnsyncedRename) disk.durable = disk.live;
                return true;
            },
            [](void *context) {
                auto &disk = *static_cast<SeedDisk *>(context);
                if (!disk.operation("fsync directory")) return false;
                disk.durable = disk.live;
                return true;
            }};
    }
};

const Seed OldSeed{0x33, 0x44, 0x55, 0x66}, NewSeed{0x77, 0x88, 0x99, 0xaa};

void seedAtomicWrites() {
    SeedDisk disk;
    DodgeSeedAtomicSync sync(disk.io());
    Seed out;
    CHECK(sync.recover(out.data(), out.size()) == SeedResult::NoValidSeed && zero(out));
    CHECK(sync.persist(OldSeed.data(), OldSeed.size()) == SeedResult::Ok);
    disk.events.clear();
    CHECK(sync.persist(NewSeed.data(), NewSeed.size()) == SeedResult::Ok);
    CHECK(disk.events == (std::vector<std::string_view>{
        "unlink temp", "create temp", "write temp", "F_FULLFSYNC", "close temp", "rename fallback", "fsync directory",
        "unlink temp", "create temp", "write temp", "F_FULLFSYNC", "close temp", "rename primary", "fsync directory"}));
    CHECK(disk.durable[SeedDisk::Main].contents == Bytes(NewSeed.begin(), NewSeed.end()));
    CHECK(sync.recover(out.data(), out.size()) == SeedResult::Ok && out == NewSeed);
    CHECK(sync.persist(nullptr, 0) == SeedResult::Invalid);
    const auto stats = sync.diagnostics();
    CHECK(stats.attempts == 3 && stats.completed == 2 && stats.failed == 1 && stats.fallbackRecoveries == 0);
    CHECK(stats.lastPersistResult == SeedResult::Invalid);
}

void seedPowerLoss() {
    for (bool keepRename : {false, true}) {
        for (unsigned step = 1; step <= 14; ++step) {
            SeedDisk disk;
            disk.legacyWrite(OldSeed);
            disk.cutAt = step;
            disk.keepUnsyncedRename = keepRename;
            DodgeSeedAtomicSync before(disk.io());
            CHECK(before.persist(NewSeed.data(), NewSeed.size()) != SeedResult::Ok && disk.powerLost);
            CHECK(before.diagnostics().failed == 1);
            disk.reboot();
            DodgeSeedAtomicSync after(disk.io());
            Seed out;
            CHECK(after.recover(out.data(), out.size()) == SeedResult::Ok);
            CHECK(out == (step == 14 && keepRename ? NewSeed : OldSeed));
            CHECK(after.persist(NewSeed.data(), NewSeed.size()) == SeedResult::Ok);
            CHECK(after.recover(out.data(), out.size()) == SeedResult::Ok && out == NewSeed);
        }
    }
}

void seedFallback() {
    SeedDisk disk;
    disk.legacyWrite(OldSeed);
    DodgeSeedAtomicSync sync(disk.io());
    CHECK(sync.persist(NewSeed.data(), NewSeed.size()) == SeedResult::Ok);
    Seed out;
    const auto primary = disk.live[SeedDisk::Main];
    for (int damage = 0; damage < 8; ++damage) {
        auto &bad = disk.live[SeedDisk::Main] = primary;
        switch (damage) {
            case 0: bad.contents.resize(13); break; // Legacy in-place truncation.
            case 1: bad.info.links = 2; break;
            case 2: bad.info.mode = 0644; break;
            case 3: bad.info.uid = 501; break;
            case 4: bad.info.gid = 20; break;
            case 5: bad.info.regular = false; break;
            case 6: bad.contents.assign(PrngSeedBytes, 0xff); break;
            case 7: bad.exists = false; break;
        }
        CHECK(sync.recover(out.data(), out.size()) == SeedResult::Ok && out == OldSeed);
    }
    CHECK(sync.diagnostics().fallbackRecoveries == 8);
    disk.live[SeedDisk::Backup].contents[15] ^= 1;
    CHECK(sync.recover(out.data(), out.size()) == SeedResult::NoValidSeed && zero(out));
}

void seedFailureAndRetry() {
    SeedDisk disk;
    disk.legacyWrite(OldSeed);
    DodgeSeedAtomicSync sync(disk.io());
    disk.failFullSync = true;
    CHECK(sync.persist(NewSeed.data(), NewSeed.size()) == SeedResult::FullSyncError);
    CHECK(!disk.tempOpen && !disk.live[SeedDisk::Temp].exists);
    disk.failFullSync = false;
    CHECK(sync.persist(NewSeed.data(), NewSeed.size()) == SeedResult::Ok);
    disk.failPrimaryRead = true;
    CHECK(sync.persist(OldSeed.data(), OldSeed.size()) == SeedResult::ReadError);
    Seed out;
    CHECK(sync.recover(out.data(), out.size()) == SeedResult::Ok && out == OldSeed);
    disk.failPrimaryRead = false;
    disk.live[SeedDisk::Main].contents.resize(0);
    const auto backup = disk.live[SeedDisk::Backup].contents;
    CHECK(sync.persist(NewSeed.data(), NewSeed.size()) == SeedResult::Ok);
    CHECK(disk.live[SeedDisk::Backup].contents == backup);
}

struct SecurityModel {
    std::array<uint8_t, 8> identity{1, 2, 3, 4, 5, 6, 7, 8};
    size_t identityBytes = identity.size();
    bool cryptoPost = true;
    SoftwareAesPost aesPost{1, 1, 1};
    unsigned started = 0, operations = 0, forwarded = 0;
    int32_t aesResult = IoSuccess;
    bool badReply = false;

    KeyStoreAesIo io() {
        return {this,
            [](void *context, const char *path, const char *name, uint8_t *out, size_t capacity) {
                const auto &model = *static_cast<SecurityModel *>(context);
                CHECK(std::string_view(path) == "/chosen" && std::string_view(name) == "unique-chip-id");
                CHECK(capacity == model.identity.size());
                std::copy_n(model.identity.begin(), std::min(model.identityBytes, capacity), out);
                return model.identityBytes;
            },
            [](void *context) { return static_cast<SecurityModel *>(context)->cryptoPost; },
            [](void *context) { return static_cast<SecurityModel *>(context)->aesPost; },
            sha256,
            [](void *context, uint32_t selector, int32_t handle, void *out, size_t &bytes) {
                auto &model = *static_cast<SecurityModel *>(context);
                CHECK(selector == 17 || selector == 35);
                CHECK(handle == 0 || handle == -3);
                ++model.forwarded;
                if (model.badReply) {
                    ++bytes;
                    return IoSuccess;
                }
                CHECK(bytes >= 2);
                auto *encoded = static_cast<uint8_t *>(out);
                encoded[0] = 0x30;
                encoded[1] = 0;
                bytes = 2;
                return IoSuccess;
            }};
    }

    static int32_t perform(void *context, const SoftwareAesKey &key) {
        auto &model = *static_cast<SecurityModel *>(context);
        ++model.operations;
        CHECK(key.bits == 128 && key.selector == 0 && zero(key.bytes + 16, 16));
        const char label[] = "UniXNU software AES key 0x899";
        uint8_t data[sizeof(label) + 8];
        uint8_t hash[32];
        std::memcpy(data, label, sizeof(label));
        std::memcpy(data + sizeof(label), model.identity.data(), model.identity.size());
        CHECK(sha256(data, sizeof(data), hash));
        CHECK(!std::memcmp(key.bytes, hash, 16));
        return model.aesResult;
    }

    static int32_t start(void *context) {
        ++static_cast<SecurityModel *>(context)->started;
        return IoSuccess;
    }
};

void aesKnownAnswer() {
    SecurityModel model;
    DodgeKeyStoreAesPolicy policy(model.io());
    SoftwareAesKey scratch;
    auto encrypt = [](void *, const SoftwareAesKey &key) -> int32_t {
        const uint8_t plain[16] = {}, iv[16] = {};
        const uint8_t expected[] = {
            0x39, 0xb3, 0x28, 0x22, 0x2e, 0x54, 0xa3, 0xc4,
            0x5e, 0xba, 0xde, 0x2e, 0x38, 0x6b, 0x7b, 0xee,
        };
        uint8_t result[32] = {};
        int produced = 0, tail = 0;
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        CHECK(ctx);
        CHECK(EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, key.bytes, iv) == 1);
        CHECK(EVP_CIPHER_CTX_set_padding(ctx, 0) == 1);
        CHECK(EVP_EncryptUpdate(ctx, result, &produced, plain, sizeof(plain)) == 1);
        CHECK(EVP_EncryptFinal_ex(ctx, result + produced, &tail) == 1);
        EVP_CIPHER_CTX_free(ctx);
        CHECK(produced + tail == sizeof(expected) && !std::memcmp(result, expected, sizeof(expected)));
        return IoSuccess;
    };
    CHECK(policy.withAes899Key(0x899, 128, scratch, encrypt, nullptr) == IoSuccess && zero(scratch));
}

void aesKeyLifetime() {
    SecurityModel model;
    const auto io = model.io();
    DodgeKeyStoreAesPolicy policy(io);
    SoftwareAesKey scratch;
    CHECK(policy.aesKeySupported(0x899) && !policy.aesKeySupported(0x8a1));
    for (const int32_t result : {IoSuccess, IoError, IoBadArgument}) {
        model.aesResult = result;
        std::memset(&scratch, 0x5a, sizeof(scratch));
        CHECK(policy.withAes899Key(0x899, 128, scratch, model.perform, &model) == result && zero(scratch));
    }
    model.identity[0] ^= 1;
    model.aesResult = IoSuccess;
    CHECK(policy.withAes899Key(0x899, 128, scratch, model.perform, &model) == IoSuccess && zero(scratch));
    CHECK(policy.withAes899Key(0x8a1, 128, scratch, model.perform, &model) == IoUnsupported && zero(scratch));
    CHECK(policy.withAes899Key(0x899, 256, scratch, model.perform, &model) == IoBadArgument && zero(scratch));
    CHECK(policy.withAes899Key(0x899, 128, scratch, nullptr, &model) == IoBadArgument && zero(scratch));
    CHECK(model.operations == 4);
    auto broken = io;
    broken.sha256 = [](const void *, size_t, uint8_t digest[32]) {
        std::memset(digest, 0x44, 32);
        return false;
    };
    DodgeKeyStoreAesPolicy failing(broken);
    CHECK(failing.withAes899Key(0x899, 128, scratch, model.perform, &model) == IoError && zero(scratch));
    CHECK(model.operations == 4);
}

void securitySchedulerGate() {
    SecurityModel model;
    DodgeKeyStoreAesPolicy policy(model.io());
    SoftwareAesKey scratch;
    for (size_t size : {0u, 4u, 7u, 9u}) {
        model.identityBytes = size;
        CHECK(!policy.aesKeySupported(0x899));
        CHECK(policy.startBootSchedulers(model.start, &model) == IoNotReady);
        CHECK(policy.withAes899Key(0x899, 128, scratch, model.perform, &model) == IoNotReady && zero(scratch));
    }
    model.identityBytes = model.identity.size();
    const auto identity = model.identity;
    model.identity.fill(0);
    CHECK(!policy.aesKeySupported(0x899) && policy.startBootSchedulers(model.start, &model) == IoNotReady);
    model.identity = identity;
    model.cryptoPost = false;
    CHECK(!policy.aesKeySupported(0x899) && policy.startBootSchedulers(model.start, &model) == IoNotReady);
    model.cryptoPost = true;
    for (SoftwareAesPost status : {SoftwareAesPost{0, 1, 1}, {1, 2, 1}, {1, 1, 2}}) {
        model.aesPost = status;
        CHECK(!policy.aesKeySupported(0x899) && policy.startBootSchedulers(model.start, &model) == IoNotReady);
    }
    CHECK(!model.started && !model.operations);
    model.aesPost = {1, 1, 1};
    CHECK(policy.startBootSchedulers(model.start, &model) == IoSuccess && model.started == 1);
}

void keyStoreHandleRefusal() {
    SecurityModel model;
    DodgeKeyStoreAesPolicy policy(model.io());
    uint8_t out[16] = {};
    for (uint32_t selector : {17u, 35u}) {
        for (uint64_t handle : {uint64_t(int64_t(-501)), uint64_t(uint32_t(-501)), uint64_t(int64_t(-4))}) {
            std::memset(out, 0xa5, sizeof(out));
            size_t size = sizeof(out);
            CHECK(policy.keyStoreState(selector, &handle, 1, out, size) == int32_t(0xe00002f0u));
            CHECK(size == 0 && std::all_of(out, out + sizeof(out), [](uint8_t byte) { return byte == 0xa5; }));
        }
        CHECK(model.forwarded == (selector == 17 ? 0u : 2u));
        const uint64_t device = uint64_t(int64_t(-3));
        size_t size = sizeof(out);
        CHECK(policy.keyStoreState(selector, &device, 1, out, size) == IoSuccess && size == 2);
        size = sizeof(out);
        CHECK(policy.keyStoreState(selector, nullptr, 0, out, size) == IoSuccess && size == 2);
    }
    CHECK(model.forwarded == 4);
    size_t size = sizeof(out);
    CHECK(policy.keyStoreState(17, nullptr, 1, out, size) == IoBadArgument && !size);
    const uint64_t invalid = UINT64_C(0xffff0000fffffe0b);
    size = sizeof(out);
    CHECK(policy.keyStoreState(35, &invalid, 1, out, size) == IoBadArgument && !size);
    CHECK(model.forwarded == 4);
    model.aesPost.interface = 0;
    size = sizeof(out);
    CHECK(policy.keyStoreState(17, nullptr, 0, out, size) == IoNotReady && !size);
    model.aesPost.interface = 1;
    model.badReply = true;
    size = sizeof(out);
    CHECK(policy.keyStoreState(35, nullptr, 0, out, size) == IoError && !size);
}

} // namespace

int main() {
    test("trng-valid", trngValid);
    test("trng-root-session", trngAuthorization);
    test("trng-continuous-health", trngHealth);
    test("trng-partial-and-timeout", trngPartial);
    test("trng-mmio", trngMmioMapping);
    test("rpmb-persistent-generation-and-nonce", rpmbPersistence);
    test("rpmb-authentication-counter-replay", rpmbRefusals);
    test("rpmb-ambiguous-write", rpmbAmbiguousWrite);
    test("rpmb-record-validation", rpmbRecordValidation);
    test("seed-atomic-publication", seedAtomicWrites);
    test("seed-crash-boundaries", seedPowerLoss);
    test("seed-fallback-validation", seedFallback);
    test("seed-sync-failures-and-retry", seedFailureAndRetry);
    test("aes-0x899-cbc-known-answer", aesKnownAnswer);
    test("aes-0x899-key-and-scrubbing", aesKeyLifetime);
    test("scheduler-identity-and-post-gates", securitySchedulerGate);
    test("keystore-per-user-not-found", keyStoreHandleRefusal);
    std::printf("RESULT %u/%u\n", passed, 17u);
}
