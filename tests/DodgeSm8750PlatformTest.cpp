#include "Sm8750AppsSmmu.h"
#include "Sm8750BoardMap.h"
#include "Sm8750Clock.h"
#include "Sm8750RpmhCmdDb.h"
#include "Sm8750SmemGlink.h"
#include "Sm8750TlmmSpmi.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <utility>
#include <vector>

using namespace dodge::sm8750;

#define CHECK(expression) do {                                                 \
    if (!(expression)) {                                                      \
        std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression);   \
        std::abort();                                                         \
    }                                                                         \
} while (false)

struct Registers {
    std::vector<uint32_t> words;
    std::vector<std::pair<uint32_t, uint32_t>> writes;
    std::function<void(uint32_t, uint32_t)> onWrite;
    std::function<void()> onDelay;
    unsigned delays = 0;

    explicit Registers(uint32_t bytes) : words(bytes / 4) {}
    uint32_t &operator[](uint32_t offset) {
        CHECK(!(offset & 3) && offset / 4 < words.size());
        return words[offset / 4];
    }
    Mmio io() {
        return {
            this, unsigned(words.size() * 4),
            [](void *ctx, uint32_t offset) { return (*static_cast<Registers *>(ctx))[offset]; },
            [](void *ctx, uint32_t offset, uint32_t value) {
                auto &r = *static_cast<Registers *>(ctx);
                r.writes.emplace_back(offset, value);
                if (r.onWrite) r.onWrite(offset, value);
                else r[offset] = value;
            },
            [](void *ctx, unsigned us) {
                auto &r = *static_cast<Registers *>(ctx);
                r.delays += us;
                if (r.onDelay) r.onDelay();
            },
            [](void *ctx, uint32_t offset) {
                auto &r = *static_cast<Registers *>(ctx);
                return uint64_t(r[offset]) | (uint64_t(r[offset + 4]) << 32);
            },
            [](void *ctx, uint32_t offset, uint64_t value) {
                auto &r = *static_cast<Registers *>(ctx);
                r.writes.emplace_back(offset, uint32_t(value));
                r.writes.emplace_back(offset + 4, uint32_t(value >> 32));
                r[offset] = uint32_t(value);
                r[offset + 4] = uint32_t(value >> 32);
            }
        };
    }
};

void boardGeometry() {
    CHECK(board::installedDramBytes() == 0x600000000);
    CHECK(board::DramBanks[0].base == 0x80000000 && board::DramBanks[0].bytes == 0x80000000);
    CHECK(board::DramBanks[1].base == 0x880000000 && board::DramBanks[1].bytes == 0x180000000);
    CHECK(board::DramBanks[2].base == 0xa00000000 && board::DramBanks[2].bytes == 0x400000000);
    uint64_t holes = 0, runtime = 0;
    for (const auto hole : board::DramHoles) {
        CHECK(!board::usableDram(hole));
        holes += hole.bytes;
    }
    for (const auto range : board::RuntimeDram) runtime += range.bytes;
    CHECK(runtime == 24759742464 && holes + runtime == board::installedDramBytes());
    CHECK(board::Gcc.base == 0x100000 && board::Gcc.bytes == 0x1f4200);
    CHECK(board::Tcsr.base == 0xf204008 && board::Tcsr.bytes == 0x3004);
}

void boardCollision() {
    CHECK(board::usableDram({0x81960000, 0xa0000}));
    CHECK(!board::usableDram({0x81960000, 0xa0001}));
    CHECK(!board::usableDram({0x81d00000, 4096}));
    CHECK(!board::usableDram({0x82800000, 4096})); // Reusable DT reservation inside /memory.
    CHECK(board::usableDram({0x84800000, 4096}));
    CHECK(board::usableDram({0xa00000000, 4096}));
    CHECK(board::usableDram({0x9fffff000, 8192}));
    CHECK(!board::usableDram({UINT64_MAX - 4, 9}));
    CHECK(!board::usableDram({0xa00000000, 0}));
    CHECK(!board::usableDram({0x100000000, 4096}));
    CHECK((board::Range{UINT64_MAX, 1}.contains({UINT64_MAX, 1})));
}

constexpr Branch GccDirect{ClockBank::gcc, 0, 1, 0, ClockController::HardwareControl, ClockHalt::direct};
constexpr uint32_t Off = ClockController::ClockOff;

void clockGating() {
    Registers gcc(16), tcsr(16);
    ClockController clocks(gcc.io(), tcsr.io());
    gcc[0] = Off | 0x80;
    gcc.onWrite = [&](uint32_t offset, uint32_t value) {
        gcc[offset] = (value & ~Off) | ((value & 1) ? 0 : Off);
    };
    ClockStatus status{};
    CHECK(clocks.enable(GccDirect, 4) == Status::ok);
    CHECK(clocks.enable(GccDirect, 4) == Status::ok);
    CHECK(clocks.status(GccDirect, status) == Status::ok && status.references == 2 &&
          status.vote && !status.clockOff);
    CHECK(clocks.disable(GccDirect, 4) == Status::ok && gcc.writes.size() == 1);
    CHECK(clocks.disable(GccDirect, 4) == Status::ok && gcc[0] == (Off | 0x80));
    CHECK(clocks.disable(GccDirect, 4) == Status::missing);
    CHECK(clocks.enable({ClockBank::gcc, 16, 1, 0, 0, ClockHalt::direct}, 4) == Status::invalid);
    const Branch ref{ClockBank::tcsr, 8, 1, 8, 0, ClockHalt::enableReadback};
    CHECK(clocks.status(ref, status) == Status::ok && status.clockOff && !status.vote);
    CHECK(clocks.enable(ref, 4) == Status::ok && tcsr[8] == 1);
    CHECK(clocks.status(ref, status) == Status::ok && !status.clockOff && status.vote);
    CHECK(clocks.disable(ref, 4) == Status::ok && tcsr[8] == 0);
}

void clockHardwareAndShared() {
    Registers gcc(16), tcsr(16);
    ClockController clocks(gcc.io(), tcsr.io());
    const Branch shared{ClockBank::gcc, 4, 8, 8, 2, ClockHalt::sharedVote};
    gcc[4] = 0x100;
    gcc[8] = Off | 2;
    CHECK(clocks.enable(shared, 4) == Status::ok);
    ClockStatus status{};
    CHECK(clocks.status(shared, status) == Status::ok && status.hardwareGated && status.clockOff);
    gcc[8] = 0; // another voter still keeps the branch running
    CHECK(clocks.disable(shared, 4) == Status::ok && gcc[4] == 0x100);
    gcc[4] |= 8;
    CHECK(clocks.enable(shared, 4) == Status::ok);
    auto conflicting = shared;
    conflicting.cbcrOffset = 12;
    CHECK(clocks.enable(conflicting, 4) == Status::conflict);
    CHECK(clocks.disable(shared, 4) == Status::ok && gcc[4] == 0x108);
}

void clockTimeout() {
    Registers gcc(16), tcsr(16);
    ClockController clocks(gcc.io(), tcsr.io());
    gcc[0] = Off;
    CHECK(clocks.enable(GccDirect, 3) == Status::timeout);
    CHECK(gcc.delays == 3 && gcc[0] == Off);
    gcc.onDelay = [&] { gcc[0] &= ~Off; };
    CHECK(clocks.enable(GccDirect, 2) == Status::ok);
    gcc.onDelay = {};
    CHECK(clocks.disable(GccDirect, 3) == Status::timeout && (gcc[0] & 1));
    ClockStatus status{};
    CHECK(clocks.status(GccDirect, status) == Status::ok && status.references == 1);
}

struct DbFixture {
    std::vector<uint8_t> image = std::vector<uint8_t>(512);
    static constexpr uint32_t S7i = 0x40100, Other = 0x40200, Bcm = 0x50004;
    DbFixture() {
        word(0, 1);
        word(4, 0x0c0330db);
        half(8, 4);
        half(10, 0);
        half(12, 96);
        half(14, 3);
        half(24, 5);
        half(26, 72);
        half(28, 96);
        half(30, 1);
        entry(144, "smpi7", S7i);
        entry(168, "ldof3", Other);
        entry(192, "s7ialias", S7i);
        entry(216, "SH0", Bcm);
        half(216 + 20, 8);
        word(240, 1000);
        half(244, 8);
    }
    void word(size_t offset, uint32_t value) { put32(image.data() + offset, value); }
    void half(size_t offset, uint16_t value) {
        image[offset] = uint8_t(value);
        image[offset + 1] = uint8_t(value >> 8);
    }
    void entry(unsigned offset, const char *name, uint32_t address) {
        std::memcpy(image.data() + offset, name, std::strlen(name));
        word(offset + 16, address);
    }
    CmdDb view() { return {image.data(), image.size()}; }
};

void cmdDbLookup() {
    DbFixture fixture;
    auto db = fixture.view();
    CmdDbResource entry{};
    CHECK(db.lookup("smpi7", CmdDbSlave::vrm, entry) == Status::ok && entry.address == DbFixture::S7i);
    CHECK(db.lookup("s7ialias", CmdDbSlave::vrm, entry) == Status::ok && entry.address == DbFixture::S7i);
    CHECK(db.lookup("SH0", CmdDbSlave::bcm, entry) == Status::ok && entry.auxBytes == 8);
    CHECK(le32(entry.aux) == 1000 && le16(entry.aux + 4) == 8);
    CHECK(db.lookup("UNKNOWN", CmdDbSlave::bcm, entry) == Status::missing);
    CHECK(db.lookup("too-long-name", CmdDbSlave::bcm, entry) == Status::invalid);
    CHECK(db.lookup("smpi7", CmdDbSlave::bcm, entry) == Status::corrupt);
}

void cmdDbCorrupt() {
    DbFixture fixture;
    CmdDbResource entry{};
    CHECK(CmdDb(fixture.image.data(), 143).lookup("smpi7", CmdDbSlave::vrm, entry) == Status::invalid);
    fixture.half(216 + 22, 0xffff);
    CHECK(fixture.view().lookup("SH0", CmdDbSlave::bcm, entry) == Status::corrupt);
    fixture.half(216 + 22, 0);
    fixture.half(14, 0xffff);
    CHECK(fixture.view().lookup("smpi7", CmdDbSlave::vrm, entry) == Status::corrupt);
    fixture.half(14, 3);
    std::memcpy(fixture.image.data() + 192, "smpi7\0\0", 8);
    CHECK(fixture.view().lookup("smpi7", CmdDbSlave::vrm, entry) == Status::corrupt);
    fixture.word(4, 0);
    CHECK(fixture.view().lookup("SH0", CmdDbSlave::bcm, entry) == Status::corrupt);
}

struct RscModel {
    static constexpr uint32_t Base = board::RscTcsBase, Stride = board::RscTcsStride;
    Registers mmio{0x10000};
    uint32_t configWait, control, status, enable, msg, commandStride;
    std::vector<std::array<uint32_t, 3>> commands;
    unsigned selected = 0;
    unsigned liveS7i = 0;
    bool stall = false, signalIrq = true;

    explicit RscModel(unsigned major = 3)
        : configWait(major == 3 ? 0x20 : 0x10), control(configWait + 4),
          status(configWait + 8), enable(configWait + 12), msg(major == 3 ? 0x34 : 0x30),
          commandStride(major == 3 ? 24 : 20) {
        mmio[0] = major << 16;
        mmio[0xc] = (3u << 12) | (16u << 27);
        mmio[Base] = 0x87;
        for (unsigned i = 0; i < 3; ++i) mmio[Base + i * Stride + status] = 1;
        mmio.onWrite = [&](uint32_t at, uint32_t value) {
            mmio[at] = value;
            if (at == Base + 8) mmio[Base + 4] &= ~value;
            for (unsigned slot = 0; slot < 3; ++slot) {
                const unsigned base = Base + slot * Stride;
                if (at != base + control || value != 0x1010000) continue;
                selected = slot;
                mmio[base + status] = 0;
                CHECK(mmio[base + configWait] == mmio[base + enable]);
                if (!stall) finish();
            }
        };
    }
    void finish() {
        const unsigned base = Base + selected * Stride;
        for (unsigned cmd = 0; cmd < 16; ++cmd) {
            if (!(mmio[base + enable] & (1u << cmd))) continue;
            const auto at = base + msg + cmd * commandStride;
            commands.push_back({mmio[at], mmio[at + 4], mmio[at + 8]});
            if (mmio[at] == 0x108 && mmio[at + 4] == DbFixture::S7i) mmio[at + 16] = liveS7i;
            if (mmio[at] == 0x10108 && mmio[at + 4] == DbFixture::S7i) liveS7i = mmio[at + 8];
            mmio[at + 12] = 0x10100;
        }
        mmio[base + status] = 1;
        if (signalIrq) mmio[Base + 4] |= 1u << selected;
    }
};

void rpmhVrmAndBcm() {
    DbFixture fixture;
    for (unsigned major : {2u, 3u}) {
        RscModel hw(major);
        Rpmh rpmh(hw.mmio.io(), fixture.view());
        hw.mmio[RscModel::Base + hw.control] = 0x10000;
        CHECK(rpmh.voteRail("ldof3", 1800, true, 4) == Status::ok && hw.selected == 1);
        CHECK(hw.commands.size() == 2);
        CHECK((hw.commands[0] == std::array<uint32_t, 3>{0x10108, DbFixture::Other, 1800}));
        CHECK((hw.commands[1] == std::array<uint32_t, 3>{0x10108, DbFixture::Other + 4, 1}));
        CHECK(hw.mmio[RscModel::Base] == 0x87 && hw.mmio[RscModel::Base + 4] == 0);
        CHECK(hw.mmio[RscModel::Base + hw.control] == 0x10000);
        CHECK(rpmh.voteRail("ldof3", 0, false, 4) == Status::ok && hw.commands.back()[2] == 0);
        CHECK(rpmh.voteBandwidth("SH0", 101, 405, 16, 4) == Status::ok);
        CHECK((hw.commands.back() == std::array<uint32_t, 3>{0x10108, DbFixture::Bcm, 0x60000000 | (51 << 14) | 203}));
        CHECK(rpmh.voteBandwidth("SH0", UINT32_MAX, UINT32_MAX, 1, 4) == Status::ok);
        CHECK(hw.commands.back()[2] == 0x6fffffff);
        CHECK(rpmh.voteBandwidth("SH0", 0, 0, 4, 4) == Status::ok && hw.commands.back()[2] == 0x40000000);
    }
}

void rpmhS7iFloor() {
    DbFixture fixture;
    RscModel hw;
    hw.liveS7i = 1290;
    Rpmh rpmh(hw.mmio.io(), fixture.view());
    CHECK(rpmh.voteRail("smpi7", 1224, true, 4) == Status::denied);
    CHECK(rpmh.voteRail("s7ialias", 1340, false, 4) == Status::denied);
    CHECK(rpmh.voteRail("smpi7", 1341, true, 4) == Status::denied);
    CHECK(hw.mmio.writes.empty());
    CHECK(rpmh.voteRail("s7ialias", 1280, true, 4) == Status::denied);
    CHECK(hw.commands.size() == 1 && hw.commands[0][0] == 0x108);
    CHECK(rpmh.voteRail("smpi7", 1312, true, 4) == Status::ok && hw.liveS7i == 1312);
    hw.liveS7i = 1256;
    CHECK(rpmh.voteRail("smpi7", 1290, true, 4) == Status::denied);
}

void rpmhTimeoutRecovery() {
    DbFixture fixture;
    RscModel hw;
    Rpmh rpmh(hw.mmio.io(), fixture.view());
    hw.stall = true;
    CHECK(rpmh.voteRail("ldof3", 1800, true, 3) == Status::timeout && hw.mmio.delays == 3);
    CHECK(hw.mmio[RscModel::Base + hw.control] == 0x1010000);
    CHECK(hw.mmio[RscModel::Base] == 0x86);
    const auto writes = hw.mmio.writes.size();
    CHECK(rpmh.voteBandwidth("SH0", 1, 1, 1, 3) == Status::busy);
    CHECK(hw.mmio.writes.size() == writes);
    hw.finish();
    hw.stall = false;
    CHECK(rpmh.voteBandwidth("SH0", 1, 1, 1, 3) == Status::ok);
    CHECK(hw.mmio[RscModel::Base] == 0x87);
}

void rpmhMaskedCompletion() {
    DbFixture fixture;
    RscModel hw;
    hw.signalIrq = false;
    const auto at = RscModel::Base + hw.msg;
    hw.mmio[at] = 0x1122;
    hw.mmio[at + 4] = 0x3344;
    hw.mmio[at + 8] = 0x5566;
    Rpmh rpmh(hw.mmio.io(), fixture.view());
    CHECK(rpmh.voteBandwidth("SH0", 1, 1, 1, 4) == Status::ok);
    CHECK(hw.mmio[at] == 0x1122 && hw.mmio[at + 4] == 0x3344 && hw.mmio[at + 8] == 0x5566);
    CHECK(hw.mmio[RscModel::Base + 4] == 0);
    hw.stall = true;
    hw.mmio.onDelay = [&] { if (hw.mmio.delays == 1) hw.finish(); };
    CHECK(rpmh.voteBandwidth("SH0", 1, 1, 1, 4) == Status::ok);
}

struct SmemFixture {
    std::array<uint32_t, 0x5000 / 4> words{};
    static constexpr uint32_t Toc = 0x4000;
    uint32_t &at(uint32_t offset) { return words.at(offset / 4); }
    Smem view() { return {words.data(), uint32_t(sizeof words)}; }
    SmemFixture() { at(Toc) = 0x434f5424; at(Toc + 4) = 1; }
    void partition(unsigned entry, uint32_t base, uint32_t hosts) {
        const uint32_t descriptor = Toc + 32 + entry * 48;
        at(Toc + 8) = entry + 1;
        at(descriptor) = base;
        at(descriptor + 4) = 0x1000;
        at(descriptor + 12) = hosts;
        at(descriptor + 16) = 32;
        at(base) = 0x54525024;
        at(base + 4) = hosts;
        at(base + 8) = 0x1000;
        at(base + 12) = 32;
        at(base + 16) = 0x1000;
    }
    uint32_t append(uint32_t base, unsigned id, unsigned size) {
        const auto entry = base + at(base + 12);
        const unsigned padded = (size + 7) & ~7u;
        at(entry) = (id << 16) | 0xa5a5;
        at(entry + 4) = padded;
        at(entry + 8) = padded - size;
        at(base + 12) += 16 + padded;
        return entry + 16;
    }
};

void smemSocInfo() {
    SmemFixture hw;
    hw.partition(0, 0x1000, 0xfffefffe);
    const auto entry = hw.append(0x1000, 137, 68);
    hw.at(entry) = 6;
    hw.at(entry + 4) = 618;
    hw.at(entry + 8) = 0x10002;
    std::memcpy(reinterpret_cast<uint8_t *>(hw.words.data()) + entry + 12, "dodge-build", 12);
    hw.at(entry + 52) = 8;
    hw.at(entry + 56) = 2;
    hw.at(entry + 64) = 4;
    SocInfo info{};
    CHECK(hw.view().socInfo(info) == Status::ok);
    CHECK(info.socId == 618 && info.revision == 0x10002 && info.hardwarePlatform == 8 &&
          info.platformVersion == 2 && info.platformSubtype == 4 && !std::strcmp(info.buildId, "dodge-build"));
    hw.at(entry + 4) = 639;
    CHECK(hw.view().socInfo(info) == Status::ok && info.socId == 639);
    hw.at(entry + 4) = 617;
    CHECK(hw.view().socInfo(info) == Status::unsupported && info.socId == 639);
}

void smemCachedAndMalformed() {
    SmemFixture hw;
    hw.partition(0, 0x1000, 0x00020000);
    hw.at(0x1fe0) = (42u << 16) | 0xa5a5;
    hw.at(0x1fe4) = 16;
    hw.at(0x1fe8) = 3;
    hw.at(0x1010) = 0xfd0;
    SmemItem item{};
    CHECK(hw.view().item(2, 0, 42, item) == Status::ok && item.offset == 0x1fd0 && item.bytes == 13);
    CHECK(hw.view().item(0, 2, 99, item) == Status::missing);
    hw.at(0x1fe4) = UINT32_MAX;
    CHECK(hw.view().item(0, 2, 42, item) == Status::corrupt);
    hw.at(SmemFixture::Toc + 8) = 1000;
    CHECK(hw.view().item(0, 2, 42, item) == Status::corrupt);
    hw.partition(0, 0x1000, 0x00020000);
    hw.append(0x1000, 43, 8);
    hw.at(0x1024) = UINT32_MAX;
    CHECK(hw.view().item(0, 2, 43, item) == Status::corrupt);
}

struct Wire {
    uint32_t tail = 0, head = 0;
    std::array<uint32_t, 32> data{};
    GlinkPipe pipe() { return {&tail, &head, reinterpret_cast<uint8_t *>(data.data()), sizeof data}; }
    void frame(unsigned cmd, unsigned channel, uint32_t value,
               const uint8_t *payload = nullptr, unsigned bytes = 0, uint32_t left = 0,
               uint32_t overrideLength = 0) {
        uint8_t header[16]{};
        put32(header, cmd | (channel << 16));
        put32(header + 4, value);
        const unsigned headerBytes = cmd == 9 || cmd == 12 ? 16 : 8;
        if (headerBytes == 16) {
            put32(header + 8, overrideLength ? overrideLength : bytes);
            put32(header + 12, left);
        }
        auto *p = reinterpret_cast<uint8_t *>(data.data());
        for (unsigned i = 0; i < ((headerBytes + bytes + 7) & ~7u); ++i) {
            p[head] = i < headerBytes ? header[i] : i < headerBytes + bytes ? payload[i - headerBytes] : 0;
            head = (head + 1) % sizeof data;
        }
    }
};

struct Peer {
    Glink link;
    uint8_t buffer[128]{};
    std::vector<uint8_t> received;
    unsigned packets = 0, kicks = 0;

    void bind(GlinkEdge edge, GlinkPipes pipes) {
        CHECK(link.bind(edge, pipes, [](void *self) { ++static_cast<Peer *>(self)->kicks; }, this) == Status::ok);
    }
    uint16_t open(bool initiate, unsigned capacity = 128) {
        uint16_t id = 0;
        CHECK(link.channel("test", initiate, buffer, capacity,
                           [](void *self, const uint8_t *data, uint32_t bytes) {
                               auto &peer = *static_cast<Peer *>(self);
                               peer.received.assign(data, data + bytes);
                               ++peer.packets;
                           }, this, id) == Status::ok);
        return id;
    }
    void poll() {
        unsigned consumed;
        const auto result = link.poll(32, consumed);
        CHECK(result == Status::ok || result == Status::again);
    }
};

void smemGlinkBinding() {
    SmemFixture hw;
    hw.partition(0, 0x1000, 2u << 16);
    hw.partition(1, 0x2000, 1u << 16);
    const auto adspDesc = hw.append(0x1000, 478, 32);
    const auto adspTx = hw.append(0x1000, 479, 128);
    hw.append(0x2000, 478, 32);
    hw.append(0x2000, 479, 128);
    const auto mssRx = hw.append(0x2000, 480, 128);
    GlinkPipes pipes{};
    CHECK(smemGlinkPipes(hw.view(), GlinkEdge::adsp, pipes) == Status::ok);
    CHECK(pipes.tx.head == &hw.at(adspDesc + 4) &&
          pipes.tx.data == hw.view().base() + adspTx && !pipes.rx.data);
    Peer peer;
    peer.bind(GlinkEdge::adsp, pipes);
    peer.poll();
    CHECK(hw.at(adspDesc + 4) == 8);
    const auto adspRx = hw.append(0x1000, 480, 128);
    CHECK(smemGlinkPipes(hw.view(), GlinkEdge::adsp, pipes) == Status::ok);
    CHECK(pipes.rx.data == hw.view().base() + adspRx);
    CHECK(peer.link.attachReceive(pipes.rx) == Status::ok);
    CHECK(smemGlinkPipes(hw.view(), GlinkEdge::mss, pipes) == Status::ok &&
          pipes.rx.data == hw.view().base() + mssRx);
}

void glinkRpmToc() {
    std::array<uint32_t, 512 / 4> ram{};
    auto *toc = ram.data() + 64;
    toc[0] = 0x67727430;
    toc[1] = 2;
    toc[2] = 0x61703272;
    toc[3] = 0;
    toc[4] = 64;
    toc[5] = 0x72326170;
    toc[6] = 72;
    toc[7] = 64;
    GlinkPipes pipes{};
    CHECK(rpmGlinkPipes(ram.data(), sizeof ram, pipes) == Status::ok &&
          pipes.tx.head == ram.data() + 1 && pipes.rx.head == ram.data() + 19);
    toc[6] = 64;
    CHECK(rpmGlinkPipes(ram.data(), sizeof ram, pipes) == Status::corrupt);
    toc[6] = 240;
    toc[7] = UINT32_MAX;
    CHECK(rpmGlinkPipes(ram.data(), sizeof ram, pipes) == Status::corrupt);
}

void glinkHandshakeAndWrap() {
    for (const auto edge : {GlinkEdge::rpm, GlinkEdge::adsp, GlinkEdge::mss}) {
        Wire aToB, bToA;
        aToB.head = aToB.tail = 120;
        bToA.head = bToA.tail = 112;
        Peer a, b;
        a.bind(edge, {aToB.pipe(), bToA.pipe()});
        b.bind(edge, {bToA.pipe(), aToB.pipe()});
        const auto id = a.open(true);
        const auto listener = b.open(false);
        for (unsigned i = 0; i < 5; ++i) { a.poll(); b.poll(); }
        const uint8_t message[] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
        for (unsigned i = 0; i < 5; ++i) {
            CHECK(a.link.send(id, message, sizeof message) == Status::ok);
            b.poll();
            a.poll();
        }
        CHECK(b.packets == 5 && b.received == std::vector<uint8_t>(message, message + sizeof message));
        CHECK(a.kicks && b.kicks && aToB.head == aToB.tail && bToA.head == bToA.tail);
        CHECK(a.link.close(id) == Status::ok);
        for (unsigned i = 0; i < 5; ++i) { a.poll(); b.poll(); }
        CHECK(a.link.send(id, message, sizeof message) == Status::missing);
        CHECK(b.link.close(listener) == Status::missing);
    }
}

void glinkBackpressure() {
    Wire aToB, bToA;
    Peer a, b;
    a.bind(GlinkEdge::rpm, {aToB.pipe(), bToA.pipe()});
    b.bind(GlinkEdge::rpm, {bToA.pipe(), aToB.pipe()});
    const auto id = a.open(true);
    for (unsigned i = 0; i < 4; ++i) { a.poll(); b.poll(); }
    const auto listener = b.open(false);
    for (unsigned i = 0; i < 4; ++i) { a.poll(); b.poll(); }
    uint8_t data[88]{};
    CHECK(a.link.send(id, data, sizeof data) == Status::ok);
    const auto head = aToB.head;
    CHECK(a.link.send(id, data, sizeof data) == Status::again && aToB.head == head);
    CHECK(a.link.send(id, data, UINT32_MAX) == Status::noSpace && aToB.head == head);
    b.poll();
    CHECK(a.link.send(id, data, sizeof data) == Status::ok);
    b.poll();
    CHECK(b.packets == 2);
    CHECK(b.link.close(listener) == Status::ok);
}

void glinkFragmentsAndOverflow() {
    Wire tx, rx;
    Peer p;
    p.bind(GlinkEdge::rpm, {tx.pipe(), rx.pipe()});
    const auto id = p.open(true, 16);
    rx.frame(1, 1, 0);
    p.poll();
    rx.frame(4, id, 0);
    const uint8_t name[] = {'t', 'e', 's', 't', 0};
    rx.frame(2, 57, sizeof name, name, sizeof name);
    p.poll();
    const uint8_t a[] = {1, 2, 3}, b[] = {4, 5};
    rx.frame(9, 57, 0, a, sizeof a, 2);
    p.poll();
    CHECK(p.packets == 0);
    rx.frame(12, 57, 0, b, sizeof b);
    p.poll();
    CHECK(p.packets == 1 && p.received == std::vector<uint8_t>({1, 2, 3, 4, 5}));
    rx.frame(9, 57, 0, a, sizeof a, 100);
    unsigned consumed = 9;
    const auto tail = rx.tail;
    CHECK(p.link.poll(1, consumed) == Status::corrupt && consumed == 0 && rx.tail == tail);
    CHECK(p.link.poll(1, consumed) == Status::corrupt && p.packets == 1);
}

void glinkOversizedFrameAndIndices() {
    Wire tx, rx;
    Peer p;
    p.bind(GlinkEdge::adsp, {tx.pipe(), rx.pipe()});
    rx.frame(1, 1, 1);
    p.poll();
    rx.frame(9, 1, 1, nullptr, 0, 0, UINT32_MAX);
    unsigned consumed;
    CHECK(p.link.poll(1, consumed) == Status::corrupt && consumed == 0);

    Wire tx2, rx2;
    Peer q;
    q.bind(GlinkEdge::mss, {tx2.pipe(), rx2.pipe()});
    rx2.head = UINT32_MAX;
    CHECK(q.link.poll(1, consumed) == Status::corrupt && consumed == 0);
}

void glinkVersionFallbackAndRingAliasing() {
    Wire tx, rx;
    Glink link;
    auto alias = rx.pipe();
    alias.data = tx.pipe().data;
    CHECK(link.bind(GlinkEdge::mss, {tx.pipe(), alias}, [](void *) {}, nullptr) == Status::invalid);

    Peer p;
    p.bind(GlinkEdge::mss, {tx.pipe(), rx.pipe()});
    const auto id = p.open(true);
    rx.frame(1, 1, 0);
    p.poll();
    CHECK(tx.head == 16 && tx.data[2] == 0x10000 && tx.data[3] == 0);
    rx.frame(1, 1, 0);
    p.poll();
    CHECK(tx.head == 32 && tx.data[4] == (2u | (uint32_t(id) << 16)));
}

void tlmmConfiguration() {
    Registers mmio(board::Tlmm.bytes);
    Tlmm gpio(mmio.io());
    const auto pin = Tlmm::GpioBase + 87 * Tlmm::GpioStride;
    mmio[pin] = (1u << 11) | (1u << 20);
    CHECK(gpio.configure(87, 0, Pull::up, 8, true, true) == Status::ok);
    CHECK(mmio[pin] == ((1u << 20) | (3u << 11) | (1u << 9) | (3u << 6) | 3u));
    CHECK(mmio.writes[1].first == pin + 4 && mmio.writes[2].first == pin && mmio[pin + 4] == 2);
    CHECK(gpio.write(87, false) == Status::ok && mmio[pin + 4] == 0);
    CHECK(gpio.configure(87, 0, Pull::none, 2, false, false) == Status::ok);
    CHECK(gpio.write(87, true) == Status::denied);
    mmio[pin + 4] = 1;
    bool high = false;
    CHECK(gpio.read(87, high) == Status::ok && high);
    CHECK(gpio.configure(87, 2, Pull::down, 4, false, false) == Status::ok);
    CHECK(gpio.read(87, high) == Status::denied);
}

void tlmmIrqAndBounds() {
    Registers mmio(board::Tlmm.bytes);
    Tlmm gpio(mmio.io());
    const auto pin = Tlmm::GpioBase + 214 * Tlmm::GpioStride;
    mmio[pin + 8] = 0x80000000;
    CHECK(gpio.configureIrq(214, GpioIrq::both, true) == Status::ok && mmio[pin + 8] == 0x8000031f);
    mmio[pin + 12] = 1;
    bool pending = false;
    CHECK(gpio.irqPending(214, pending) == Status::ok && pending);
    CHECK(gpio.acknowledgeIrq(214) == Status::ok && mmio[pin + 12] == 0);
    CHECK(gpio.configureIrq(214, GpioIrq::low, false) == Status::ok && mmio[pin + 8] == 0x80000300);
    const auto writes = mmio.writes.size();
    CHECK(gpio.configure(215, 0, Pull::down, 4, false, false) == Status::invalid);
    CHECK(gpio.configure(0, 0, Pull::down, 5, false, false) == Status::invalid);
    CHECK(gpio.configure(0, 16, Pull::none, 4, false, false) == Status::invalid);
    CHECK(gpio.configureIrq(UINT32_MAX, GpioIrq::both, true) == Status::invalid);
    CHECK(mmio.writes.size() == writes);
}

struct SpmiModel {
    Registers core{0x3000}, config0{0x4000}, config1{0x4000}, obs{0x100}, channels{0x4000};
    Spmi spmi{core.io(), config0.io(), config1.io(), obs.io(), channels.io()};
    uint32_t seconds = 1794355200;
    uint8_t enabled = 0x80;
    uint32_t hwStatus = 1;
    bool rollover = false;
    unsigned counterReads = 0;

    SpmiModel() {
        core[0] = 0x70000000;
        core[4] = 3;
        core[8] = 1;
        core[0x2004] = 0x6100;
        core[0x2008] = 0x3a000;
        core[0x200c] = 0x4b000;
        config0[8] = 2;
        obs.onWrite = [&](uint32_t at, uint32_t value) {
            obs[at] = value;
            const auto reg = (value >> 4) & 0xff;
            if (reg == 0x46) obs[at + 0x18] = enabled;
            else if (reg == 0x48) {
                ++counterReads;
                obs[at + 0x18] = rollover && counterReads == 1 ? seconds - 1 : seconds;
            } else {
                obs[at + 0x18] = 0x44332211;
                obs[at + 0x1c] = 0x88776655;
            }
            obs[at + 8] = hwStatus;
        };
        channels.onWrite = [&](uint32_t at, uint32_t value) {
            channels[at] = value;
            if (!(at & 0xfff)) channels[at + 8] = hwStatus;
        };
    }
};

void spmiReadWriteAndBounds() {
    SpmiModel hw;
    uint8_t bytes[8]{};
    CHECK(hw.spmi.read(0, 3, 0xa0f8, bytes, sizeof bytes, 4) == Status::ok);
    CHECK(bytes[0] == 0x11 && bytes[7] == 0x88 && hw.obs[0x40] == ((1u << 27) | 0xf87));
    CHECK(hw.spmi.write(0, 3, 0xa000, bytes, 1, 4) == Status::denied);
    CHECK(hw.spmi.write(1, 4, 0xb0f8, bytes, 8, 4) == Status::ok);
    CHECK(hw.channels[0x3010] == 0x44332211 && hw.channels[0x3014] == 0x88776655);
    CHECK(hw.channels[0x3000] == 0xf87);
    CHECK(hw.spmi.read(1, 0, 0x6146, bytes, 1, 4) == Status::missing);
    const auto writes = hw.obs.writes.size();
    CHECK(hw.spmi.read(0, 3, 0xa0ff, bytes, 2, 4) == Status::invalid);
    CHECK(hw.spmi.read(0, 16, 0xa000, bytes, 1, 4) == Status::invalid);
    CHECK(hw.spmi.read(2, 3, 0xa000, bytes, 1, 4) == Status::invalid);
    CHECK(hw.spmi.write(0, 3, 0xa000, nullptr, 1, 4) == Status::invalid);
    CHECK(hw.obs.writes.size() == writes);
    hw.core[4] = 1025;
    CHECK(hw.spmi.read(0, 0, 0x6146, bytes, 1, 4) == Status::unsupported);
}

void spmiTimeoutAndRecovery() {
    SpmiModel hw;
    hw.hwStatus = 0;
    uint8_t result = 42;
    CHECK(hw.spmi.read(0, 0, 0x6146, &result, 1, 3) == Status::timeout);
    CHECK(result == 42 && hw.obs.delays == 3 && hw.obs.writes.size() == 1);
    CHECK(hw.spmi.read(0, 3, 0xa001, &result, 1, 3) == Status::busy && hw.obs.writes.size() == 1);
    hw.obs[0x28] = 1;
    hw.hwStatus = 5;
    CHECK(hw.spmi.read(0, 0, 0x6146, &result, 1, 3) == Status::denied && result == 42);
    hw.hwStatus = 1;
    CHECK(hw.spmi.read(0, 0, 0x6146, &result, 1, 3) == Status::ok && result == 0x80);
}

void rtcValidAndRollover() {
    SpmiModel hw;
    uint64_t time = 0;
    CHECK(hw.spmi.readRtc(time, 4) == Status::ok && time == hw.seconds);
    hw.counterReads = 0;
    hw.seconds = 1794355200 & ~0xffu;
    hw.rollover = true;
    CHECK(hw.spmi.readRtc(time, 4) == Status::ok && time == hw.seconds && hw.counterReads == 4);
    hw.rollover = false;
    hw.seconds = 12345;
    CHECK(hw.spmi.readRtc(time, 4, 1794355200) == Status::ok && time == 1794367545);
}

void rtcInvalidClock() {
    SpmiModel hw;
    uint64_t time = 123;
    hw.enabled = 0;
    CHECK(hw.spmi.readRtc(time, 4) == Status::uninitialized && time == 123 && hw.counterReads == 0);
    hw.enabled = 0x80;
    for (const unsigned invalid : {0u, 2u, 4102444800u, UINT32_MAX}) {
        hw.seconds = invalid;
        CHECK(hw.spmi.readRtc(time, 4) == Status::uninitialized && time == 123);
    }
    hw.seconds = 1794355200;
    CHECK(hw.spmi.readRtc(time, 4, INT64_MAX) == Status::uninitialized && time == 123);
    CHECK(hw.spmi.readRtc(time, 4, INT64_MIN) == Status::uninitialized && time == 123);
    hw.hwStatus = 9;
    CHECK(hw.spmi.readRtc(time, 4) == Status::ioError && time == 123);
}

struct SmmuModel {
    static constexpr uint32_t ContextBase = 0x4000;
    Registers hw{0x100000};
    AppsSmmu smmu{hw.io()};

    SmmuModel() {
        hw[0] = 1u << 10;
        hw[0x20] = 0x48000000 | (15 << 9) | 8;
        hw[0x24] = (1u << 28) | (1u << 16) | 4;
        hw[0x28] = (1u << 12) | (2u << 8) | (5u << 4);
        for (unsigned i = 0; i < 8; ++i) hw[0xc00 + 4 * i] = 2u << 16;
        hw.onWrite = [&](uint32_t at, uint32_t value) {
            if (at >= ContextBase && (at & 0xfff) == 0x58) hw[at] &= ~value;
            else hw[at] = value;
        };
    }
};

void smmuContextsAndStreams() {
    SmmuModel m;
    m.hw[0x800] = 0x80030060; // Firmware owns a mask covering 0x60 through 0x63.
    m.hw[0xc00] = 1;
    m.hw[0x5034] = 1; // Firmware's AArch32 short-descriptor context already uses ASID 1.
    TablePage aPool[5], bPool[4];
    SmmuContext a, b;
    CHECK(m.smmu.allocate(a, {aPool, 0xa01000000, 5}, 4) == Status::ok);
    CHECK(m.smmu.allocate(b, {bPool, 0xa01000000, 4}, 4) == Status::conflict);
    CHECK(m.smmu.allocate(b, {bPool, 0xa02000000, 4}, 4) == Status::ok);
    unsigned aBank, bBank;
    CHECK(m.smmu.contextBank(a, aBank) == Status::ok && aBank == 2);
    CHECK(m.smmu.contextBank(b, bBank) == Status::ok && bBank == 3);
    CHECK((m.hw[0x6024] >> 16) == 2 && (m.hw[0x7024] >> 16) == 3);
    CHECK((m.hw[0x6030] & 63) == 25 && (m.hw[0x6030] & (3u << 14)) == 0);
    CHECK(m.smmu.bindStream(a, 0x61, 4) == Status::conflict);
    CHECK(m.smmu.bindStream(a, 0x64, 4) == Status::ok);
    CHECK(m.smmu.bindStream(b, 0x64, 4) == Status::conflict);
    CHECK(m.smmu.bindStream(b, 0x80, 4) == Status::ok);
    CHECK(m.hw[0xc04] == aBank && m.hw[0xc08] == bBank);
    CHECK(m.smmu.release(a, 4) == Status::ok && m.hw[0x800] == 0x80030060 &&
          m.hw[0xc00] == 1 && m.hw[0xc04] == (2u << 16) && m.hw[0x808] == 0x80000080);
    CHECK(m.smmu.unbindStream(b, 0x80, 4) == Status::ok);
    CHECK(m.smmu.release(b, 4) == Status::ok);
    CHECK(m.smmu.allocate(a, {aPool, 0xa01000000, 5}, 4) == Status::ok);
    CHECK(m.smmu.contextBank(a, aBank) == Status::ok && aBank == 2);
    CHECK(m.smmu.release(a, 4) == Status::ok);
}

void smmuPageMapping() {
    SmmuModel m;
    TablePage aPool[5], bPool[4];
    SmmuContext a, b;
    CHECK(m.smmu.allocate(a, {aPool, 0xa01000000, 5}, 4) == Status::ok);
    CHECK(m.smmu.allocate(b, {bPool, 0xa02000000, 4}, 4) == Status::ok);
    CHECK(m.smmu.mapPage(a, 0x12345000, 0x880000000, PageAccess::readOnly, 4) == Status::ok);
    CHECK(m.smmu.mapPage(b, 0x12345000, 0xa00001000, PageAccess::readWrite, 4) == Status::ok);
    CHECK((aPool[2].entries[0x145] & (1u << 7)) && !(bPool[2].entries[0x145] & (1u << 7)));
    CHECK((aPool[2].entries[0x145] & 0x60000000000000ull) == 0x60000000000000ull);
    uint64_t physical;
    CHECK(m.smmu.translate(a, 0x12345456, physical) == Status::ok && physical == 0x880000456);
    CHECK(m.smmu.translate(b, 0x12345456, physical) == Status::ok && physical == 0xa00001456);
    CHECK(m.smmu.mapPage(a, 0x12345000, 0x880001000, PageAccess::readWrite, 4) == Status::conflict);
    CHECK(m.smmu.mapPage(a, 0x12346000, 0x81d00000, PageAccess::readWrite, 4) == Status::denied);
    CHECK(m.smmu.mapPage(a, 0x12346000, 0xa02000000, PageAccess::readWrite, 4) == Status::denied);
    CHECK(m.smmu.mapPage(a, 0x8000000000, 0x880002000, PageAccess::readWrite, 4) == Status::invalid);
    CHECK(m.smmu.mapPage(a, 0x12346001, 0x880002000, PageAccess::readWrite, 4) == Status::invalid);
    CHECK(m.smmu.unmapPage(a, 0x12345000, 4) == Status::ok && aPool[0].entries[0] == 0);
    CHECK(m.smmu.translate(a, 0x12345000, physical) == Status::missing);
    CHECK(m.smmu.translate(b, 0x12345000, physical) == Status::ok && physical == 0xa00001000);
    CHECK(m.smmu.unmapPage(a, 0x12345000, 4) == Status::missing);
    CHECK(m.smmu.release(b, 4) == Status::ok && m.smmu.release(a, 4) == Status::ok);
}

void smmuTableExhaustionAndReuse() {
    SmmuModel m;
    TablePage pool[3];
    SmmuContext context;
    CHECK(m.smmu.allocate(context, {pool, 0xa01000000, 2}, 4) == Status::ok);
    CHECK(m.smmu.mapPage(context, 0, 0x880000000, PageAccess::readWrite, 4) == Status::noSpace);
    CHECK(pool[0].entries[0] == 0);
    CHECK(m.smmu.release(context, 4) == Status::ok);
    CHECK(m.smmu.allocate(context, {pool, 0xa01000000, 3}, 4) == Status::ok);
    CHECK(m.smmu.mapPage(context, 0, 0x880000000, PageAccess::readWrite, 4) == Status::ok);
    CHECK(m.smmu.mapPage(context, 1ull << 30, 0x880001000, PageAccess::readWrite, 4) == Status::noSpace);
    CHECK(m.smmu.unmapPage(context, 0, 4) == Status::ok);
    CHECK(m.smmu.mapPage(context, 1ull << 30, 0x880001000, PageAccess::readWrite, 4) == Status::ok);
    CHECK(m.smmu.release(context, 4) == Status::ok);
}

void smmuTimeoutRecovery() {
    SmmuModel m;
    TablePage pool[3];
    SmmuContext c;
    const uint32_t status = SmmuModel::ContextBase + 0x1000 + 0x7f4;
    CHECK(m.smmu.allocate(c, {pool, 0xa01000000, 3}, 4) == Status::ok);
    CHECK(m.smmu.mapPage(c, 0, 0x880000000, PageAccess::readWrite, 4) == Status::ok);
    m.hw[status] = 1;
    CHECK(m.smmu.unmapPage(c, 0, 3) == Status::timeout);
    CHECK(m.hw.delays == 3);
    CHECK(m.smmu.mapPage(c, 0, 0x880000000, PageAccess::readWrite, 4) == Status::busy);
    m.hw[status] = 0;
    CHECK(m.smmu.synchronize(c, 4) == Status::ok);
    CHECK(m.smmu.mapPage(c, 0, 0x880000000, PageAccess::readWrite, 4) == Status::ok);
    CHECK(m.smmu.bindStream(c, 0x42, 4) == Status::ok);
    m.hw[0x74] = 1;
    CHECK(m.smmu.release(c, 3) == Status::timeout);
    CHECK(m.hw[0xc00] == (2u << 16) && m.hw[0x800] == 0 && m.hw[0x5000] != 0);
    m.hw[0x74] = 0;
    CHECK(m.smmu.release(c, 4) == Status::ok && m.hw[0x5000] == 0);
}

void smmuRejectAliasedTablePools() {
    SmmuModel m;
    TablePage aPool[3], bPool[3];
    SmmuContext a, b;
    const auto mapped = 0xa02000000;
    CHECK(m.smmu.allocate(a, {aPool, 0xa01000000, 3}, 4) == Status::ok);
    CHECK(m.smmu.allocate(b, {aPool, mapped, 3}, 4) == Status::conflict);
    CHECK(m.smmu.mapPage(a, 0, mapped, PageAccess::readWrite, 4) == Status::ok);
    CHECK(m.smmu.allocate(b, {bPool, mapped, 3}, 4) == Status::conflict);
    m.hw[0x57f4] = 1;
    CHECK(m.smmu.unmapPage(a, 0, 4) == Status::timeout);
    CHECK(m.smmu.allocate(b, {bPool, mapped, 3}, 4) == Status::busy);
    m.hw[0x57f4] = 0;
    CHECK(m.smmu.synchronize(a, 4) == Status::ok);
    CHECK(m.smmu.allocate(b, {bPool, mapped, 3}, 4) == Status::ok);
    CHECK(m.smmu.release(a, 4) == Status::ok && m.smmu.release(b, 4) == Status::ok);
}

void smmuRejectUnsafeHardware() {
    SmmuModel m;
    TablePage pool[3];
    SmmuContext context;
    CHECK(m.smmu.allocate(context, {pool, 0x81d00000, 3}, 4) == Status::denied);
    m.hw[0] = 0;
    CHECK(m.smmu.allocate(context, {pool, 0xa01000000, 3}, 4) == Status::unsupported);
    CHECK(m.hw.writes.empty());
    m.hw[0] = 1u << 10;
    m.hw[0x5000 + 0x7f4] = 1;
    CHECK(m.smmu.allocate(context, {pool, 0xa01000000, 3}, 4) == Status::timeout);
    CHECK(m.hw[0x5000] == 0);
    m.hw[0x5000 + 0x7f4] = 0;
    CHECK(m.smmu.release(context, 4) == Status::ok);
    SmmuContext other;
    CHECK(m.smmu.bindStream(other, 1, 4) == Status::invalid);
}

void printRange(const char *key, board::Range r) {
    std::printf("%s %llx %llx\n", key, static_cast<unsigned long long>(r.base),
                static_cast<unsigned long long>(r.bytes));
}

void printBoardRanges() {
    for (auto r : board::DramBanks) printRange("bank", r);
    for (auto r : board::RuntimeDram) printRange("runtime", r);
    for (auto r : board::DramHoles) printRange("hole", r);
    for (auto r : board::StaticReservations) printRange("reservation", r.range);
    for (auto r : {board::GicDistributor, board::GicRedistributors, board::GicIts}) printRange("gic", r);
    for (auto r : board::AppsRsc) printRange("rsc", r);
    for (auto r : board::CameraRsc) printRange("rsc", r);
    printRange("rsc", board::DisplayRsc);
    for (unsigned i = 0; i < 2; ++i) {
        for (auto r : {board::SpmiCore, board::SpmiConfig[i], board::SpmiChannels,
                       board::SpmiObserver, board::SpmiInterrupt[i]}) printRange("spmi", r);
    }
    printRange("spmi", board::SpmiDebug);
    printRange("spmi", board::SpmiDebugFuse);
    printRange("tlmm", board::Tlmm);
    printRange("shared", board::Smem);
    printRange("shared", board::Ipcc);
    printRange("cmddb", board::CmdDb);
    printRange("smmu", board::AppsSmmu);
    for (auto r : board::AppsSmmuTbus) printRange("smmu", r);
    printRange("rtc", {board::Pmk8550Rtc, 0});
    printRange("rtc", {board::Pmk8550Alarm, 0});
    printRange("rtc", {board::Pmk8550Sid, 0});
}

int main(int argc, char **argv) {
    if (argc == 2 && !std::strcmp(argv[1], "--board-ranges")) {
        printBoardRanges();
        return 0;
    }
    CHECK(argc == 1);
    const struct {const char *name; void (*run)();} cases[] = {
        {"dram_geometry", boardGeometry},
        {"dram_reservation_collisions", boardCollision},
        {"clock_enable_disable_refcount", clockGating},
        {"clock_hardware_control_shared_votes", clockHardwareAndShared},
        {"clock_timeout_rollback", clockTimeout},
        {"cmd_db_lookup", cmdDbLookup},
        {"cmd_db_malformed_entries", cmdDbCorrupt},
        {"rpmh_vrm_and_bcm_tcs", rpmhVrmAndBcm},
        {"rpmh_ufs_s7i_floor", rpmhS7iFloor},
        {"rpmh_timeout_recovery", rpmhTimeoutRecovery},
        {"rpmh_masked_completion_and_register_restore", rpmhMaskedCompletion},
        {"smem_soc_and_board_info", smemSocInfo},
        {"smem_cached_items_and_bounds", smemCachedAndMalformed},
        {"glink_smem_adsp_and_mss_binding", smemGlinkBinding},
        {"glink_rpm_message_ram_toc", glinkRpmToc},
        {"glink_handshake_wraparound_close", glinkHandshakeAndWrap},
        {"glink_fifo_backpressure", glinkBackpressure},
        {"glink_fragment_reassembly_overflow", glinkFragmentsAndOverflow},
        {"glink_malformed_frame_and_indices", glinkOversizedFrameAndIndices},
        {"glink_feature_fallback_and_ring_aliasing", glinkVersionFallbackAndRingAliasing},
        {"tlmm_mux_pull_drive_direction", tlmmConfiguration},
        {"tlmm_irq_and_register_bounds", tlmmIrqAndBounds},
        {"spmi_v7_apid_read_write_bounds", spmiReadWriteAndBounds},
        {"spmi_timeout_recovery_and_denial", spmiTimeoutAndRecovery},
        {"pmk8550_rtc_epoch_and_rollover", rtcValidAndRollover},
        {"pmk8550_rtc_invalid_clock", rtcInvalidClock},
        {"smmu_context_stream_isolation", smmuContextsAndStreams},
        {"smmu_4k_mapping_unmapping", smmuPageMapping},
        {"smmu_table_exhaustion_reuse", smmuTableExhaustionAndReuse},
        {"smmu_tlb_timeout_and_recovery", smmuTimeoutRecovery},
        {"smmu_table_pool_alias_rejection", smmuRejectAliasedTablePools},
        {"smmu_unsafe_hardware_rejection", smmuRejectUnsafeHardware},
    };
    for (const auto &test : cases) {
        test.run();
        std::printf("PASS %s\n", test.name);
    }
}
