// SPDX-License-Identifier: BSD-2-Clause-Patent
#define main reference_bringup_main
#include "Test/bringup.cpp"
#undef main
#include "DodgeWifiMac27.h"
#include "nw_control.h"

#include <array>

namespace dodge::wifi27 {

namespace {
struct BoardModel {
    Hw hardware = kHw;
    unsigned claims{}, fences{}, releases{};
    bool failFence{}, failRelease{};
    std::vector<unsigned> sideband;

    BoardOps ops() {
        hardware.ctx = this;
        return {&hardware,
            [](void *p) { ++static_cast<BoardModel *>(p)->claims; return true; },
            [](void *p, const Pin &pin) {
                static_cast<BoardModel *>(p)->sideband.push_back(pin.gpio);
                return true;
            },
            [](void *p) {
                auto &m = *static_cast<BoardModel *>(p);
                ++m.fences;
                return !m.failFence;
            },
            [](void *p) {
                auto &m = *static_cast<BoardModel *>(p);
                ++m.releases;
                return !m.failRelease;
            }};
    }
};
void resetBoardModel() {
    reset();
    M.relaxed = true;
}

void sourceModel() { CHECK(reference_bringup_main() == 0); }

void boardPower() {
    resetBoardModel();
    Board board;
    BoardModel model;
    auto ops = model.ops();
    CHECK(board.start(nullptr) == Result::Unavailable);
    CHECK(board.start(&ops, 3) == Result::Invalid && M.writes.empty());
    CHECK(board.start(&ops) == Result::Ok && board.state() == BoardState::Ready);
    CHECK(board.pciIdentity() == 0x110e17cb && M.phyWrites == 128);
    CHECK(model.sideband == (std::vector<unsigned>{18, 19, 104, 202, 203}));
    CHECK(M.perstHigh && (reg(kWinTlmm, 16 * kTlmmPinStride + 4) & 2));
    CHECK(M.votes.size() == 16 && model.claims == 1);
    for (const auto &vote : M.votes) {
        CHECK(vote.resource != "ldob8");
        if (vote.resource == "smpi7") CHECK(vote.reg == 8 && vote.value == 7);
    }
    CHECK(board.pollLink() == Result::Ok && board.start(&ops) == Result::Busy);
    CHECK(board.shutdown() == Result::Ok && board.state() == BoardState::Off);
    CHECK(!(reg(kWinTlmm, 16 * kTlmmPinStride + 4) & 2) && !M.perstHigh);
    CHECK(model.fences == 1 && model.releases == 1 && M.votes.size() == 16);
    CHECK(board.shutdown() == Result::Ok && model.releases == 1);
}

void boardGuard() {
    Board board;
    BoardModel model;
    auto ops = model.ops();
    resetBoardModel();
    railOf(0x8ad)->readable = false;
    CHECK(board.start(&ops) == Result::Denied);
    CHECK(!model.claims && M.votes.empty() && M.writes.empty());
    railOf(0x8ad)->readable = true;
    railOf(0x8ad)->mv = 1311;
    CHECK(board.start(&ops) == Result::Denied && M.votes.empty());
    railOf(0x8ad)->mv = 1312;
    railOf(0x8ad)->enable = 0;
    CHECK(board.start(&ops) == Result::Denied && M.votes.empty());
    resetBoardModel();
    M.endpointId = 0x123417cb;
    CHECK(board.start(&ops) == Result::Fault && board.bringupError() == kErrEndpoint);
    CHECK(board.state() == BoardState::Off && model.fences == 1 && model.releases == 1);
}

void boardRecovery() {
    resetBoardModel();
    Board board;
    BoardModel model;
    auto ops = model.ops();
    CHECK(board.start(&ops) == Result::Ok);
    reg(kWinDbi, dbi::kPortDebug1) = 0;
    model.failFence = true;
    CHECK(board.pollLink() == Result::Fault && board.state() == BoardState::Quarantined);
    CHECK(model.fences == 1 && model.releases == 0 && M.perstHigh);
    CHECK(board.start(&ops) == Result::Busy);
    model.failFence = false;
    model.failRelease = true;
    CHECK(board.shutdown() == Result::Fault && !M.perstHigh);
    CHECK(model.fences == 2 && model.releases == 1);
    model.failRelease = false;
    CHECK(board.shutdown() == Result::Ok && model.fences == 2 && model.releases == 2);
    resetBoardModel();
    CHECK(board.start(&ops, 1) == Result::Ok && board.pollLink() == Result::Ok);
    CHECK(board.shutdown() == Result::Ok);
}

struct TransportModel {
    bool failStage{}, failQuiesce{}, failCpuSync{}, failPost{}, unmapped{};
    unsigned schedules{}, stages{}, cpuSyncs{}, deviceSyncs{};
    uint32_t dispatched{};
    DmaDescriptor descriptor{};
    std::vector<DmaCompletion> posted, finished;
    TransportOps ops() {
        return {this,
            [](void *, DmaWindow w, uint32_t mask) { return w.stream == kEndpointStream && mask == 0xffff; },
            [](void *p, const FirmwareBundle &bundle) {
                auto &m = *static_cast<TransportModel *>(p);
                CHECK(bundle.boardId == 255 && bundle.board.bytes == 8);
                ++m.stages;
                return !m.failStage;
            },
            [](void *p, DmaBuffer, Direction) { return !static_cast<TransportModel *>(p)->unmapped; },
            [](void *p, DmaBuffer, Direction, bool device) {
                auto &m = *static_cast<TransportModel *>(p);
                if (device) ++m.deviceSyncs; else ++m.cpuSyncs;
                return device || !m.failCpuSync;
            },
            [](void *p, Ring ring, uint8_t pipe, DmaBuffer data, const DmaDescriptor &desc, uint64_t token) {
                auto &m = *static_cast<TransportModel *>(p);
                if (m.failPost) return false;
                m.descriptor = desc;
                m.posted.push_back({ring, pipe, token, data.bytes, true});
                return true;
            },
            [](void *p) { ++static_cast<TransportModel *>(p)->schedules; },
            [](void *p, uint32_t bits) { static_cast<TransportModel *>(p)->dispatched |= bits; },
            [](void *p, const DmaCompletion &event) { static_cast<TransportModel *>(p)->finished.push_back(event); },
            [](void *p) { return !static_cast<TransportModel *>(p)->failQuiesce; }};
    }
};

constexpr uint8_t image[8]{1, 2, 3};
constexpr FirmwareBundle bundle{{image, 8}, {image, 8}, {image, 8}, {}, {}, {}, 255};
constexpr DmaWindow window{0x100000, 0x10000, kEndpointStream};

struct RadioFixture {
    Board board;
    BoardModel boardModel;
    Transport transport;
    TransportModel transportModel;
    void start(bool firmware = true) {
        resetBoardModel();
        const auto boardOps = boardModel.ops();
        const auto transportOps = transportModel.ops();
        CHECK(transport.start(board, &transportOps, window, 0xffff) == Result::Unavailable);
        CHECK(board.start(&boardOps) == Result::Ok);
        CHECK(transport.start(board, &transportOps, {window.base + 1, window.bytes, kEndpointStream}, 0xffff) ==
              Result::Invalid);
        CHECK(transport.start(board, &transportOps, {window.base, window.bytes, kRootStream}, 0xffff) == Result::Invalid);
        CHECK(transport.start(board, &transportOps, window, 0xffff) == Result::Ok);
        if (firmware) {
            CHECK(transport.stageFirmware(bundle) == Result::Ok);
            CHECK(transport.missionMode() == Result::Ok && transport.ready());
        }
    }
    void stop() {
        CHECK(transport.stop() == Result::Ok);
        CHECK(board.shutdown() == Result::Ok);
    }
};

void firmware() {
    RadioFixture fixture;
    fixture.start(false);
    auto &transport = fixture.transport;
    CHECK(transport.missionMode() == Result::Unavailable && !transport.ready());
    uint64_t id;
    CHECK(transport.enqueue(Ring::MhiRx, 0, {window.base, 8}, id) == Result::Unavailable);
    auto invalid = bundle;
    invalid.board = {};
    CHECK(transport.stageFirmware(invalid) == Result::Invalid && fixture.transportModel.stages == 0);
    invalid = bundle;
    invalid.board.bytes = 256 * 1024 + 1;
    CHECK(transport.stageFirmware(invalid) == Result::Invalid);
    CHECK(transport.stageFirmware(bundle) == Result::Ok && !transport.ready());
    CHECK(transport.stageFirmware(bundle) == Result::Busy);
    CHECK(transport.enqueue(Ring::CeRx, 0, {window.base, 8}, id) == Result::Unavailable);
    CHECK(transport.enqueue(Ring::MhiRx, 0, {window.base, 8}, id) == Result::Ok);
    const auto &mhi = fixture.transportModel.descriptor;
    CHECK(mhi.wireBytes == 16 && mhi.words[0] == window.base && mhi.words[2] == 8 && mhi.words[3] == 0x20200);
    CHECK(transport.missionMode() == Result::Ok && transport.ready());
    fixture.stop();
    CHECK(fixture.transportModel.finished.size() == 1 && !fixture.transportModel.finished.back().success);
}

void dmaMsi() {
    RadioFixture fixture;
    fixture.start();
    auto &transport = fixture.transport;
    auto &model = fixture.transportModel;
    uint64_t scratch{};
    CHECK(!transport.irq(1u << 16) && model.schedules == 0);
    CHECK(transport.irq(4) && transport.irq(0x8018) && model.schedules == 1);
    CHECK(transport.work() == 0x801c && model.dispatched == 0x801c && !transport.work());
    CHECK(transport.irq(1) && model.schedules == 2);
    CHECK(transport.enqueue(Ring::CeTx, 9, {window.base, 8}, scratch) == Result::Invalid);
    CHECK(transport.enqueue(Ring::MhiTx, 1, {window.base, 8}, scratch) == Result::Invalid);
    CHECK(transport.enqueue(Ring::MhiTx, 0, {window.base, 8193}, scratch) == Result::Invalid);
    CHECK(transport.enqueue(Ring::CeTx, 0, {window.base - 1, 8}, scratch) == Result::Invalid);
    CHECK(transport.enqueue(Ring::CeTx, 0, {window.base + window.bytes - 1, 2}, scratch) == Result::Invalid);
    model.unmapped = true;
    CHECK(transport.enqueue(Ring::CeTx, 0, {window.base, 8}, scratch) == Result::Denied && !scratch);
    model.unmapped = false;
    model.failPost = true;
    CHECK(transport.enqueue(Ring::CeTx, 0, {window.base, 8}, scratch) == Result::Fault && !scratch);
    model.failPost = false;
    uint64_t ids[32]{};
    for (unsigned i = 0; i < 16; ++i)
        CHECK(transport.enqueue(Ring::MhiTx, 0, {window.base + i * 64, 64}, ids[i]) == Result::Ok);
    CHECK(transport.enqueue(Ring::MhiTx, 0, {window.base + 1024, 64}, scratch) == Result::Full);
    CHECK(transport.enqueue(Ring::CeRx, 0, {window.base + 63, 2}, scratch) == Result::Busy);
    CHECK(transport.enqueue(Ring::CeRx, 8, {window.base + 4096, 128}, scratch) == Result::Ok);
    CHECK(model.descriptor.wireBytes == 8 && model.descriptor.words[0] == window.base + 4096);
    CHECK(transport.complete({Ring::CeRx, 8, scratch, 127, true}) == Result::Ok);
    CHECK(transport.enqueue(Ring::CeTx, 3, {window.base + 4096, 128}, scratch) == Result::Ok);
    CHECK(model.descriptor.wireBytes == 16 && model.descriptor.words[1] == (128u << 16));
    CHECK(transport.complete({Ring::CeTx, 3, scratch, 128, true}) == Result::Ok);
    CHECK(transport.complete({Ring::MhiTx, 0, ids[1], 64, true}) == Result::Stale);
    CHECK(transport.complete({Ring::MhiTx, 0, ids[0], 65, true}) == Result::Invalid);
    for (unsigned i = 0; i < 16; ++i) {
        CHECK(transport.complete({Ring::MhiTx, 0, ids[i], 64, true}) == Result::Ok);
        CHECK(transport.enqueue(Ring::MhiTx, 0, {window.base + i * 64, 64}, ids[i + 16]) == Result::Ok);
    }
    reg(kWinDbi, dbi::kPortDebug1) = 0;
    model.failQuiesce = true;
    CHECK(fixture.board.pollLink() == Result::Fault && !transport.ready());
    CHECK(fixture.board.state() == BoardState::Quarantined && !fixture.boardModel.releases);
    CHECK(!transport.work());
    CHECK(transport.complete({Ring::MhiTx, 0, ids[16], 64, true}) == Result::Unavailable);
    CHECK(transport.stop() == Result::Fault && model.finished.size() == 18);
    model.failQuiesce = false;
    model.failCpuSync = true;
    CHECK(transport.stop() == Result::Fault && model.finished.size() == 18);
    model.failCpuSync = false;
    CHECK(fixture.board.shutdown() == Result::Ok && fixture.boardModel.releases == 1);
    CHECK(transport.stop() == Result::Ok);
    CHECK(model.finished.size() == 34 && !model.finished.back().success && !transport.irq(1));
}

struct StationModel {
    std::vector<ScanChannel> scan;
    AssociationPolicy policy{};
    bool port{};
    unsigned disconnects{}, controlCalls{};
    StationOps ops() {
        return {this,
            [](void *, Channel channel, bool) { return channel.number != 177; },
            [](void *p, const ScanChannel *channels, size_t count, uint64_t) {
                auto &scan = static_cast<StationModel *>(p)->scan;
                scan.assign(channels, channels + count);
                return true;
            },
            [](void *p, const Bss &, Security, AssociationPolicy policy, uint64_t) {
                static_cast<StationModel *>(p)->policy = policy;
                return true;
            },
            [](void *, const Bss &, uint64_t) { return true; },
            [](void *p, bool port) { static_cast<StationModel *>(p)->port = port; return true; },
            [](void *p) { ++static_cast<StationModel *>(p)->disconnects; return true; },
            [](void *p, const nw_control_view &, nw_control_builder &reply) -> int {
                ++static_cast<StationModel *>(p)->controlCalls;
                constexpr char name[] = "en0";
                return nw_control_put(&reply, NW_CONTROL_ATTR_IFNAME, name, sizeof name - 1)
                    ? NW_CONTROL_DRIVER_FAILED : NW_CONTROL_OK;
            }};
    }
};

constexpr Channel channels[] = {{Band::GHz2, 6}, {Band::GHz5, 44}, {Band::GHz5, 52},
                                {Band::GHz6, 5}, {Band::GHz6, 9}, {Band::GHz2, 14}};
Bss entry(unsigned id, Channel channel, Security security, bool pmf = false) {
    return {{{2, 1, 2, 3, 4, uint8_t(id)}}, {'A', 'P'}, 2, channel, -40, securityBit(security), pmf};
}

void scanPolicy() {
    Station station;
    StationModel model;
    auto ops = model.ops();
    CHECK(station.start(nullptr, &ops) == Result::Unavailable);
    RadioFixture fixture;
    fixture.start();
    CHECK(station.start(&fixture.transport, &ops) == Result::Ok);
    CHECK(frequencyMHz(channels[0]) == 2437 && frequencyMHz(channels[1]) == 5220 &&
          frequencyMHz(channels[3]) == 5975 && frequencyMHz({Band::GHz6, 2}) == 5935);
    CHECK(!frequencyMHz({Band::GHz5, 43}) && !frequencyMHz({Band::GHz6, 234}));
    uint64_t scan{};
    const Channel invalid[]{channels[0], channels[0]};
    CHECK(station.scan(invalid, 2, true, 1, scan) == Result::Invalid && !scan);
    const Channel denied[]{ {Band::GHz5, 177} };
    CHECK(station.scan(denied, 1, true, 1, scan) == Result::Denied);
    CHECK(station.scan(channels, 6, true, 10, scan) == Result::Ok);
    CHECK(model.scan.size() == 6 && model.scan[0].active && model.scan[1].active &&
          !model.scan[2].active && model.scan[3].active && !model.scan[4].active &&
          !model.scan[5].active);
    CHECK(station.reportBss(scan + 1, entry(1, channels[0], Security::Open)) == Result::Stale);
    CHECK(station.reportBss(scan, entry(1, {Band::GHz5, 149}, Security::Open)) == Result::Denied);
    auto bss = entry(1, channels[0], Security::Open);
    CHECK(station.reportBss(scan, bss) == Result::Ok);
    bss.signalDbm = -20;
    CHECK(station.reportBss(scan, bss) == Result::Ok && station.bssCount() == 1 && station.bss(0)->signalDbm == -20);
    CHECK(station.advance(20009) == Result::Ok && station.advance(20010) == Result::TimedOut);
    CHECK(station.state() == StationState::Idle && !station.bssCount());
    CHECK(station.scanDone(scan, true) == Result::Stale);
    CHECK(station.stop() == Result::Ok);
    fixture.stop();
}

void association() {
    RadioFixture fixture;
    fixture.start();
    Station station;
    StationModel model;
    auto ops = model.ops();
    CHECK(station.start(&fixture.transport, &ops) == Result::Ok);
    uint64_t gen{};
    CHECK(station.scan(channels, 6, true, 10, gen) == Result::Ok);
    CHECK(station.reportBss(gen, entry(1, channels[0], Security::Wpa1Tkip)) == Result::Ok);
    CHECK(station.scanDone(gen, true) == Result::Ok);
    CHECK(station.connect(0, Security::Wpa1Tkip, 11, gen) == Result::Denied);
    CHECK(station.stop() == Result::Ok);
    CHECK(station.start(&fixture.transport, &ops, true) == Result::Ok);
    CHECK(station.scan(channels, 6, true, 12, gen) == Result::Ok);
    CHECK(station.reportBss(gen, entry(1, channels[0], Security::Open)) == Result::Ok);
    CHECK(station.reportBss(gen, entry(2, channels[0], Security::Wpa1Tkip)) == Result::Ok);
    CHECK(station.reportBss(gen, entry(3, channels[1], Security::Wpa2Ccmp)) == Result::Ok);
    CHECK(station.reportBss(gen, entry(4, channels[3], Security::Wpa3Sae, true)) == Result::Ok);
    CHECK(station.reportBss(gen, entry(5, channels[3], Security::Wpa2Ccmp, true)) == Result::Ok);
    CHECK(station.reportBss(gen, entry(6, channels[1], Security::Wpa3Sae, false)) == Result::Ok);
    CHECK(station.scanDone(gen, true) == Result::Ok);
    CHECK(station.connect(4, Security::Wpa2Ccmp, 13, gen) == Result::Denied);
    CHECK(station.connect(5, Security::Wpa3Sae, 13, gen) == Result::Denied);
    constexpr Security security[] = {Security::Open, Security::Wpa1Tkip, Security::Wpa2Ccmp, Security::Wpa3Sae};
    for (unsigned i = 0; i < 4; ++i) {
        CHECK(station.connect(i, security[i], 20 + i, gen) == Result::Ok && !model.port);
        CHECK(model.policy.wpaVersions == (i == 3 ? 4 : i));
        CHECK(model.policy.pairwise == (i == 0 ? 0u : i == 1 ? 0x000fac02u : 0x000fac04u));
        CHECK(model.policy.akm == (i == 0 ? 0u : i == 3 ? 0x000fac08u : 0x000fac02u));
        CHECK(station.authenticated(gen - 1, true) == Result::Stale);
        CHECK(station.authenticated(gen, true) == Result::Ok && station.state() == StationState::Associating);
        CHECK(station.associated(gen, true) == Result::Ok);
        if (i) {
            CHECK(!model.port && station.state() == StationState::Keys);
            CHECK(station.keysInstalled(gen, true, true, i == 3) == Result::Ok);
        }
        CHECK(model.port && station.state() == StationState::Associated);
        CHECK(station.disconnect() == Result::Ok && !model.port);
    }
    CHECK(station.connect(3, Security::Wpa3Sae, 25, gen) == Result::Ok);
    CHECK(station.authenticated(gen, true) == Result::Ok && station.associated(gen, true) == Result::Ok);
    CHECK(station.keysInstalled(gen, true, true, false) == Result::Denied && !model.port);
    CHECK(station.stop() == Result::Ok);
    fixture.stop();
}

void control() {
    CHECK(std::strcmp(kSupplicantLabel, "org.unixnu.wifi.supplicant") == 0);
    CHECK(std::strcmp(kControlSocket, NW_CONTROL_NAME) == 0);
    RadioFixture fixture;
    fixture.start();
    Station station;
    StationModel model;
    auto ops = model.ops();
    CHECK(station.start(&fixture.transport, &ops) == Result::Ok);
    CHECK(station.openControl(17, false) == Result::Denied);
    CHECK(station.openControl(17, true) == Result::Ok && station.openControl(18, true) == Result::Busy);
    uint8_t request[128]{}, reply[128]{};
    size_t written{};
    nw_control_builder input{};
    nw_control_view output{};
    CHECK(nw_control_begin(&input, request, sizeof request, NW_CONTROL_REQUEST, NW_CONTROL_INFO, 1, 17, 0, 0) == 0);
    CHECK(station.controlRequest(request, input.length - 1, reply, sizeof reply, written) == Result::Invalid);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Ok);
    CHECK(nw_control_decode(reply, written, &output) == 0 && output.header.status == NW_CONTROL_OK &&
          output.header.session == 17 && output.header.sequence == 1);
    size_t bytes{};
    const auto *name = nw_control_get(&output, NW_CONTROL_ATTR_IFNAME, &bytes);
    CHECK(name && bytes == 3 && std::memcmp(name, "en0", 3) == 0);
    CHECK(station.closeControl(19) == Result::Stale && model.controlCalls == 1);
    CHECK(nw_control_begin(&input, request, sizeof request, NW_CONTROL_REQUEST, NW_CONTROL_SET_PORT, 2, 17, 0, 0) == 0);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Ok);
    CHECK(nw_control_decode(reply, written, &output) == 0 && output.header.status == NW_CONTROL_NOT_READY && !model.port);
    CHECK(nw_control_begin(&input, request, sizeof request, NW_CONTROL_REQUEST, NW_CONTROL_SET_KEY, 3, 17, 1, 0) == 0);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Ok);
    CHECK(nw_control_decode(reply, written, &output) == 0 && output.header.status == NW_CONTROL_STALE && model.controlCalls == 1);
    CHECK(station.closeControl(17) == Result::Ok && station.openControl(19, true) == Result::Ok);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Stale);
    uint64_t generation{};
    const auto bss = entry(7, channels[3], Security::Wpa3Sae, true);
    CHECK(station.scan(channels, 6, true, 100, generation) == Result::Ok);
    CHECK(station.reportBss(generation, bss) == Result::Ok && station.scanDone(generation, true) == Result::Ok);
    CHECK(station.connect(0, Security::Wpa3Sae, 101, generation) == Result::Ok);
    const auto beginJoin = [&](unsigned op, unsigned seq, uint32_t frequency) {
        CHECK(nw_control_begin(&input, request, sizeof request, NW_CONTROL_REQUEST, op, seq, 19, generation, 0) == 0);
        CHECK(nw_control_put(&input, NW_CONTROL_ATTR_BSSID, bss.bssid.bytes, 6) == 0);
        CHECK(nw_control_put(&input, NW_CONTROL_ATTR_SSID, bss.ssid, bss.ssidLength) == 0);
        CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_FREQUENCY, frequency) == 0);
    };
    beginJoin(NW_CONTROL_AUTHENTICATE, 4, frequencyMHz(channels[1]));
    CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_AUTH_TYPE, 4) == 0);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Ok);
    CHECK(nw_control_decode(reply, written, &output) == 0 && output.header.status == NW_CONTROL_INVALID);
    beginJoin(NW_CONTROL_AUTHENTICATE, 5, frequencyMHz(channels[3]));
    CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_AUTH_TYPE, 4) == 0);
    CHECK(station.controlRequest(request, input.length, request + 4, sizeof request - 4, written) == Result::Invalid);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Ok);
    CHECK(nw_control_decode(reply, written, &output) == 0 && output.header.status == NW_CONTROL_OK);
    CHECK(station.authenticated(generation, true) == Result::Ok);
    beginJoin(NW_CONTROL_ASSOCIATE, 6, frequencyMHz(channels[3]));
    CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_PAIRWISE_CIPHER, 0x000fac04) == 0);
    CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_GROUP_CIPHER, 0x000fac04) == 0);
    CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_AKM, 0x000fac08) == 0);
    CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_WPA_VERSIONS, 4) == 0);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Ok);
    CHECK(nw_control_decode(reply, written, &output) == 0 && output.header.status == NW_CONTROL_INVALID);
    CHECK(nw_control_put_u32(&input, NW_CONTROL_ATTR_MFP, 1) == 0);
    CHECK(station.controlRequest(request, input.length, reply, sizeof reply, written) == Result::Ok);
    CHECK(nw_control_decode(reply, written, &output) == 0 && output.header.status == NW_CONTROL_OK);
    CHECK(station.stop() == Result::Ok);
    fixture.stop();
}

struct DwellModel {
    Channel channel{};
    uint64_t until{};
    unsigned calls{};
    bool busy{};
    AwdlOps ops() {
        return {this,
            [](void *, Channel channel) { return channel.number != 177; },
            [](void *p, Channel channel, uint64_t until) {
                auto &m = *static_cast<DwellModel *>(p);
                if (m.busy) return false;
                m.channel = channel;
                m.until = until;
                ++m.calls;
                return true;
            }};
    }
};

std::array<uint8_t, 96> advertisement() {
    std::array<uint8_t, 96> action{127, 0, 0x17, 0xf2, 8, 0x10, 3, 0};
    constexpr unsigned sync = 19, sequence = 55;
    action[16] = 4;
    action[17] = 33;
    action[sync + 1] = 16;
    action[sync + 5] = 16;
    action[sync + 27] = 4;
    action[52] = 18;
    action[53] = 41;
    action[sequence] = 15;
    action[sequence + 1] = 3;
    action[sequence + 3] = 3;
    action[sequence + 4] = action[sequence + 5] = 0xff;
    action[sequence + 6] = 6;
    action[sequence + 7] = 81;
    action[sequence + 8] = 44;
    action[sequence + 9] = 128;
    return action;
}

void awdlSchedule() {
    RadioFixture fixture;
    fixture.start();
    Awdl awdl;
    DwellModel model;
    auto ops = model.ops();
    AwdlSequence local{};
    local.channels[0] = channels[0];
    local.channels[1] = channels[1];
    CHECK(awdl.start(nullptr, &ops, local, 1000) == Result::Unavailable);
    CHECK(awdl.start(&fixture.transport, &ops, local, 1000) == Result::Ok);
    const Address remote{{2, 1, 2, 3, 4, 5}};
    auto packet = advertisement();
    CHECK(awdl.receive(remote, packet.data(), packet.size() - 1, 1000) == Result::Invalid);
    CHECK(awdl.receive(remote, packet.data(), packet.size(), 1000) == Result::Ok);
    CHECK(awdl.receive(remote, packet.data(), packet.size(), 1000) == Result::Stale);
    CHECK(awdl.peer(remote, 1000) && awdl.peer(remote, 1000)->nextWindowUs == 1000 + 16384);
    AwdlSlot slot{};
    CHECK(awdl.advance(1000, &remote, slot) == Result::Ok && slot.rendezvous && slot.channel == channels[0]);
    CHECK(slot.untilUs == 1000 + 16384 && model.until == slot.untilUs);
    CHECK(awdl.advance(1100, &remote, slot) == Result::Ok && model.calls == 1);
    CHECK(awdl.advance(1000 + 16384, &remote, slot) == Result::Ok && !slot.rendezvous);
    model.busy = true;
    CHECK(awdl.advance(1000 + kAwdlSlotUs, &remote, slot) == Result::Busy);
    model.busy = false;
    CHECK(awdl.advance(1000 + kAwdlSlotUs, &remote, slot) == Result::Ok && slot.rendezvous && slot.channel == channels[1]);
    CHECK(awdl.advance(1000 + 2 * kAwdlSlotUs, &remote, slot) == Result::Ok && !model.channel.number);
    CHECK(!awdl.peer(remote, 1000 + kAwdlPeerLifetimeUs));
    CHECK(awdl.advance(999, &remote, slot) == Result::Stale);
    for (unsigned i = 1; i < 16; ++i)
        CHECK(awdl.receive({{2, 1, 2, 3, 5, uint8_t(i)}}, packet.data(), packet.size(), 2000) == Result::Ok);
    CHECK(awdl.receive({{2, 1, 2, 3, 6, 1}}, packet.data(), packet.size(), 2000) == Result::Full);
    CHECK(awdl.receive({{2, 1, 2, 3, 6, 1}}, packet.data(), packet.size(), 1000 + kAwdlPeerLifetimeUs) == Result::Ok);
    fixture.stop();
    CHECK(awdl.advance(1000 + kAwdlPeerLifetimeUs, nullptr, slot) == Result::Unavailable);
}
} // namespace
} // namespace dodge::wifi27

int main() {
    using namespace dodge::wifi27;
    struct Case { const char *name; void (*run)(); };
    const Case cases[] = {
        {"Pinned SM8750 PCIe0 bring-up fixture", sourceModel},
        {"Dodge six rails, eight pins and 128 PHY writes", boardPower},
        {"S7I and PCI identity admission", boardGuard},
        {"PCIe link-down fence and restart", boardRecovery},
        {"Peach firmware and regional BDF staging contract", firmware},
        {"MHI/CE DMA rings, SMMU bounds and MSI worker", dmaMsi},
        {"2.4/5/6 GHz scan and regulatory policy", scanPolicy},
        {"Open, WPA1-TKIP, WPA2-CCMP and WPA3-SAE association policy", association},
        {"Supplicant owner, generation and control wire contract", control},
        {"AWDL peer discovery, window timing and channel schedule", awdlSchedule},
    };
    for (const auto &test : cases) { test.run(); std::printf("PASS suite %s\n", test.name); }
    constexpr size_t count = sizeof cases / sizeof cases[0];
    std::printf("RESULT %zu/%zu\n", count, count);
}
