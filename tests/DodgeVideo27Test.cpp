// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeIrisVtBridge27.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace dodge::iris27;

namespace {
unsigned checks;
void check(bool value, const char *expression, int line) {
    ++checks;
    if (value) return;
    std::fprintf(stderr, "line %d failed: %s\n", line, expression);
    std::abort();
}
#define CHECK(expression) check((expression), #expression, __LINE__)

template<class T>
T fromWords(const uint32_t *words) {
    T value;
    std::memcpy(&value, words, sizeof(value));
    return value;
}

void barrier(void *) { __atomic_thread_fence(__ATOMIC_SEQ_CST); }

void ringCases() {
    QueueHeader header{};
    uint32_t data[8]{}, out[8]{}, bytes;
    Ring queue;
    queue.bind(header, data, 8, {nullptr, barrier});
    CHECK(queue.get(out, sizeof(out), bytes) == Result::Empty && queue.kickReader());
    uint32_t packet[]{20, 4, 3, 2, 1};
    CHECK(queue.put(packet, sizeof(packet)) == Result::Ok);
    CHECK(queue.put(packet, sizeof(packet)) == Result::Busy && queue.kickWriter());
    CHECK(queue.get(out, 8, bytes) == Result::Invalid && header.read == 0);
    CHECK(queue.get(out, sizeof(out), bytes) == Result::Ok && bytes == sizeof(packet));
    CHECK(!std::memcmp(out, packet, bytes) && header.read == 5);
    CHECK(queue.put(packet, sizeof(packet)) == Result::Ok && header.write == 2);
    CHECK(queue.get(out, sizeof(out), bytes) == Result::Ok && header.read == 2);
    CHECK(!std::memcmp(out, packet, bytes));
    header.write = 8;
    CHECK(queue.put(packet, sizeof(packet)) == Result::Protocol);
    CHECK(queue.get(out, sizeof(out), bytes) == Result::Protocol);
    header.write = 3;
    data[2] = 20;
    CHECK(queue.get(out, sizeof(out), bytes) == Result::Protocol && header.read == 2);
    packet[0] = 19;
    CHECK(queue.put(packet, sizeof(packet)) == Result::Invalid);
}

void parameters() {
    Parameters p{Codec::H264, Direction::Decode, Format::NV12, 1920, 1080, 60, 0};
    CHECK(validate(p));
    p.format = Format::P010;
    CHECK(!validate(p));
    p.codec = Codec::HEVC;
    CHECK(validate(p));
    p.codec = Codec::AV1;
    CHECK(validate(p));
    p.format = Format::P010Ubwc;
    CHECK(validate(p));
    p.direction = Direction::Encode;
    p.bitrate = 1000000;
    CHECK(!validate(p));
    p.codec = Codec::HEVC;
    CHECK(!validate(p));
    p.format = Format::NV12Ubwc;
    CHECK(validate(p));
    p.codec = Codec::H264;
    CHECK(validate(p));
    p.width = 1919;
    CHECK(!validate(p));
    p.width = 4096;
    p.height = 4096;
    CHECK(!validate(p));
    p.width = 1920;
    p.height = 1080;
    p.bitrate = 0;
    CHECK(!validate(p));
    p.bitrate = 1000000;
    p.framesPerSecond = 121;
    CHECK(!validate(p));
    p.framesPerSecond = 60;
    p.codec = static_cast<Codec>(999);
    CHECK(!validate(p));
}

struct Reply { uint32_t type; Port port; const Buffer *buffer{}; uint32_t flags{FirmwareSuccess}; };

class Rig {
public:
    static constexpr uint32_t QueueIova = 0x30000000;
    static constexpr uint64_t BufferIova = 0x40000000;
    alignas(4096) std::array<uint8_t, SharedBytes> shared{};
    std::array<uint32_t, PacketBytes / 4> packet{};
    std::vector<Event> events;
    std::vector<uint32_t> calls;
    Ring commandQueue, messageQueue;
    SurfaceLayout supplied{};
    bool power{}, pil{}, failShutdown{}, failPowerOff{}, failPin{}, corruptSurface{};
    uint32_t status{}, irq{}, bells{}, pinned{}, completed{}, lastStream{}, id{};
    Hfi hfi{Platform{this, powerOn, powerOff, bootPil, shutdownPil, read, write, barrier}};
    VtBridge bridge{hfi, SurfaceOps{this, pin, unpin, complete, event}};

    static Rig &ref(void *ctx) { return *static_cast<Rig *>(ctx); }
    static bool powerOn(void *ctx) { ref(ctx).power = true; return true; }
    static bool powerOff(void *ctx) {
        auto &r = ref(ctx);
        if (r.failPowerOff) return false;
        r.power = false;
        return true;
    }
    static bool bootPil(void *ctx, uint32_t pas, const char *name, regs::Window memory) {
        auto &r = ref(ctx);
        CHECK(r.power && pas == 9 && std::strcmp(name, "qcom/vpu/vpu35_4v.mbn") == 0);
        CHECK(memory.base == 0x9c300000 && memory.bytes == 0x800000);
        r.pil = true;
        return true;
    }
    static bool shutdownPil(void *ctx, uint32_t pas) {
        CHECK(pas == 9);
        auto &r = ref(ctx);
        if (r.failShutdown) return false;
        r.pil = false;
        return true;
    }
    static uint32_t read(void *ctx, uint32_t reg) {
        if (reg == regs::ControlStatus) return ref(ctx).status;
        if (reg == regs::InterruptStatus) return ref(ctx).irq;
        return 0xffffffff;
    }
    static void write(void *ctx, uint32_t reg, uint32_t value) {
        auto &r = ref(ctx);
        CHECK(r.power && r.pil);
        if (reg == regs::Doorbell) {
            CHECK(value == 1);
            ++r.bells;
        } else {
            r.calls.push_back(reg);
        }
        if (reg == regs::ClearInterrupt) r.irq = 0;
    }
    static bool pin(void *ctx, Handle h, uint32_t stream, bool, Mapping &m, SurfaceLayout *layout) {
        auto &r = ref(ctx);
        if (r.failPin) return false;
        r.lastStream = stream;
        m = {BufferIova + h * 0x1000000u, layout ? r.supplied.bytes : 4096};
        if (layout) {
            *layout = r.supplied;
            if (r.corruptSurface) layout->planes[1].offset = UINT32_MAX;
        }
        ++r.pinned;
        return true;
    }
    static void unpin(void *ctx, Handle, uint32_t, const Mapping &) { --ref(ctx).pinned; }
    static void complete(void *ctx, Handle, bool) { ++ref(ctx).completed; }
    static void event(void *ctx, Event e, Result) { ref(ctx).events.push_back(e); }

    void boot() {
        status = irq = 0;
        CHECK(hfi.boot(shared.data(), SharedBytes - 1, QueueIova, 0) == Result::Invalid);
        CHECK(hfi.boot(shared.data(), SharedBytes, QueueIova, 0) == Result::Pending);
        CHECK(calls.back() == regs::FirmwareBootNotify);
        auto &table = *reinterpret_cast<QueueTable *>(shared.data());
        CHECK(table.size == 456 && table.queueOffset == 288 && table.count == 3);
        CHECK(table.queues[1].address == QueueIova + 456 + RingBytes);
        auto *data = reinterpret_cast<uint32_t *>(shared.data() + sizeof(QueueTable));
        commandQueue.bind(table.queues[0], data, RingBytes / 4, {this, barrier});
        messageQueue.bind(table.queues[1], data + RingBytes / 4, RingBytes / 4, {this, barrier});
        hfi.service(1);
        CHECK(!hfi.ready());
        status = 1;
        hfi.service(2);
        pop(Command::Init, Port::None, 8);
        reply(0, {{uint32_t(Command::Init), Port::None}});
        CHECK(hfi.ready());
    }

    Packet pop(Command expected, Port port, uint32_t count = 1) {
        uint32_t bytes;
        CHECK(commandQueue.get(packet.data(), sizeof(packet), bytes) == Result::Ok);
        const auto header = fromWords<Header>(packet.data());
        const auto command = fromWords<Packet>(packet.data() + sizeof(Header) / 4);
        CHECK(header.size == bytes && header.count == count && command.type == uint32_t(expected) &&
              command.port == uint32_t(port));
        return command;
    }

    void reply(uint32_t sid, std::initializer_list<Reply> replies, uint64_t now = 10) {
        uint32_t bytes = sizeof(Header);
        for (const auto &r : replies) {
            const uint32_t size = sizeof(Packet) + (r.buffer ? sizeof(Buffer) : 0);
            const Packet p{size, r.type, r.flags, r.buffer ? 5u : 0u, uint32_t(r.port), 0, {}};
            std::memcpy(packet.data() + bytes / 4, &p, sizeof(p));
            if (r.buffer) std::memcpy(packet.data() + (bytes + sizeof(p)) / 4, r.buffer, sizeof(Buffer));
            bytes += size;
        }
        const Header h{bytes, sid, 7, {}, uint32_t(replies.size())};
        std::memcpy(packet.data(), &h, sizeof(h));
        CHECK(messageQueue.put(packet.data(), bytes) == Result::Ok);
        irq = regs::MessageInterrupt;
        hfi.interrupt(now);
    }

    void open(Codec codec, Direction direction = Direction::Decode, Format format = Format::NV12) {
        CHECK(bridge.open(3) == Result::Pending);
        pop(Command::Open, Port::None);
        id = packet[(sizeof(Header) + sizeof(Packet)) / 4];
        CHECK(id != 0);
        reply(id, {{uint32_t(Command::Open), Port::None}});
        CHECK(bridge.state() == SessionState::Open && events.back() == Event::Opened);
        const Parameters p{codec, direction, format, 1920, 1080, 60,
                           direction == Direction::Encode ? 5000000u : 0};
        CHECK(surfaceLayout(p.format, p.width, p.height, supplied));
        CHECK(bridge.configure(p) == Result::Ok);
        pop(static_cast<Command>(0x03000100), Port::None,
            (11 + unsigned(direction == Direction::Encode ||
                           (codec == Codec::AV1 && format == Format::P010Ubwc))) -
            (format == Format::NV12Ubwc || format == Format::P010Ubwc ? 1 : 0));
        const uint32_t wire[] = {1, 3, 7};
        CHECK(packet[(sizeof(Header) + sizeof(Packet)) / 4] ==
              wire[unsigned(codec)] + unsigned(direction == Direction::Encode));
        CHECK(bridge.start(11) == Result::Pending);
        if (direction == Direction::Encode) {
            pop(Command::Start, Port::Raw);
            reply(id, {{uint32_t(Command::Start), Port::Raw}});
            CHECK(bridge.state() == SessionState::Starting);
            pop(static_cast<Command>(0x0300017c), Port::Raw, 3);
            reply(id, {{uint32_t(Command::Start), Port::Bitstream}});
        } else {
            pop(Command::Start, Port::Bitstream, 2);
            reply(id, {{uint32_t(Command::Start), Port::Bitstream}});
            CHECK(bridge.state() == SessionState::Starting);
            reply(id, {{uint32_t(Command::Start), Port::Raw}});
        }
        CHECK(bridge.state() == SessionState::Running && events.back() == Event::Started);
    }

    Buffer readBuffer(Port port) {
        pop(Command::Buffer, port);
        return fromWords<Buffer>(packet.data() + (sizeof(Header) + sizeof(Packet)) / 4);
    }

    void stopClose(const Buffer *late = nullptr) {
        CHECK(bridge.stop(30) == Result::Pending);
        pop(Command::Stop, Port::Bitstream, 2);
        if (late) {
            // Some firmware reports its last spare after both STOP acknowledgements,
            // in the same message. Dispatch it before releasing the remaining slots.
            reply(id, {{uint32_t(Command::Stop), Port::Raw}, {uint32_t(Command::Stop), Port::Bitstream},
                       {uint32_t(Command::Buffer), Port::Raw, late}}, 31);
        } else {
            reply(id, {{uint32_t(Command::Stop), Port::Raw}, {uint32_t(Command::Stop), Port::Bitstream}}, 31);
        }
        CHECK(bridge.state() == SessionState::Configured && events.back() == Event::Stopped);
        CHECK(bridge.close(32) == Result::Pending);
        pop(Command::Close, Port::None);
        reply(id, {{uint32_t(Command::Close), Port::None}}, 33);
        CHECK(bridge.state() == SessionState::Closed && pinned == 0 && bridge.pinnedBytes() == 0);
    }
};

enum class DrainCompletion { Info, Buffer, AllFrames };
void decodeDrain(Rig &rig, Codec codec, DrainCompletion end) {
    auto &bridge = rig.bridge;
    rig.open(codec);
    const auto before = rig.bells;
    CHECK(bridge.drain(11) == Result::Ok && rig.bells == before);
    CHECK(bridge.queueSurface(1, 0) == Result::Ok);
    CHECK(rig.lastStream == regs::PixelStream);
    auto output = rig.readBuffer(Port::Raw);
    CHECK(bridge.queueSurface(2, 0) == Result::Ok);
    auto spare = rig.readBuffer(Port::Raw); // Spare stays with firmware until STOP.
    CHECK(bridge.queueBitstream(3, 0, 128, 42) == Result::Ok);
    CHECK(rig.lastStream == regs::NonPixelStream);
    auto input = rig.readBuffer(Port::Bitstream);
    rig.reply(rig.id, {{uint32_t(Command::Buffer), Port::Bitstream, &input}});
    CHECK(bridge.drain(12) == Result::Pending);
    rig.pop(Command::Drain, Port::Bitstream);
    rig.reply(rig.id, {{uint32_t(Command::Drain), Port::Bitstream}});
    CHECK(bridge.state() == SessionState::Draining);
    CHECK(bridge.queueBitstream(4, 0, 128, 43) == Result::State && rig.pinned == 3);
    output.bytes = output.capacity;
    output.timestamp = 42;
    if (end == DrainCompletion::Info) {
        rig.reply(rig.id, {{DrainLast, Port::Raw}, {uint32_t(Command::Buffer), Port::Raw, &output}});
    } else {
        if (end == DrainCompletion::Buffer) output.flags = FirmwareLast;
        rig.reply(rig.id, {{uint32_t(Command::Buffer), Port::Raw, &output}});
    }
    CHECK(bridge.state() == SessionState::Running && rig.events.back() == Event::Drained);
    rig.pop(Command::Resume, Port::Bitstream);
    CHECK(rig.packet[(sizeof(Header) + sizeof(Packet)) / 4] == uint32_t(Command::Drain));
    Frame frame{};
    CHECK(bridge.take(frame) == Result::Ok && frame.port == Port::Bitstream && frame.timestamp == 42);
    CHECK(bridge.release(frame.token) == Result::Ok);
    CHECK(bridge.take(frame) == Result::Ok && frame.port == Port::Raw && frame.bytes == output.bytes);
    CHECK(bridge.release(frame.token) == Result::Ok);
    CHECK(bridge.take(frame) == Result::Empty && rig.pinned == 1);
    CHECK(bridge.drain(16) == Result::Ok);
    rig.stopClose(&spare);
}

void surfaces(Rig &rig) {
    for (auto format : {Format::NV12, Format::P010, Format::NV12Ubwc, Format::P010Ubwc}) {
        SurfaceLayout layout;
        CHECK(surfaceLayout(format, 1920, 1080, layout) && validateSurface(layout));
        CHECK(layout.bytes % 4096 == 0);
        auto invalid = layout;
        invalid.bytes = layout.bytes - 1;
        CHECK(!validateSurface(invalid));
        invalid = layout;
        invalid.planes[1].offset = 0;
        CHECK(!validateSurface(invalid));
        invalid = layout;
        invalid.count = 5;
        CHECK(!validateSurface(invalid));
    }
    rig.open(Codec::HEVC, Direction::Encode);
    auto &bridge = rig.bridge;
    CHECK(bridge.queueBitstream(1, 0, 1, 0) == Result::Invalid);
    rig.corruptSurface = true;
    CHECK(bridge.queueSurface(1, 5) == Result::Invalid && rig.pinned == 0);
    rig.corruptSurface = false;
    rig.failPin = true;
    CHECK(bridge.queueSurface(1, 5) == Result::Hardware && rig.pinned == 0);
    rig.failPin = false;
    CHECK(bridge.queueSurface(1, 5) == Result::Ok);
    auto input = rig.readBuffer(Port::Raw);
    CHECK(input.bytes == rig.supplied.bytes);
    CHECK(bridge.queueSurface(1, 6) == Result::Busy);
    CHECK(bridge.queueBitstream(2, 0, 0, 0) == Result::Ok);
    auto output = rig.readBuffer(Port::Bitstream);
    CHECK(bridge.drain(12) == Result::Busy);
    output.bytes = 256;
    rig.reply(rig.id, {{uint32_t(Command::Buffer), Port::Raw, &input},
                       {uint32_t(Command::Buffer), Port::Bitstream, &output}});
    CHECK(bridge.drain(12) == Result::Ok);
    Frame frame{};
    CHECK(bridge.take(frame) == Result::Ok && frame.port == Port::Raw);
    CHECK(bridge.release(frame.token) == Result::Ok && bridge.release(frame.token) == Result::Invalid);
    CHECK(bridge.take(frame) == Result::Ok && frame.port == Port::Bitstream && frame.bytes == 256);
    CHECK(bridge.release(frame.token) == Result::Ok);
    for (uint32_t h = 1; h <= VtBridge::MaxBuffers; ++h) {
        CHECK(bridge.queueBitstream(h, 0, 0, 0) == Result::Ok);
        rig.readBuffer(Port::Bitstream);
    }
    CHECK(bridge.queueBitstream(33, 0, 0, 0) == Result::Busy);
    rig.stopClose();
}

void recovery(Rig &rig) {
    rig.open(Codec::AV1, Direction::Decode, Format::P010);
    auto &bridge = rig.bridge;
    CHECK(bridge.queueBitstream(1, 4095, 2, 0) == Result::Invalid && rig.pinned == 0);
    CHECK(bridge.queueSurface(1, 0) == Result::Ok);
    auto output = rig.readBuffer(Port::Raw);
    const uint32_t oldId = rig.id;
    rig.irq = regs::WatchdogInterrupt;
    rig.hfi.interrupt(15);
    CHECK(!rig.hfi.ready() && !rig.hfi.quiesced() && rig.events.back() == Event::Fault && rig.pinned == 1);
    rig.failPowerOff = true;
    CHECK(rig.hfi.reset() == Result::Hardware && rig.pinned == 1);
    rig.failPowerOff = false;
    CHECK(rig.hfi.reset() == Result::Ok && rig.pinned == 0 && rig.hfi.quiesced());
    CHECK(rig.events.back() == Event::Reset);
    rig.boot();
    rig.open(Codec::HEVC, Direction::Decode, Format::P010Ubwc);
    CHECK(rig.id != oldId);
    rig.reply(oldId, {{uint32_t(Command::Buffer), Port::Raw, &output}});
    CHECK(rig.hfi.ready());
    CHECK(bridge.queueBitstream(2, 0, 128, 5) == Result::Ok);
    rig.readBuffer(Port::Bitstream);
    CHECK(bridge.drain(13) == Result::Pending);
    rig.pop(Command::Drain, Port::Bitstream);
    rig.hfi.service(512);
    CHECK(rig.hfi.ready());
    rig.hfi.service(513);
    CHECK(!rig.hfi.ready() && rig.events.back() == Event::Fault && rig.pinned == 1);
    CHECK(rig.hfi.reset() == Result::Ok && rig.pinned == 0);
    rig.boot();
    rig.open(Codec::H264);
    CHECK(bridge.queueSurface(1, 0) == Result::Ok);
    output = rig.readBuffer(Port::Raw);
    output.bytes = output.capacity + 1;
    rig.reply(rig.id, {{uint32_t(Command::Buffer), Port::Raw, &output}});
    CHECK(rig.events.back() == Event::Fault && rig.pinned == 1);
    CHECK(rig.hfi.reset() == Result::Ok && rig.pinned == 0);
}

template<size_t N>
void printResources(const regs::Resource (&resources)[N]) {
    for (size_t i = 0; i < N; ++i) {
        const auto &r = resources[i];
        std::printf("%s[\"%s\",%llu,%u]", i ? "," : "", r.name, (unsigned long long)r.provider, r.id);
    }
}
void inventory() {
    std::printf("{\"compatible\":\"%s\",\"codec\":[%llu,%u],\"video_cc\":[%llu,%u],"
                "\"firmware_memory\":[%llu,%u],\"interrupt\":%u,\"streams\":[%u,%u,%u,%u,%u],"
                "\"secure_bitstream_mask\":%u,\"clocks\":[",
                regs::Compatible, (unsigned long long)regs::Codec.base, regs::Codec.bytes,
                (unsigned long long)regs::VideoCC.base, regs::VideoCC.bytes,
                (unsigned long long)regs::FirmwareMemory.base, regs::FirmwareMemory.bytes, regs::Interrupt,
                regs::PixelStream, regs::NonPixelStream, regs::SecureNonPixelStream,
                regs::SecureBitstreamStream, regs::SecurePixelStream, regs::SecureBitstreamMask);
    printResources(regs::Clocks);
    std::printf("],\"domains\":[");
    printResources(regs::Domains);
    std::printf("],\"resets\":[");
    printResources(regs::Resets);
    std::puts("]}");
}
}

int main(int argc, char **argv) {
    if (argc == 2 && std::strcmp(argv[1], "--inventory") == 0) {
        inventory();
        return 0;
    }
    ringCases();
    parameters();
    static Rig rig;
    rig.boot();
    decodeDrain(rig, Codec::HEVC, DrainCompletion::Info);
    decodeDrain(rig, Codec::HEVC, DrainCompletion::AllFrames);
    decodeDrain(rig, Codec::H264, DrainCompletion::Buffer);
    surfaces(rig);
    recovery(rig);
    std::printf("PASS %u/%u checks across 6 suites\n", checks, checks);
}
