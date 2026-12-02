// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeS3910Touch27.h"

namespace dodge::input27 {
namespace {
constexpr unsigned edgeBand = 48, swipeDistance = 144, crossAxisLimit = 96, swipeTimeMs = 700;

uint16_t little(const uint8_t *p) { return uint16_t(p[0] | unsigned(p[1]) << 8); }
unsigned distance(int value) { return value < 0 ? unsigned(-value) : unsigned(value); }

Edge edgeAt(unsigned x, unsigned y, unsigned width, unsigned height) {
    if (y >= height - edgeBand) return Edge::Bottom;
    if (x < edgeBand) return Edge::Left;
    if (x >= width - edgeBand) return Edge::Right;
    if (y < edgeBand) return Edge::Top;
    return Edge::None;
}

Gesture swipe(Edge edge, int dx, int dy) {
    switch (edge) {
    case Edge::Bottom:
        if (dy <= -int(swipeDistance) && distance(dx) <= crossAxisLimit) return Gesture::Home;
        break;
    case Edge::Top:
        if (dy >= int(swipeDistance) && distance(dx) <= crossAxisLimit) return Gesture::TopEdge;
        break;
    case Edge::Left:
        if (dx >= int(swipeDistance) && distance(dy) <= crossAxisLimit) return Gesture::Back;
        break;
    case Edge::Right:
        if (dx <= -int(swipeDistance) && distance(dy) <= crossAxisLimit) return Gesture::RightEdge;
        break;
    case Edge::None:
        break;
    }
    return Gesture::None;
}

#define DODGE_DIGITIZER_FINGER \
    0x09,0x22,0xa1,0x02,0x09,0x42,0x15,0,0x25,1,0x75,1,0x95,1,0x81,2, \
    0x09,0x47,0x81,2,0x75,6,0x95,1,0x81,3, \
    0x09,0x51,0x75,8,0x15,0,0x26,0xff,0,0x81,2, \
    0x05,1,0x09,0x30,0x15,0,0x26,0xff,0x7f,0x75,16,0x81,2,0x09,0x31,0x81,2,0x05,0x0d,0xc0,
constexpr uint8_t descriptor[] = {
    0x05,0x0d,0x09,4,0xa1,1,0x85,3,
    DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER
    DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER DODGE_DIGITIZER_FINGER
    0x09,0x54,0x75,8,0x95,1,0x15,0,0x25,10,0x81,2,0xc0
};
#undef DODGE_DIGITIZER_FINGER
} // namespace

void TouchTracker::initialize(TouchFrame &frame) const {
    frame = {};
    if (orientation_ == Orientation::Clockwise90 || orientation_ == Orientation::Clockwise270) {
        frame.width = panelHeight;
        frame.height = panelWidth;
    }
}

void TouchTracker::position(uint16_t rawX, uint16_t rawY, uint16_t &x, uint16_t &y) const {
    unsigned u = uint32_t(rawX) * panelWidth / rawWidth;
    unsigned v = uint32_t(rawY) * panelHeight / rawHeight;
    if (u == panelWidth) --u;
    if (v == panelHeight) --v;
    switch (orientation_) {
    case Orientation::Portrait: x = u; y = v; break;
    case Orientation::Clockwise90: x = panelHeight - 1 - v; y = u; break;
    case Orientation::UpsideDown: x = panelWidth - 1 - u; y = panelHeight - 1 - v; break;
    case Orientation::Clockwise270: x = v; y = panelWidth - 1 - u; break;
    }
}

int TouchTracker::consume(uint8_t report, const uint8_t *p, size_t bytes, uint64_t ms, TouchFrame &out) {
    initialize(out);
    if (report != reportCode) return 0;
    if (!p || !bytes || p[0] > 10 || bytes != 1u + 6u * p[0]) return -71;
    struct Sample { uint16_t x = 0, y = 0; bool active = false; } next[10]{};
    unsigned seen = 0, down = 0;
    for (unsigned i = 0; i < p[0]; ++i) {
        const auto *sample = p + 1 + 6 * i;
        unsigned id = sample[0], type = sample[1];
        uint16_t x = little(sample + 2), y = little(sample + 4);
        if (id >= 10 || (seen & (1u << id)) || x > rawWidth || y > rawHeight) return -71;
        seen |= 1u << id;
        if (type == 1 || type == 2) {
            position(x, y, next[id].x, next[id].y);
            next[id].active = true;
            ++down;
        }
    }
    for (uint8_t id = 0; id < 10; ++id) {
        auto &slot = slots_[id];
        const auto &sample = next[id];
        if (!sample.active) {
            if (slot.active) out.contacts[out.count++] = {slot.x, slot.y, id, ContactPhase::Up, slot.edge};
            slot = {};
            continue;
        }
        bool began = !slot.active;
        slot.x = sample.x;
        slot.y = sample.y;
        if (began) {
            slot.active = true;
            slot.startMs = ms;
            slot.startX = slot.x;
            slot.startY = slot.y;
            slot.edge = edgeAt(slot.x, slot.y, out.width, out.height);
            slot.gesturePending = slot.edge != Edge::None;
        }
        if (down != 1 || ms < slot.startMs || ms - slot.startMs > swipeTimeMs)
            slot.gesturePending = false;
        if (slot.gesturePending) {
            out.gesture = swipe(slot.edge, int(slot.x) - slot.startX, int(slot.y) - slot.startY);
            if (out.gesture != Gesture::None) slot.gesturePending = false;
        }
        out.contacts[out.count++] = {slot.x, slot.y, id, began ? ContactPhase::Down : ContactPhase::Move, slot.edge};
    }
    return 1;
}

void TouchTracker::cancel(TouchFrame &out) {
    constexpr uint8_t empty = 0;
    consume(reportCode, &empty, 1, 0, out);
}

bool TouchTracker::orient(Orientation orientation, TouchFrame &out) {
    initialize(out);
    if (static_cast<unsigned>(orientation) > static_cast<unsigned>(Orientation::Clockwise270)) return false;
    if (orientation != orientation_) {
        cancel(out);
        orientation_ = orientation;
    }
    return true;
}

void TouchTracker::hidReport(const TouchFrame &frame, uint8_t (&report)[hidReportBytes]) {
    for (auto &byte : report) byte = 0;
    report[0] = 3;
    if (frame.width < 2 || frame.height < 2 || frame.count > 10) return;
    for (unsigned i = 0; i < frame.count; ++i) {
        const auto &c = frame.contacts[i];
        auto *p = report + 1 + 6 * i;
        unsigned x = (c.x < frame.width ? c.x : frame.width - 1) * 32767u / (frame.width - 1);
        unsigned y = (c.y < frame.height ? c.y : frame.height - 1) * 32767u / (frame.height - 1);
        p[0] = c.phase == ContactPhase::Up ? 2 : 3;
        p[1] = c.id;
        p[2] = uint8_t(x);
        p[3] = uint8_t(x >> 8);
        p[4] = uint8_t(y);
        p[5] = uint8_t(y >> 8);
    }
    report[61] = uint8_t(frame.count);
}

const uint8_t *TouchTracker::hidDescriptor(size_t &bytes) {
    bytes = sizeof(descriptor);
    return descriptor;
}

int S3910Touch::negotiate() {
    chip_ = {};
    chip_.bus = {&bus_,
        [](void *ctx, uint8_t *rx, size_t size) { return static_cast<S3910Geni *>(ctx)->transfer(nullptr, rx, size); },
        [](void *ctx, const uint8_t *tx, size_t size) { return static_cast<S3910Geni *>(ctx)->transfer(tx, nullptr, size); },
        [](void *ctx, unsigned ms) { static_cast<S3910Geni *>(ctx)->sleep(ms); }};
    generation_ = bus_.generation();
    int rc = s3910_start(&chip_);
    if (!rc && generation_ != bus_.generation()) rc = -104;
    if (rc) chip_.ready = 0;
    return rc;
}

int S3910Touch::start() {
    int rc = bus_.start();
    if (rc || (chip_.ready && generation_ == bus_.generation())) return rc;
    rc = negotiate();
    if (rc) {
        int cleanup = bus_.stop();
        if (cleanup) return cleanup;
    }
    return rc;
}

int S3910Touch::poll(uint64_t ms, TouchFrame &out) {
    tracker_.consume(0, nullptr, 0, ms, out);
    if (generation_ != bus_.generation()) {
        tracker_.cancel(out);
        chip_.ready = 0;
        return -104;
    }
    if (!chip_.ready) return -19;
    bool asserted = false;
    int rc = bus_.attention(asserted);
    if (!rc && !asserted) return 0;
    s3910_frame decoded{};
    if (!rc) rc = s3910_poll(&chip_, &decoded);
    if (rc < 0) {
        if (generation_ == bus_.generation()) {
            int recovery = bus_.recover();
            if (recovery) rc = recovery;
        }
        chip_.ready = 0;
        tracker_.cancel(out);
        return rc;
    }
    return rc ? tracker_.consume(chip_.code, chip_.payload, chip_.length, ms, out) : 0;
}

int S3910Touch::stop(TouchFrame &out) {
    tracker_.cancel(out);
    chip_.ready = 0;
    return bus_.stop();
}

} // namespace dodge::input27
