// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeS3910Geni27.h"
#include <S3910.h>

namespace dodge::input27 {

enum class Orientation { Portrait, Clockwise90, UpsideDown, Clockwise270 };
enum class Edge { None, Bottom, Left, Right, Top };
enum class Gesture { None, Home, Back, RightEdge, TopEdge };
enum class ContactPhase { Down, Move, Up };

struct Contact {
    uint16_t x, y;
    uint8_t id;
    ContactPhase phase;
    Edge origin;
};
struct TouchFrame {
    Contact contacts[10]{};
    unsigned count = 0;
    uint16_t width = 1440, height = 3168;
    Gesture gesture = Gesture::None;
};

class TouchTracker {
public:
    static constexpr unsigned rawWidth = 23040, rawHeight = 50688;
    static constexpr unsigned panelWidth = 1440, panelHeight = 3168;
    static constexpr uint8_t reportCode = 0x11;
    // Negotiated TouchComm LBP payload: count, then id/class/LE16 x/LE16 y.
    // Returns 1 for a touch frame, 0 for a different report, negative for a
    // malformed frame. Invalid frames leave contact history intact.
    int consume(uint8_t report, const uint8_t *payload, size_t, uint64_t ms, TouchFrame &);
    void cancel(TouchFrame &);
    bool orient(Orientation, TouchFrame &released);
    static constexpr size_t hidReportBytes = 62;
    static void hidReport(const TouchFrame &, uint8_t (&report)[hidReportBytes]);
    static const uint8_t *hidDescriptor(size_t &bytes);
private:
    struct Slot {
        uint16_t x = 0, y = 0, startX = 0, startY = 0;
        uint64_t startMs = 0;
        Edge edge = Edge::None;
        bool active = false, gesturePending = false;
    };
    Slot slots_[10]{};
    Orientation orientation_ = Orientation::Portrait;
    void initialize(TouchFrame &) const;
    void position(uint16_t rawX, uint16_t rawY, uint16_t &x, uint16_t &y) const;
};

class S3910Touch {
public:
    explicit S3910Touch(S3910Geni &bus) : bus_(bus) {}
    S3910Touch(const S3910Touch &) = delete;
    S3910Touch &operator=(const S3910Touch &) = delete;
    // One producer serializes protocol operations and orientation changes.
    int start();
    // A transport failure may also produce an all-up frame in released.
    int poll(uint64_t ms, TouchFrame &released);
    int stop(TouchFrame &released);
    bool orient(Orientation orientation, TouchFrame &released) { return tracker_.orient(orientation, released); }
private:
    S3910Geni &bus_;
    s3910 chip_{};
    TouchTracker tracker_;
    uint64_t generation_ = 0;
    int negotiate();
};

} // namespace dodge::input27
