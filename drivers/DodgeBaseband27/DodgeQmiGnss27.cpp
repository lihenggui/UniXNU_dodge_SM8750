// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeQmiGnss27.h"

namespace dodge::modem {
namespace {
constexpr uint16_t registerEvents = 0x0021, startFix = 0x0022, stopFix = 0x0023,
                   positionReport = 0x0024, satellitesReport = 0x0025, nmeaReport = 0x0026;
constexpr double pi = 3.14159265358979323846;
constexpr double earthRadius = 6371008.8;

float single(const uint8_t *p) {
    const uint32_t bits = le32(p);
    float result;
    __builtin_memcpy(&result, &bits, sizeof(result));
    return result;
}

double real(const uint8_t *p) {
    const uint64_t bits = le64(p);
    double result;
    __builtin_memcpy(&result, &bits, sizeof(result));
    return result;
}

bool coordinates(double lat, double lon) {
    return lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180;
}

double square(double x) { return x * x; }

// Range reduction followed by the Taylor series on [-pi/2, pi/2].
// The squared half-angle comparison keeps geofences independent of libm.
double sine(double x) {
    if (x > pi / 2)
        x = pi - x;
    else if (x < -pi / 2)
        x = -pi - x;
    const double xx = x * x;
    double sum = x, term = x;
    for (unsigned n = 2; n <= 14; n += 2) {
        term *= -xx / (n * (n + 1));
        sum += term;
    }
    return sum;
}

double haversine(double lat, double lon, const Geofence &circle) {
    constexpr double radians = pi / 180;
    const double dlat = (lat - circle.latitude) * radians;
    const double dlon = (lon - circle.longitude) * radians;
    return square(sine(dlat / 2)) + square(sine(dlon / 2)) *
           sine(pi / 2 - lat * radians) * sine(pi / 2 - circle.latitude * radians);
}

bool optional(const Message &message, uint8_t tag, float &value, float min, float max,
              uint32_t &flags, FixField flag) {
    const auto field = message.find(tag);
    if (!field.data)
        return true;
    if (field.size != 4)
        return false;
    const float parsed = single(field.data);
    if (!(parsed >= min && parsed <= max))
        return false;
    value = parsed;
    flags |= flag;
    return true;
}

int hex(uint8_t ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    return -1;
}

bool nmeaSentence(Bytes field) {
    if (field.size < 5 || field.size > 200 || (field.data[0] != '$' && field.data[0] != '!'))
        return false;
    size_t end = field.size;
    if (field.data[end - 1] == '\n') --end;
    if (field.data[end - 1] == '\r') --end;
    if (end < 5 || field.data[end - 3] != '*')
        return false;
    const int high = hex(field.data[end - 2]), low = hex(field.data[end - 1]);
    if (high < 0 || low < 0)
        return false;
    unsigned checksum = 0;
    for (size_t i = 1; i < end - 3; ++i) {
        const uint8_t ch = field.data[i];
        if (ch < 0x20 || ch > 0x7e || ch == '*')
            return false;
        checksum ^= ch;
    }
    return checksum == unsigned(high * 16 + low);
}
} // namespace

Gnss::Gnss(Transport &transport, LocationSink sink)
    : transport_(transport), loc_(transport, Service::Loc, locPort), sink_(sink) {}

bool Gnss::available() const {
    Address address{};
    return transport_.server(locServiceId, address);
}

void Gnss::resetFences() {
    for (auto &fence : fences_)
        fence.state = Position::Unknown;
}

void Gnss::synchronize() {
    const uint32_t revision = loc_.revision();
    if (revision_ != revision) {
        revision_ = revision;
        session_ = uncertain_ = 0;
        resetFences();
    }
}

bool Gnss::active() {
    synchronize();
    return session_ && available();
}

Status Gnss::start(uint8_t session, uint32_t intervalMs) {
    synchronize();
    if (!session || !intervalMs)
        return Status::Invalid;
    if (!available())
        return Status::Unavailable;
    if (session_ || uncertain_)
        return Status::Busy;
    uint8_t request[32], reply[64];
    const Buffer input{request, sizeof(request)}, output{reply, sizeof(reply)};
    Message message{};
    TlvWriter events(input);
    events.u64(1, 7); // Position, satellite and NMEA reports.
    Status status = loc_.call(registerEvents, events.bytes(), output, message);
    if (status != Status::Ok)
        return status;
    TlvWriter start(input);
    start.u8(1, session);
    start.u32(0x10, 1); // Periodic.
    start.u32(0x13, intervalMs);
    status = loc_.call(startFix, start.bytes(), output, message);
    if (status == Status::Ok) {
        session_ = session;
        resetFences();
    } else if (status != Status::Rejected && revision_ == loc_.revision()) {
        uncertain_ = session;
    }
    return status;
}

Status Gnss::stop() {
    synchronize();
    if (!available())
        return Status::Unavailable;
    const uint8_t session = session_ ? session_ : uncertain_;
    if (!session)
        return Status::Ok;
    uint8_t request[4], reply[64];
    TlvWriter stop({request, sizeof(request)});
    stop.u8(1, session);
    Message message{};
    Status status = loc_.call(stopFix, stop.bytes(), {reply, sizeof(reply)}, message);
    if (status != Status::Ok && uncertain_ && revision_ == loc_.revision())
        status = loc_.release();
    if (status == Status::Ok) {
        session_ = uncertain_ = 0;
        resetFences();
    }
    return status;
}

Status Gnss::addFence(Geofence circle) {
    if (!circle.id || !coordinates(circle.latitude, circle.longitude) ||
        !(circle.radiusMetres >= 1 && circle.radiusMetres <= 1000000))
        return Status::Invalid;
    Fence *free = nullptr;
    for (auto &fence : fences_) {
        if (fence.circle.id == circle.id)
            return Status::Busy;
        if (!fence.circle.id && !free)
            free = &fence;
    }
    if (!free)
        return Status::Busy;
    *free = {circle, Position::Unknown};
    return Status::Ok;
}

Status Gnss::removeFence(uint32_t id) {
    for (auto &fence : fences_) {
        if (id && fence.circle.id == id) {
            fence = {};
            return Status::Ok;
        }
    }
    return Status::Invalid;
}

void Gnss::updateFences(const LocationFix &fix) {
    if (!sink_.geofence)
        return;
    for (auto &fence : fences_) {
        if (!fence.circle.id)
            continue;
        const double distance = haversine(fix.latitude, fix.longitude, fence.circle);
        const double inside = fence.circle.radiusMetres - fix.horizontalAccuracy;
        const double outside = fence.circle.radiusMetres + fix.horizontalAccuracy;
        Position next = fence.state;
        if (inside > 0 && distance < square(sine(inside / (2 * earthRadius))))
            next = Position::Inside;
        else if (outside < pi * earthRadius &&
                 distance > square(sine(outside / (2 * earthRadius))))
            next = Position::Outside;
        const Position previous = fence.state;
        fence.state = next;
        if (previous != Position::Unknown && previous != next)
            sink_.geofence(sink_.context, fence.circle.id,
                           next == Position::Inside ? FenceEvent::Enter : FenceEvent::Exit);
    }
}

Status Gnss::readFix(const Message &message) {
    const auto status = message.find(1), session = message.find(2);
    if (status.size != 4 || session.size != 1)
        return Status::Protocol;
    if (session.data[0] != session_)
        return Status::Unavailable;
    const uint32_t code = le32(status.data);
    if (code) {
        if (sink_.fixStatus)
            sink_.fixStatus(sink_.context, code);
        return Status::Ok;
    }
    const auto latitude = message.find(0x10), longitude = message.find(0x11);
    auto accuracy = message.find(0x12);
    if (!accuracy.data)
        accuracy = message.find(0x14); // Semi-major uncertainty when circular is absent.
    if (latitude.size != 8 || longitude.size != 8 || accuracy.size != 4)
        return Status::Protocol;
    LocationFix fix{};
    fix.version = coreLocationVersion;
    fix.latitude = real(latitude.data);
    fix.longitude = real(longitude.data);
    fix.horizontalAccuracy = single(accuracy.data);
    if (!coordinates(fix.latitude, fix.longitude) ||
        !(fix.horizontalAccuracy >= 0 && fix.horizontalAccuracy <= 40000000))
        return Status::Protocol;
    if (!optional(message, 0x1a, fix.altitude, -12000, 100000, fix.valid, Altitude) ||
        !optional(message, 0x1c, fix.verticalAccuracy, 0, 40000000, fix.valid, VerticalAccuracy) ||
        !optional(message, 0x18, fix.speed, 0, 100000, fix.valid, Speed) ||
        !optional(message, 0x19, fix.speedAccuracy, 0, 100000, fix.valid, SpeedAccuracy) ||
        !optional(message, 0x1f, fix.verticalSpeed, -100000, 100000, fix.valid, VerticalSpeed) ||
        !optional(message, 0x20, fix.course, 0, 360, fix.valid, Course) ||
        !optional(message, 0x21, fix.courseAccuracy, 0, 360, fix.valid, CourseAccuracy))
        return Status::Protocol;
    const auto time = message.find(0x25);
    if (time.data) {
        if (time.size != 8)
            return Status::Protocol;
        fix.utcMilliseconds = le64(time.data);
        fix.valid |= Timestamp;
    }
    if (sink_.fix)
        sink_.fix(sink_.context, fix);
    updateFences(fix);
    return Status::Ok;
}

Status Gnss::readSatellites(const Message &message) {
    constexpr size_t stride = 28, limit = 128;
    const auto list = message.find(0x10);
    if (!list.size || list.data[0] > limit || list.size != 1 + list.data[0] * stride)
        return Status::Protocol;
    Satellite satellites[limit];
    for (unsigned i = 0; i < list.data[0]; ++i) {
        const uint8_t *p = list.data + 1 + i * stride;
        const unsigned flags = le32(p);
        const unsigned system = flags & 1 ? le32(p + 4) : 0;
        Satellite sv{flags, system <= 5 ? static_cast<Constellation>(system) : Constellation::Unknown,
                     flags & 8 ? le32(p + 11) : 0,
                     flags & 2 ? le16(p + 8) : uint16_t(0),
                     flags & 4 ? p[10] : uint8_t(0), flags & 16 ? p[15] : uint8_t(0),
                     flags & 32 ? single(p + 16) : 0, flags & 64 ? single(p + 20) : 0,
                     flags & 128 ? single(p + 24) : 0};
        if (!(sv.elevation >= -90 && sv.elevation <= 90 && sv.azimuth >= 0 && sv.azimuth <= 360 &&
              sv.carrierToNoise >= 0 && sv.carrierToNoise <= 100))
            return Status::Protocol;
        satellites[i] = sv;
    }
    if (sink_.satellites)
        sink_.satellites(sink_.context, satellites, list.data[0]);
    return Status::Ok;
}

Status Gnss::readNmea(const Message &message) {
    const auto field = message.find(1);
    if (!nmeaSentence(field))
        return Status::Protocol;
    if (sink_.nmea)
        sink_.nmea(sink_.context, field);
    return Status::Ok;
}

Status Gnss::indication(Address source, uint32_t port, Bytes packet) {
    if (!active() || !loc_.accepts(source, port))
        return Status::Unavailable;
    Message message{};
    if (!decodeQmi(Service::Loc, packet, message) || message.type != MessageType::Indication)
        return Status::Protocol;
    switch (message.id) {
    case positionReport: return readFix(message);
    case satellitesReport: return readSatellites(message);
    case nmeaReport: return readNmea(message);
    default: return Status::Unavailable;
    }
}

} // namespace dodge::modem
