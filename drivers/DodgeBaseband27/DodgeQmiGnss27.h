// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include "DodgeQmiCellular27.h"

namespace dodge::modem {

inline constexpr uint8_t locServiceId = 0x10;
inline constexpr bool standaloneGnssNode = false;
inline constexpr uint32_t locPort = 0x4210;
inline constexpr uint32_t coreLocationVersion = 1;

enum FixField : uint32_t {
    Altitude = 1u << 0, VerticalAccuracy = 1u << 1, Speed = 1u << 2,
    SpeedAccuracy = 1u << 3, VerticalSpeed = 1u << 4, Course = 1u << 5,
    CourseAccuracy = 1u << 6, Timestamp = 1u << 7,
};

// Latitude/longitude are WGS84 degrees. Altitude is ellipsoid metres;
// speed is m/s, course is degrees true, timestamp is UNIX UTC milliseconds.
struct LocationFix {
    uint32_t version, valid;
    double latitude, longitude;
    uint64_t utcMilliseconds;
    float horizontalAccuracy, altitude, verticalAccuracy;
    float speed, speedAccuracy, verticalSpeed, course, courseAccuracy;
};
static_assert(sizeof(LocationFix) == 64);

enum class Constellation : uint32_t { Unknown, Gps, Galileo, Sbas, BeiDou, Glonass };
struct Satellite {
    uint32_t valid;
    Constellation constellation;
    uint32_t trackingStatus;
    uint16_t id;
    uint8_t health, navigationData;
    float elevation, azimuth, carrierToNoise;
};
static_assert(sizeof(Satellite) == 28);

enum class FenceEvent : uint32_t { Enter, Exit };
struct Geofence { uint32_t id; double latitude, longitude, radiusMetres; };

struct LocationSink {
    void *context;
    void (*fix)(void *, const LocationFix &);
    void (*satellites)(void *, const Satellite *, size_t);
    void (*nmea)(void *, Bytes);
    void (*geofence)(void *, uint32_t id, FenceEvent);
    void (*fixStatus)(void *, uint32_t sessionStatus);
};

// LOC runs on modem QRTR. The userspace adapter maps these values to
// CoreLocation and applies the platform's location consent and authorization.
// Dispatch here from a userspace executor that can use floating point. Sink
// callbacks are synchronous and their data is borrowed for the call.
class Gnss {
public:
    Gnss(Transport &transport, LocationSink sink);
    bool available() const;
    bool active();
    Status start(uint8_t session, uint32_t intervalMs);
    Status stop();
    Status addFence(Geofence fence);
    Status removeFence(uint32_t id);
    Status indication(Address source, uint32_t port, Bytes packet);

private:
    enum class Position { Unknown, Inside, Outside };
    struct Fence { Geofence circle; Position state; };

    void synchronize();
    void resetFences();
    Status readFix(const Message &message);
    Status readSatellites(const Message &message);
    Status readNmea(const Message &message);
    void updateFences(const LocationFix &fix);

    Transport &transport_;
    Client loc_;
    LocationSink sink_;
    uint32_t revision_ = 0;
    uint8_t session_ = 0, uncertain_ = 0;
    Fence fences_[8]{};
};

} // namespace dodge::modem
