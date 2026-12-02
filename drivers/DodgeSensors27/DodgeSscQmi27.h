// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include <stddef.h>
#include <stdint.h>

namespace dodge::sensors {

enum class SensorKind : uint8_t { Accel, Gyro, Mag, Als, ColorFlicker, Proximity, Barometer, Hall, Count };
constexpr unsigned sensorCount = unsigned(SensorKind::Count);
constexpr unsigned fifoCapacity = 64;
constexpr uint32_t sscService = 400;
constexpr uint64_t qtimerHz = 19200000;

struct Suid {
    uint64_t low;
    uint64_t high;
    constexpr bool operator==(const Suid &other) const { return low == other.low && high == other.high; }
    constexpr bool valid() const { return low || high; }
};

struct QrtrAddress {
    uint32_t node;
    uint32_t port;
    constexpr bool operator==(const QrtrAddress &other) const { return node == other.node && port == other.port; }
};

struct SensorProfile {
    const char *dataType;
    bool onChange;
};

struct RawSample {
    SensorKind kind;
    uint8_t accuracy;
    uint8_t count;
    uint64_t timestamp;
    uint32_t data[8]; // SSC binary32 samples, or integer state for Hall/proximity.
    uint32_t auxiliary;
    bool hostClock = false; // Otherwise timestamp uses the SSC QTimer.
};

struct SscQrtrIo {
    void *context;
    // The binding registers a QRTR lookup for service 400 and forwards service
    // arrival/removal and datagrams with the corresponding SLPI generation.
    // send copies the request before returning. Responses arrive asynchronously.
    bool (*send)(void *, QrtrAddress, const uint8_t *, size_t);
};

// The QRTR binding serializes service events, datagrams, and FIFO access.
class DodgeSscQmi27 {
public:
    explicit DodgeSscQmi27(SscQrtrIo, bool localHall = true);
    bool setProfile(SensorKind, SensorProfile);
    bool serviceArrived(uint32_t service, uint32_t version, QrtrAddress);
    void serviceRemoved(QrtrAddress);
    void subsystemRestart();
    uint64_t generation() const { return generation_; }

    bool configure(SensorKind, uint32_t intervalUs, unsigned batchSamples);
    bool service(uint64_t nowMilliseconds);
    bool receive(QrtrAddress, uint64_t generation, const uint8_t *, size_t);
    bool pushLocalHall(bool closed, uint64_t hostNanoseconds);

    Suid suid(SensorKind kind) const;
    bool configured(SensorKind kind) const;
    uint32_t hardwareWatermark(SensorKind kind) const;
    bool setWatermark(unsigned);
    bool batchReady() const { return used_ >= watermark_; }
    bool hasWakeEvent() const;
    unsigned queued() const { return used_; }
    uint64_t dropped() const { return dropped_; }
    bool pop(RawSample &);

private:
    struct Entry {
        SensorProfile profile;
        Suid uid;
        uint64_t lookupDeadline;
        uint64_t configDeadline;
        uint16_t lookupTxn;
        uint16_t configTxn;
        uint32_t interval;
        uint32_t revision;
        uint32_t sentRevision;
        uint32_t appliedRevision;
        uint32_t hardwareWatermark;
        unsigned batch;
        bool streaming;
    };

    uint16_t send(Suid, uint32_t message, bool wake, const uint8_t *, size_t, uint32_t batchUs);
    bool response(uint16_t, const uint8_t *, size_t);
    bool indication(const uint8_t *, size_t);
    bool event(Suid, uint32_t id, uint64_t, const uint8_t *, size_t, bool apply);
    void enqueue(const RawSample &);
    void discard(SensorKind);

    SscQrtrIo io_;
    Entry entries_[sensorCount]{};
    RawSample fifo_[fifoCapacity]{};
    QrtrAddress remote_{};
    uint64_t generation_ = 1;
    uint64_t clientId_ = 0;
    uint64_t dropped_ = 0;
    unsigned head_ = 0;
    unsigned used_ = 0;
    unsigned watermark_ = 1;
    uint16_t transaction_ = 0;
    const bool localHall_;
    bool online_ = false;
};

} // namespace dodge::sensors
