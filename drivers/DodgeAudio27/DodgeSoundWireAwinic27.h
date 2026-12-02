// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeAdspAudioReach27.h"

namespace dodge::audio {

class DodgeCoreAudioHal27;

constexpr uint32_t unityGain = 65536;
constexpr unsigned gainRampFrames = 240;
constexpr int32_t pcm24Min = -8388608;
constexpr int32_t pcm24Max = 8388607;

enum class OutputRoute : uint8_t { Off, Stereo, Earpiece };
enum class CaptureRoute : uint8_t { Raw, VoiceBeam };
enum class SoundWireMaster : uint8_t { Rx, Va };

struct AmpCalibration {
    uint32_t trimQ16;
    uint32_t ceilingQ16;
    int32_t thermalStartMilliC;
    int32_t thermalStopMilliC;
    uint32_t excursionLimitMicrometers;
};

struct AmpTelemetry {
    int32_t temperatureMilliC;
    uint32_t excursionMicrometers;
    bool valid;
    uint64_t hostNanoseconds;
};

struct MicrophoneMatrix {
    // Bits 0..3 are Digital Mic0..3 from the captured LPASS routing.
    uint8_t biasMask;
    uint32_t gainQ16[captureChannels];
    int32_t beamWeightQ16[captureChannels];
    uint8_t delayFrames[captureChannels];
    CaptureRoute route;
};

struct SoundWireIo {
    void *context;
    // Apply LPASS clocks/reset, look up enumerated slaves and program RX ports.
    bool (*power)(void *, bool);
    bool (*enumerate)(void *, SoundWireMaster, uint64_t slaveId, uint8_t &devNum);
    bool (*routePorts)(void *, uint8_t rxDevNum, OutputRoute);
    // AW882xx I2C control applies the board profile and uses the chip's safe
    // mute/power sequence. PCM gain is zero when a route is enabled.
    bool (*ampEnable)(void *, uint8_t i2cAddress, bool);
    bool (*micBias)(void *, uint8_t mask);
};

class DodgeSoundWireAwinic27 {
public:
    explicit DodgeSoundWireAwinic27(SoundWireIo, uint8_t earpieceChannel);
    bool start();
    void shutdown();
    bool calibrate(unsigned channel, AmpCalibration);
    bool setTelemetry(unsigned channel, AmpTelemetry);
    void invalidateTelemetry();
    void expireTelemetry(uint64_t hostNanoseconds);
    bool setOutput(OutputRoute);
    bool serviceOutput();
    bool setCapture(const MicrophoneMatrix &);
    bool setVolume(uint32_t q16);
    void setMuted(bool muted) { muted_ = muted; }
    void holdOutput(bool hold) { hold_ = hold; }
    bool quiet() const { return !gain_.channels[0] && !gain_.channels[1]; }
    bool outputPending() const { return requested_ != output_; }
    OutputRoute output() const { return output_; }

    void render(const int32_t *pcm, int32_t *out, unsigned frames);
    void capture(int32_t *pcm, unsigned frames);
    static int32_t clampPcm(int64_t pcm);

private:
    friend class DodgeCoreAudioHal27;
    struct OutputGain {
        uint32_t channels[playbackChannels];
    };

    static constexpr unsigned historyFrames = 16;
    bool applyOutput(OutputRoute);
    OutputGain renderPending(const int32_t *pcm, int32_t *out, unsigned frames) const;
    uint32_t protection(unsigned channel) const;
    uint8_t channelMask(OutputRoute) const;
    void clearHistory();

    SoundWireIo io_;
    const uint8_t earpieceChannel_;
    AmpCalibration calibration_[2]{};
    AmpTelemetry telemetry_[2]{};
    MicrophoneMatrix matrix_{0x0f, {unityGain, unityGain, unityGain, unityGain}, {}, {}, CaptureRoute::Raw};
    int32_t history_[historyFrames][captureChannels]{};
    unsigned cursor_ = 0;
    uint8_t rxDevNum_ = 0;
    OutputGain gain_{};
    uint32_t volume_ = unityGain;
    OutputRoute requested_ = OutputRoute::Stereo;
    OutputRoute output_ = OutputRoute::Off;
    bool powered_ = false;
    bool muted_ = false;
    bool hold_ = false;
};

} // namespace dodge::audio
