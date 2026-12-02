// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once

#include "DodgeSoundWireAwinic27.h"

namespace dodge::audio {

enum class AudioMode : uint8_t { Device, QemuSilent };
enum class IOOperation : uint8_t { WriteMix, ReadInput };
enum class IOResult : uint8_t { Ok, Invalid, NotRunning };

struct PcmFormat {
    unsigned rate;
    unsigned bits;
    unsigned channels;
    unsigned bytesPerFrame;
    // Interleaved signed little-endian PCM, low-aligned in 32-bit containers.
};

struct UsbAudioIo {
    void *context;
    bool (*start)(void *, PcmFormat output, PcmFormat input);
    void (*stop)(void *);
    unsigned (*write)(void *, const int32_t *, unsigned frames);
    unsigned (*read)(void *, int32_t *, unsigned frames);
};

struct AudioTimestamp {
    uint64_t sampleFrame;
    uint64_t hostNanoseconds;
    uint64_t seed;
};

struct AudioIoStats {
    uint64_t playbackDropped;
    uint64_t captureDropped;
    uint64_t silentCapture;
};

// AudioServerPlugIn bridge for StartIO, StopIO, timestamp and in-place
// WriteMix/ReadInput. The owner serializes property changes, IO and service.
class DodgeCoreAudioHal27 {
public:
    DodgeCoreAudioHal27(AudioMode, DodgeAdspAudioReach27 *, DodgeSoundWireAwinic27 *, UsbAudioIo = {});
    DodgeCoreAudioHal27(const DodgeCoreAudioHal27 &) = delete;
    DodgeCoreAudioHal27 &operator=(const DodgeCoreAudioHal27 &) = delete;

    static PcmFormat format(Direction);
    static bool willDoIOOperation(IOOperation, bool &inPlace);
    bool startIO(uint64_t hostNanoseconds);
    bool stopIO();
    IOResult doIOOperation(IOOperation, void *, unsigned frames);
    bool getZeroTimeStamp(uint64_t nowNanoseconds, AudioTimestamp &) const;
    bool setSampleRate(unsigned rate) { return rate == sampleRate; }
    bool setVolume(uint32_t volumeQ16);
    void setMuted(bool);
    uint32_t volume() const { return volume_; }
    bool muted() const { return muted_; }
    bool setUsbAttached(bool attached);
    bool usbActive() const { return usbActive_; }
    bool service(uint64_t hostNanoseconds);
    void subsystemRestart();
    AudioIoStats stats() const { return stats_; }

private:
    static constexpr unsigned ringFrames = periodFrames * dmaSlots;

    template <unsigned Channels> struct Ring {
        int32_t data[ringFrames][Channels];
        unsigned head = 0;
        unsigned count = 0;
        void clear() { head = count = 0; }
        unsigned push(const int32_t *, unsigned, bool overwrite);
        unsigned peek(int32_t *, unsigned) const;
        void consume(unsigned);
    };

    bool startInternal();
    bool switchPath();
    void clearRings();
    bool submitInternal(unsigned frames);
    void play();
    void record();

    AudioMode mode_;
    DodgeAdspAudioReach27 *adsp_;
    DodgeSoundWireAwinic27 *codec_;
    UsbAudioIo usb_;
    Ring<playbackChannels> output_{};
    Ring<captureChannels> input_{};
    int32_t scratch_[periodFrames * captureChannels]{};
    int32_t rendered_[periodFrames * playbackChannels]{};
    AudioIoStats stats_{};
    uint32_t volume_ = unityGain;
    uint32_t usbGain_ = 0;
    uint64_t epoch_ = 0;
    uint64_t seed_ = 0;
    unsigned clients_ = 0;
    bool muted_ = false;
    bool usbRequested_ = false;
    bool usbActive_ = false;
    bool internalActive_ = false;
};

} // namespace dodge::audio
