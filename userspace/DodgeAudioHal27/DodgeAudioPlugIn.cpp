// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeAudioPlugIn.h"
#include "../../drivers/DodgeAudio27/DodgeCoreAudioHal27.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>
#ifdef __APPLE__
#include <mach/mach_time.h>
#endif

namespace dodge::hal {
namespace {
constexpr OSStatus badObject = kAudioHardwareBadObjectError;
constexpr OSStatus badSize = kAudioHardwareBadPropertySizeError;
constexpr OSStatus unknown = kAudioHardwareUnknownPropertyError;
constexpr OSStatus unsupported = kAudioHardwareUnsupportedOperationError;
constexpr OSStatus illegal = kAudioHardwareIllegalOperationError;
constexpr OSStatus stopped = kAudioHardwareNotRunningError;
constexpr unsigned period = chunkFrames;
constexpr UInt32 global = kAudioObjectPropertyScopeGlobal;
constexpr UInt32 input = kAudioObjectPropertyScopeInput;
constexpr UInt32 output = kAudioObjectPropertyScopeOutput;
constexpr AudioObjectID plugin = kAudioObjectPlugInObject;
constexpr AudioObjectID firstDevice = 2;
constexpr unsigned objectCount = 5;
constexpr size_t maxChunkBytes = chunkFrames * 4 * sizeof(int32_t);

struct DeviceInfo {
    Format format;
    CFStringRef name, uid;
    UInt32 transport;
};

#ifdef DODGE_BT_AUDIO_PLUGIN
constexpr unsigned deviceCount = 3;
DeviceInfo info(unsigned i) {
    switch (i) {
    case 0: return {{48000, 16, 2, 0, 1}, CFSTR("Dodge Bluetooth A2DP"), CFSTR("org.unixnu.dodge.a2dp"),
                    kAudioDeviceTransportTypeBluetooth};
    case 1: return {{16000, 16, 1, 1, 2}, CFSTR("Dodge Bluetooth HFP"), CFSTR("org.unixnu.dodge.hfp"),
                    kAudioDeviceTransportTypeBluetooth};
    default: return {{48000, 16, 2, 2, 3}, CFSTR("Dodge Bluetooth LE Audio"), CFSTR("org.unixnu.dodge.leaudio"),
                     kAudioDeviceTransportTypeBluetoothLE};
    }
}
#else
constexpr unsigned deviceCount = 1;
DeviceInfo info(unsigned) {
    return {{audio::sampleRate, audio::sampleBits, audio::playbackChannels, audio::captureChannels, 0},
            CFSTR("Dodge Speakers and Microphones"), CFSTR("org.unixnu.dodge.audio"),
            kAudioDeviceTransportTypeBuiltIn};
}
#endif

class Ring {
public:
    void clear() { start = used = 0; }
    void push(const void *samples, size_t bytes) {
        bytes = std::min(bytes, data.size() - used);
        const size_t end = (start + used) % data.size();
        const size_t first = std::min(bytes, data.size() - end);
        auto src = static_cast<const uint8_t *>(samples);
        std::memcpy(data.data() + end, src, first);
        std::memcpy(data.data(), src + first, bytes - first);
        used += bytes;
    }
    size_t copy(void *samples, size_t bytes) const {
        bytes = std::min(bytes, used);
        const size_t first = std::min(bytes, data.size() - start);
        auto dst = static_cast<uint8_t *>(samples);
        std::memcpy(dst, data.data() + start, first);
        std::memcpy(dst + first, data.data(), bytes - first);
        return bytes;
    }
    void pop(size_t bytes) {
        start = (start + bytes) % data.size();
        used -= bytes;
    }
private:
    std::array<uint8_t, maxChunkBytes * 4> data{};
    size_t start = 0, used = 0;
};

UInt64 ticks() {
#ifdef __APPLE__
    return mach_absolute_time();
#else
    return std::chrono::steady_clock::now().time_since_epoch().count();
#endif
}
double ticksPerSecond() {
#ifdef __APPLE__
    mach_timebase_info_data_t base{};
    mach_timebase_info(&base);
    return 1e9 * base.denom / base.numer;
#else
    return 1e9;
#endif
}

struct Device {
    std::mutex lifecycle, lock;
    std::condition_variable changed;
    std::thread worker;
    Ring playback, capture;
    std::atomic<unsigned> users{0};
    UInt64 origin = 0, seed = 0;
    double tickRate = 0;
    Controls controls{audio::unityGain, false, false};
    bool hasLink = false;
    std::atomic<bool> inActive{true}, outActive{true};

    ~Device() {
        if (!worker.joinable())
            return;
        {
            std::lock_guard guard(lock);
            users = 0;
        }
        changed.notify_all();
        worker.join();
    }

    void work(Format format) {
        const AudioLink link = audioLink(format.profile);
        using Clock = std::chrono::steady_clock;
        auto retry = Clock::now();
        const unsigned intervalUs = chunkFrames * 1000000 / format.rate / (format.profile ? 2 : 1);
        std::array<uint8_t, maxChunkBytes> out{}, in{};
        const unsigned txStride = format.output * format.sampleBytes();
        const unsigned rxStride = format.input * format.sampleBytes();
        std::unique_lock guard(lock);
        while (users) {
            const auto now = Clock::now();
            if (!hasLink && now >= retry) {
                guard.unlock();
                const bool opened = link.open && link.open(link.context, format);
                guard.lock();
                hasLink = opened;
                if (!opened)
                    retry = now + std::chrono::milliseconds(250);
            }
            if (hasLink && users) {
                const auto settings = controls;
                const size_t bytes = playback.copy(out.data(), chunkFrames * txStride);
                playback.pop(bytes);
                unsigned received = 0;
                guard.unlock();
                const bool ok = link.exchange(link.context, settings, out.data(), bytes / txStride,
                                              in.data(), rxStride ? chunkFrames : 0, received);
                if (!ok)
                    link.close(link.context);
                guard.lock();
                if (ok && rxStride && received <= chunkFrames && inActive) {
                    capture.push(in.data(), received * rxStride);
                } else if (!ok) {
                    hasLink = false;
                    playback.clear();
                    capture.clear();
                    retry = now + std::chrono::milliseconds(250);
                }
            }
            changed.wait_until(guard, now + std::chrono::microseconds(intervalUs), [&] { return !users; });
        }
        const bool closeLink = hasLink;
        hasLink = false;
        guard.unlock();
        if (closeLink)
            link.close(link.context);
    }
};

std::array<Device, deviceCount> devices;
std::atomic<ULONG> refs{0};
std::atomic<AudioServerPlugInHostRef> host{nullptr};

enum Kind { DeviceObject, OutStream, InStream, Volume, Mute };
struct Object {
    unsigned index;
    Kind kind;
    AudioObjectID base;
};
bool object(AudioObjectID id, Object &o) {
    if (id < firstDevice || id >= firstDevice + deviceCount * objectCount)
        return false;
    const unsigned slot = id - firstDevice;
    o = {slot / objectCount, static_cast<Kind>(slot % objectCount),
         firstDevice + (slot / objectCount) * objectCount};
    return o.kind != InStream || info(o.index).format.input;
}

AudioServerPlugInDriverRef driverRef();
bool driverOK(const void *driver) { return driver == driverRef(); }

ULONG addRef(void *driver) {
    if (!driverOK(driver))
        return 0;
    ULONG value = refs.load(std::memory_order_relaxed);
    while (value != UINT32_MAX && !refs.compare_exchange_weak(value, value + 1, std::memory_order_relaxed)) {}
    return value == UINT32_MAX ? value : value + 1;
}
ULONG release(void *driver) {
    if (!driverOK(driver))
        return 0;
    ULONG value = refs.load(std::memory_order_relaxed);
    while (value && !refs.compare_exchange_weak(value, value - 1, std::memory_order_relaxed)) {}
    return value ? value - 1 : 0;
}
bool equalUUID(CFUUIDBytes a, CFUUIDRef b) {
    const auto other = CFUUIDGetUUIDBytes(b);
    return !std::memcmp(&a, &other, sizeof(a));
}
HRESULT query(void *driver, REFIID uuid, LPVOID *out) {
    if (!out)
        return E_POINTER;
    *out = nullptr;
    if (!driverOK(driver) ||
        (!equalUUID(uuid, kAudioServerPlugInDriverInterfaceUUID) && !equalUUID(uuid, IUnknownUUID)))
        return E_NOINTERFACE;
    addRef(driver);
    *out = driverRef();
    return S_OK;
}
OSStatus initialize(AudioServerPlugInDriverRef driver, AudioServerPlugInHostRef callbacks) {
    if (!driverOK(driver) || !callbacks || !callbacks->PropertiesChanged)
        return illegal;
    AudioServerPlugInHostRef expected = nullptr;
    if (!host.compare_exchange_strong(expected, callbacks) && expected != callbacks)
        return illegal;
    return 0;
}
bool isDevice(AudioObjectID id, Object &out) {
    return object(id, out) && out.kind == DeviceObject;
}

OSStatus create(AudioServerPlugInDriverRef, CFDictionaryRef, const AudioServerPlugInClientInfo *, AudioObjectID *id) {
    if (id)
        *id = kAudioObjectUnknown;
    return unsupported;
}
OSStatus destroy(AudioServerPlugInDriverRef, AudioObjectID) { return unsupported; }
OSStatus client(AudioServerPlugInDriverRef driver, AudioObjectID id, const AudioServerPlugInClientInfo *data) {
    Object o{};
    return driverOK(driver) && isDevice(id, o) && data ? 0 : badObject;
}
OSStatus config(AudioServerPlugInDriverRef, AudioObjectID, UInt64, void *) { return unsupported; }

struct Reply {
    UInt32 capacity;
    void *data;
    UInt32 size = 0;

    OSStatus bytes(const void *value, UInt32 count) {
        if (data && capacity < count)
            return badSize;
        if (data && count)
            std::memcpy(data, value, count);
        size = count;
        return 0;
    }
    template <typename T> OSStatus operator()(const T &value) { return bytes(&value, sizeof(value)); }
};

AudioStreamBasicDescription streamFormat(Format f, bool in, bool physical) {
    UInt32 channels = in ? f.input : f.output;
    UInt32 bits = physical ? f.bits : 32;
    UInt32 width = physical ? f.sampleBytes() : 4;
    UInt32 flags = physical ? UInt32(kAudioFormatFlagIsSignedInteger) : UInt32(kAudioFormatFlagsNativeFloatPacked);
    if (physical && bits == width * 8)
        flags |= kAudioFormatFlagIsPacked;
    return {Float64(f.rate), kAudioFormatLinearPCM, flags, channels * width, 1, channels * width, channels, bits, 0};
}

constexpr Float32 minimumDb = -96;
Float32 toDecibels(Float32 value) {
    return value <= 0 ? minimumDb : std::max(minimumDb, 20 * std::log10(value));
}
Float32 toScalar(Float32 db) {
    return db <= minimumDb ? 0 : std::pow(10.f, db / 20);
}
OSStatus volumeProperty(AudioObjectPropertySelector selector, uint32_t gain, Reply &out) {
    const auto scalar = Float32(gain) / audio::unityGain;
    switch (selector) {
    case kAudioLevelControlPropertyScalarValue: return out(scalar);
    case kAudioLevelControlPropertyDecibelValue: return out(toDecibels(scalar));
    case kAudioLevelControlPropertyDecibelRange: return out(AudioValueRange{minimumDb, 0});
    case kAudioLevelControlPropertyConvertScalarToDecibels:
    case kAudioLevelControlPropertyConvertDecibelsToScalar: {
        if (!out.data)
            return out(Float32(0));
        if (out.capacity < sizeof(Float32))
            return badSize;
        Float32 value;
        std::memcpy(&value, out.data, sizeof(value));
        if (!std::isfinite(value))
            return illegal;
        if (selector == kAudioLevelControlPropertyConvertScalarToDecibels)
            return out(toDecibels(std::clamp(value, 0.f, 1.f)));
        return out(toScalar(std::clamp(value, minimumDb, 0.f)));
    }
    default: return unknown;
    }
}

OSStatus pluginProperty(const AudioObjectPropertyAddress &address, UInt32 qualifierSize,
                        const void *qualifier, Reply &out) {
    if (address.mScope != global)
        return unknown;
    switch (address.mSelector) {
    case kAudioObjectPropertyClass: return out(AudioClassID(kAudioPlugInClassID));
    case kAudioObjectPropertyBaseClass: return out(AudioClassID(kAudioObjectClassID));
    case kAudioObjectPropertyOwner: return out(AudioObjectID(kAudioObjectUnknown));
    case kAudioObjectPropertyManufacturer: return out(CFSTR("UniXNU"));
    case kAudioPlugInPropertyResourceBundle: return out(CFSTR(""));
    case kAudioPlugInPropertyBoxList:
    case kAudioPlugInPropertyClockDeviceList: return out.bytes(nullptr, 0);
    case kAudioPlugInPropertyDeviceList:
    case kAudioObjectPropertyOwnedObjects: {
        AudioObjectID ids[deviceCount];
        for (unsigned i = 0; i < deviceCount; ++i)
            ids[i] = firstDevice + i * objectCount;
        return out(ids);
    }
    case kAudioPlugInPropertyTranslateUIDToDevice: {
        AudioObjectID id = kAudioObjectUnknown;
        if (out.data) {
            if (qualifierSize != sizeof(CFStringRef) || !qualifier)
                return badSize;
            CFStringRef uid;
            std::memcpy(&uid, qualifier, sizeof(uid));
            for (unsigned i = 0; uid && i < deviceCount; ++i)
                if (CFEqual(uid, info(i).uid))
                    id = firstDevice + i * objectCount;
        }
        return out(id);
    }
    default: return unknown;
    }
}

OSStatus deviceProperty(Object o, const AudioObjectPropertyAddress &a, Reply &out) {
    const auto description = info(o.index);
    auto &device = devices[o.index];
    const auto f = description.format;
    switch (a.mSelector) {
    case kAudioObjectPropertyName: return out(description.name);
    case kAudioObjectPropertyManufacturer: return out(CFSTR("UniXNU"));
    case kAudioDevicePropertyDeviceUID: return out(description.uid);
    case kAudioDevicePropertyModelUID: return out(CFSTR("org.unixnu.dodge"));
    case kAudioDevicePropertyTransportType: return out(description.transport);
    case kAudioDevicePropertyRelatedDevices: return out(o.base);
    case kAudioDevicePropertyClockDomain:
    case kAudioDevicePropertyIsHidden: return out(UInt32(0));
    case kAudioDevicePropertyDeviceIsAlive: return out(UInt32(1));
    case kAudioDevicePropertyDeviceIsRunning: return out(UInt32(device.users.load() != 0));
    case kAudioDevicePropertyDeviceCanBeDefaultDevice:
    case kAudioDevicePropertyDeviceCanBeDefaultSystemDevice:
        return out(UInt32(!f.profile && (a.mScope != input || f.input)));
    case kAudioDevicePropertyLatency: return out(UInt32(period));
    case kAudioDevicePropertySafetyOffset: return out(UInt32(period));
    case kAudioDevicePropertyZeroTimeStampPeriod: return out(UInt32(period));
    case kAudioDevicePropertyClockIsStable: return out(UInt32(1));
    case kAudioDevicePropertyNominalSampleRate: return out(Float64(f.rate));
    case kAudioDevicePropertyAvailableNominalSampleRates: return out(AudioValueRange{Float64(f.rate), Float64(f.rate)});
    case kAudioObjectPropertyOwnedObjects:
    case kAudioDevicePropertyStreams:
    case kAudioObjectPropertyControlList: {
        AudioObjectID ids[4];
        unsigned count = 0;
        if (a.mSelector != kAudioObjectPropertyControlList) {
            if (a.mScope != input)
                ids[count++] = o.base + OutStream;
            if (a.mScope != output && f.input)
                ids[count++] = o.base + InStream;
        }
        if (a.mSelector != kAudioDevicePropertyStreams && a.mScope != input) {
            ids[count++] = o.base + Volume;
            ids[count++] = o.base + Mute;
        }
        return out.bytes(ids, count * sizeof(ids[0]));
    }
    case 'slay': { // kAudioDevicePropertyStreamConfiguration (client HAL selector)
        const unsigned channels = a.mScope == input ? f.input : a.mScope == output ? f.output : 0;
        AudioBufferList layout{UInt32(channels != 0), {{channels, 0, nullptr}}};
        return out.bytes(&layout, channels ? sizeof(layout) : offsetof(AudioBufferList, mBuffers));
    }
    case kAudioObjectPropertyCustomPropertyInfoList: {
        const AudioServerPlugInCustomPropertyInfo prop{usbRoute, kAudioServerPlugInCustomPropertyDataTypeCFPropertyList,
                                                       kAudioServerPlugInCustomPropertyDataTypeNone};
        return f.profile ? out.bytes(nullptr, 0) : out(prop);
    }
    case usbRoute: {
        if (f.profile || a.mScope != global)
            return unknown;
        std::lock_guard guard(device.lock);
        return out(device.controls.usb ? kCFBooleanTrue : kCFBooleanFalse);
    }
    default: return unknown;
    }
}

OSStatus property(AudioObjectID id, const AudioObjectPropertyAddress &a, UInt32 qualifierSize,
                  const void *qualifier, Reply &out) {
    if ((a.mScope != global && a.mScope != input && a.mScope != output) || a.mElement)
        return unknown;
    if (id == plugin)
        return pluginProperty(a, qualifierSize, qualifier, out);
    Object o{};
    if (!object(id, o))
        return badObject;
    constexpr AudioClassID classes[] = {kAudioDeviceClassID, kAudioStreamClassID, kAudioStreamClassID,
                                        kAudioVolumeControlClassID, kAudioMuteControlClassID};
    constexpr AudioClassID baseClasses[] = {kAudioObjectClassID, kAudioObjectClassID, kAudioObjectClassID,
                                            kAudioLevelControlClassID, kAudioBooleanControlClassID};
    switch (a.mSelector) {
    case kAudioObjectPropertyClass: return out(classes[o.kind]);
    case kAudioObjectPropertyBaseClass: return out(baseClasses[o.kind]);
    case kAudioObjectPropertyOwner: return out(o.kind == DeviceObject ? plugin : o.base);
    default: break;
    }
    if (o.kind == DeviceObject)
        return deviceProperty(o, a, out);
    if (a.mScope != global)
        return unknown;
    if (a.mSelector == kAudioObjectPropertyOwnedObjects)
        return out.bytes(nullptr, 0);

    auto &device = devices[o.index];
    const auto f = info(o.index).format;
    if (o.kind == OutStream || o.kind == InStream) {
        const bool in = o.kind == InStream;
        switch (a.mSelector) {
        case kAudioObjectPropertyName: return out(in ? CFSTR("Capture") : CFSTR("Playback"));
        case kAudioStreamPropertyIsActive: return out(UInt32(in ? device.inActive.load() : device.outActive.load()));
        case kAudioStreamPropertyDirection: return out(UInt32(in));
        case kAudioStreamPropertyStartingChannel: return out(UInt32(1));
        case kAudioStreamPropertyLatency: return out(UInt32(0));
        case kAudioStreamPropertyTerminalType:
            return out(UInt32(in ? kAudioStreamTerminalTypeMicrophone : kAudioStreamTerminalTypeSpeaker));
        case kAudioStreamPropertyVirtualFormat:
        case kAudioStreamPropertyPhysicalFormat:
            return out(streamFormat(f, in, a.mSelector == kAudioStreamPropertyPhysicalFormat));
        case kAudioStreamPropertyAvailableVirtualFormats:
        case kAudioStreamPropertyAvailablePhysicalFormats:
            return out(AudioStreamRangedDescription{
                streamFormat(f, in, a.mSelector == kAudioStreamPropertyAvailablePhysicalFormats),
                {Float64(f.rate), Float64(f.rate)}});
        default: return unknown;
        }
    }

    if (a.mSelector == kAudioControlPropertyScope)
        return out(output);
    if (a.mSelector == kAudioControlPropertyElement)
        return out(UInt32(0));
    std::lock_guard guard(device.lock);
    if (o.kind == Volume)
        return volumeProperty(a.mSelector, device.controls.volumeQ16, out);
    if (a.mSelector == kAudioBooleanControlPropertyValue)
        return out(UInt32(device.controls.mute));
    return unknown;
}

Boolean has(AudioServerPlugInDriverRef driver, AudioObjectID id, pid_t, const AudioObjectPropertyAddress *a) {
    Reply out{0, nullptr};
    return driverOK(driver) && a && property(id, *a, 0, nullptr, out) == 0;
}
bool writable(AudioObjectPropertySelector selector) {
    switch (selector) {
    case kAudioLevelControlPropertyScalarValue:
    case kAudioLevelControlPropertyDecibelValue:
    case kAudioBooleanControlPropertyValue:
    case kAudioStreamPropertyIsActive:
    case kAudioDevicePropertyNominalSampleRate:
    case usbRoute: return true;
    default: return false;
    }
}
OSStatus settable(AudioServerPlugInDriverRef driver, AudioObjectID id, pid_t, const AudioObjectPropertyAddress *a,
                  Boolean *out) {
    if (!driverOK(driver) || !a || !out)
        return illegal;
    Reply reply{0, nullptr};
    const auto status = property(id, *a, 0, nullptr, reply);
    *out = !status && writable(a->mSelector);
    return status;
}
OSStatus size(AudioServerPlugInDriverRef driver, AudioObjectID id, pid_t, const AudioObjectPropertyAddress *a,
              UInt32 qsize, const void *q, UInt32 *outSize) {
    if (!driverOK(driver) || !a || !outSize)
        return illegal;
    Reply reply{0, nullptr};
    const auto status = property(id, *a, qsize, q, reply);
    *outSize = reply.size;
    return status;
}
OSStatus get(AudioServerPlugInDriverRef driver, AudioObjectID id, pid_t, const AudioObjectPropertyAddress *a,
             UInt32 qsize, const void *q, UInt32 capacity, UInt32 *outSize, void *out) {
    if (!driverOK(driver) || !a || !outSize || (!out && capacity))
        return illegal;
    uint8_t empty{};
    Reply reply{capacity, out ? out : &empty};
    const auto status = property(id, *a, qsize, q, reply);
    *outSize = reply.size;
    return status;
}
void notify(AudioObjectID id, const AudioObjectPropertyAddress &a) {
    if (auto callbacks = host.load())
        callbacks->PropertiesChanged(callbacks, id, 1, &a);
}
OSStatus set(AudioServerPlugInDriverRef driver, AudioObjectID id, pid_t pid, const AudioObjectPropertyAddress *a,
             UInt32, const void *, UInt32 bytes, const void *data) {
    Boolean canSet = false;
    const auto status = settable(driver, id, pid, a, &canSet);
    if (status || !canSet)
        return status ? status : unsupported;
    Object o{};
    if (!object(id, o))
        return badObject;
    auto &device = devices[o.index];
    {
        std::lock_guard guard(device.lock);
        if (a->mSelector == kAudioDevicePropertyNominalSampleRate) {
            Float64 rate;
            if (!data || bytes != sizeof(rate))
                return badSize;
            std::memcpy(&rate, data, sizeof(rate));
            return rate == info(o.index).format.rate ? 0 : kAudioDeviceUnsupportedFormatError;
        }
        if (a->mSelector == kAudioLevelControlPropertyScalarValue ||
            a->mSelector == kAudioLevelControlPropertyDecibelValue) {
            Float32 gain;
            if (!data || bytes != sizeof(gain))
                return badSize;
            std::memcpy(&gain, data, sizeof(gain));
            if (a->mSelector == kAudioLevelControlPropertyDecibelValue) {
                if (!std::isfinite(gain) || gain < minimumDb || gain > 0)
                    return illegal;
                gain = toScalar(gain);
            }
            if (!std::isfinite(gain) || gain < 0 || gain > 1)
                return illegal;
            device.controls.volumeQ16 = static_cast<uint32_t>(gain * audio::unityGain + 0.5f);
        } else if (a->mSelector == usbRoute) {
            CFBooleanRef route;
            if (!data || bytes != sizeof(route))
                return badSize;
            std::memcpy(&route, data, sizeof(route));
            if (route != kCFBooleanTrue && route != kCFBooleanFalse)
                return illegal;
            device.controls.usb = route == kCFBooleanTrue;
        } else {
            UInt32 value;
            if (!data || bytes != sizeof(value))
                return badSize;
            std::memcpy(&value, data, sizeof(value));
            if (value > 1)
                return illegal;
            if (o.kind == OutStream) {
                device.outActive = value;
                device.playback.clear();
            } else if (o.kind == InStream) {
                device.inActive = value;
                device.capture.clear();
            } else if (o.kind == Mute) {
                device.controls.mute = value;
            }
        }
    }
    if (o.kind == Volume) {
        const AudioObjectPropertyAddress controls[] = {
            {kAudioLevelControlPropertyScalarValue, global, 0},
            {kAudioLevelControlPropertyDecibelValue, global, 0},
        };
        if (auto callbacks = host.load())
            callbacks->PropertiesChanged(callbacks, id, 2, controls);
    } else {
        notify(id, *a);
    }
    return 0;
}

constexpr AudioObjectPropertyAddress running{kAudioDevicePropertyDeviceIsRunning, global, 0};
OSStatus start(AudioServerPlugInDriverRef driver, AudioObjectID id, UInt32) {
    Object o{};
    if (!driverOK(driver) || !isDevice(id, o))
        return badObject;
    if (!host.load())
        return illegal;
    auto &d = devices[o.index];
    {
        std::lock_guard lifecycle(d.lifecycle);
        std::lock_guard guard(d.lock);
        if (d.users == UINT32_MAX)
            return illegal;
        if (++d.users != 1)
            return 0;
        d.playback.clear();
        d.capture.clear();
        d.origin = ticks();
        d.tickRate = ticksPerSecond();
        ++d.seed;
        try {
            d.worker = std::thread(&Device::work, &d, info(o.index).format);
        } catch (...) {
            d.users = 0;
            return kAudioHardwareUnspecifiedError;
        }
    }
    notify(id, running);
    return 0;
}

OSStatus stop(AudioServerPlugInDriverRef driver, AudioObjectID id, UInt32) {
    Object o{};
    if (!driverOK(driver) || !isDevice(id, o))
        return badObject;
    auto &d = devices[o.index];
    {
        std::lock_guard lifecycle(d.lifecycle);
        {
            std::lock_guard guard(d.lock);
            if (!d.users)
                return stopped;
            if (--d.users)
                return 0;
        }
        d.changed.notify_all();
        d.worker.join();
    }
    notify(id, running);
    return 0;
}

OSStatus timestamp(AudioServerPlugInDriverRef driver, AudioObjectID id, UInt32, Float64 *sample,
                   UInt64 *clock, UInt64 *seed) {
    Object o{};
    if (!driverOK(driver) || !isDevice(id, o))
        return badObject;
    if (!sample || !clock || !seed)
        return illegal;
    auto &d = devices[o.index];
    std::unique_lock guard(d.lock, std::try_to_lock);
    if (!guard.owns_lock() || !d.users)
        return stopped;
    const Float64 tickPeriod = d.tickRate * period / info(o.index).format.rate;
    auto periods = static_cast<UInt64>((ticks() - d.origin) / tickPeriod);
    *sample = Float64(periods) * period;
    *clock = d.origin + static_cast<UInt64>(periods * tickPeriod);
    *seed = d.seed;
    return 0;
}

bool inputOp(UInt32 op) {
    return op == kAudioServerPlugInIOOperationReadInput || op == kAudioServerPlugInIOOperationConvertInput;
}
bool outputOp(UInt32 op) {
    return op == kAudioServerPlugInIOOperationWriteMix || op == kAudioServerPlugInIOOperationConvertMix;
}
bool convertOp(UInt32 op) {
    return op == kAudioServerPlugInIOOperationConvertMix || op == kAudioServerPlugInIOOperationConvertInput;
}
OSStatus will(AudioServerPlugInDriverRef driver, AudioObjectID id, UInt32, UInt32 op, Boolean *run, Boolean *inPlace) {
    Object o{};
    if (!driverOK(driver) || !isDevice(id, o))
        return badObject;
    if (!run || !inPlace)
        return illegal;
    *run = outputOp(op) || (inputOp(op) && info(o.index).format.input);
    *inPlace = !convertOp(op);
    return 0;
}
OSStatus cycle(AudioServerPlugInDriverRef driver, AudioObjectID id, UInt32, UInt32 op, UInt32 frames,
               const AudioServerPlugInIOCycleInfo *) {
    Object o{};
    if (!driverOK(driver) || !isDevice(id, o))
        return badObject;
    if ((!outputOp(op) && !inputOp(op)) || frames > maxCallbackFrames)
        return illegal;
    return devices[o.index].users ? 0 : stopped;
}

template <typename PCM> void convert(bool in, unsigned bits, unsigned samples, void *primary, void *secondary) {
    const int32_t scale = 1 << (bits - 1);
    if (in) {
        auto pcm = static_cast<const PCM *>(primary);
        auto canonical = static_cast<Float32 *>(secondary);
        for (unsigned i = 0; i < samples; ++i)
            canonical[i] = Float32(std::clamp<int32_t>(pcm[i], -scale, scale - 1)) / scale;
    } else {
        auto canonical = static_cast<const Float32 *>(primary);
        auto pcm = static_cast<PCM *>(secondary);
        for (unsigned i = 0; i < samples; ++i) {
            const auto value = canonical[i];
            pcm[i] = !std::isfinite(value) ? 0 :
                     value <= -1 ? -scale : value >= 1 ? scale - 1 : static_cast<int32_t>(value * scale);
        }
    }
}

OSStatus io(AudioServerPlugInDriverRef driver, AudioObjectID id, AudioObjectID stream, UInt32, UInt32 op,
            UInt32 frames, const AudioServerPlugInIOCycleInfo *, void *buffer, void *secondary) {
    Object o{};
    if (!driverOK(driver) || !isDevice(id, o))
        return badObject;
    const auto f = info(o.index).format;
    const bool in = inputOp(op);
    if ((!in && !outputOp(op)) || stream != o.base + (in ? InStream : OutStream) || (in && !f.input))
        return badObject;
    auto &d = devices[o.index];
    if (!d.users)
        return stopped;
    if (!frames)
        return 0;
    if (!buffer || frames > maxCallbackFrames)
        return illegal;
    const unsigned samples = frames * (in ? f.input : f.output);
    if (convertOp(op)) {
        if (!secondary || secondary == buffer)
            return illegal;
        if (f.bits == 24)
            convert<int32_t>(in, f.bits, samples, buffer, secondary);
        else
            convert<int16_t>(in, f.bits, samples, buffer, secondary);
        return 0;
    }
    const size_t bytes = samples * f.sampleBytes();
    std::unique_lock guard(d.lock, std::try_to_lock);
    const bool linked = guard.owns_lock() && d.users && d.hasLink;
    if (in) {
        size_t received = 0;
        if (linked && d.inActive) {
            received = d.capture.copy(buffer, bytes);
            d.capture.pop(received);
        }
        std::memset(static_cast<uint8_t *>(buffer) + received, 0, bytes - received);
    } else if (linked && d.outActive) {
        d.playback.push(buffer, bytes);
    }
    return 0;
}

AudioServerPlugInDriverInterface interface{
    nullptr, query, addRef, release, initialize, create, destroy, client, client, config, config,
    has, settable, size, get, set, start, stop, timestamp, will, cycle, io, cycle
};
AudioServerPlugInDriverInterface *interfacePtr = &interface;
AudioServerPlugInDriverRef driverRef() { return &interfacePtr; }

void *factory(CFUUIDRef type) {
    if (!type)
        return nullptr;
    const auto uuid = CFUUIDGetUUIDBytes(type);
    if (!equalUUID(uuid, kAudioServerPlugInTypeUUID))
        return nullptr;
    addRef(driverRef());
    return driverRef();
}
} // namespace
} // namespace dodge::hal

#ifdef DODGE_BT_AUDIO_PLUGIN
extern "C" __attribute__((visibility("default"))) void *DodgeBTAudioPlugInFactory(CFAllocatorRef, CFUUIDRef type)
#else
extern "C" __attribute__((visibility("default"))) void *DodgeAudioPlugInFactory(CFAllocatorRef, CFUUIDRef type)
#endif
{
    return dodge::hal::factory(type);
}
