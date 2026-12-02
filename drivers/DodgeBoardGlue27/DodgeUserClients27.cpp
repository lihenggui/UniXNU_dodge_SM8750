// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeUserClients27.h"
#include "../../userspace/DodgeAudioHal27/DodgeAudioWire27.h"
#include "../../userspace/DodgeBluetoothUserspace27/DodgeBtDaemon27.h"
#include "../../userspace/DodgeWifiUserspace27/DodgeWifi27.h"
#include "../DodgeAudio27/DodgeAdspAudioReach27.h"
#include "../DodgeWifi27/DodgeWifiMac27.h"
#include "NativeAdrenoABI.h"

namespace dodge::ipc27 {
namespace {
namespace audioWire = hal::wire;
namespace btWire = bt::user;

constexpr bool same(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static_assert(same(audioWire::service, "DodgeAudio27") && audioWire::version == 1);
static_assert(audioWire::Start == 0 && audioWire::Stop == 1 && audioWire::SetPlaybackControls == 2 &&
              audioWire::SetUsbRoute == 3 && audioWire::WriteMix == 4 && audioWire::ReadInput == 5);
static_assert(audio::sampleRate == 48000 && audio::sampleBits == 24 && audio::playbackChannels == 2 &&
              audio::captureChannels == 4 && audio::periodFrames == 240);
struct AudioStart { uint64_t version, rate, bits, playback, capture; };
struct AudioControls { uint64_t volume, mute; };
static_assert(sizeof(AudioStart) == 40 && offsetof(AudioStart, rate) == 8 &&
              offsetof(AudioStart, bits) == 16 && offsetof(AudioStart, playback) == 24 &&
              offsetof(AudioStart, capture) == 32);
static_assert(sizeof(AudioControls) == 16 && offsetof(AudioControls, mute) == 8);

static_assert(same(btWire::kernelService, "DodgeBluetooth27") && bt::ipcVersion == 1 &&
              btWire::protocolVersion == 1 && btWire::maxPcm == 1024 && bt::maxH4Frame == 16388);
static_assert(btWire::BridgeControl == 0 && btWire::HciSend == 1 && btWire::HciReceive == 2 &&
              btWire::PcmWrite == 3 && btWire::PcmRead == 4);
static_assert(sizeof(bt::ControlRequest) == 24 && offsetof(bt::ControlRequest, operation) == 2 &&
              offsetof(bt::ControlRequest, size) == 4 && offsetof(bt::ControlRequest, session) == 8 &&
              offsetof(bt::ControlRequest, audio) == 12);
static_assert(sizeof(bt::ControlReply) == 20 && offsetof(bt::ControlReply, size) == 4 &&
              offsetof(bt::ControlReply, state) == 8 && offsetof(bt::ControlReply, session) == 12 &&
              offsetof(bt::ControlReply, capacityFrames) == 16);
static_assert(sizeof(bt::AudioMetadata) == 12 && offsetof(bt::AudioMetadata, framesPerPacket) == 4 &&
              offsetof(bt::AudioMetadata, profile) == 6 && offsetof(bt::AudioMetadata, codec) == 7 &&
              offsetof(bt::AudioMetadata, channels) == 8 && offsetof(bt::AudioMetadata, bitsPerSample) == 9 &&
              offsetof(bt::AudioMetadata, reserved) == 10);
static_assert(sizeof(btWire::Command) == 32 && offsetof(btWire::Command, audio) == 12 &&
              offsetof(btWire::Command, address) == 24 && sizeof(btWire::Peer) == 16 &&
              sizeof(btWire::Reply) == 56 && offsetof(btWire::Reply, ready) == 24 &&
              offsetof(btWire::Reply, peer) == 28 && offsetof(btWire::Reply, audio) == 44);

static_assert(same(NW_CONTROL_NAME, "org.unixnu.wifi.control") && NW_CONTROL_GET_SESSION == 1 &&
              NW_CONTROL_MAGIC == 0x3143574e && NW_CONTROL_VERSION == 1 && NW_CONTROL_MAX_MESSAGE == 65536 &&
              NW_CONTROL_REQUEST == 1 && NW_CONTROL_REPLY == 2 && NW_CONTROL_NOT_READY == 3);
static_assert(sizeof(nw_control_header) == 40 && NW_CONTROL_HEADER_SIZE == MaxReply &&
              offsetof(nw_control_header, version) == 4 && offsetof(nw_control_header, kind) == 6 &&
              offsetof(nw_control_header, operation) == 8 && offsetof(nw_control_header, reserved) == 10 &&
              offsetof(nw_control_header, sequence) == 12 && offsetof(nw_control_header, length) == 16 &&
              offsetof(nw_control_header, status) == 20 && offsetof(nw_control_header, session) == 24 &&
              offsetof(nw_control_header, generation) == 32);

static_assert(NativeAdrenoMethodSubmitManifest == 19 && NativeAdrenoMethodGetSurfaceGen == 20);
static_assert(NativeAdrenoMethodQuery == 1 && NativeAdrenoMethodGetDeviceInfo == 15 &&
              sizeof(NativeAdrenoAbiParams) == 24 && sizeof(NativeAdrenoAbiDeviceInfo) == 64);
static_assert(sizeof(NativeAdrenoAbiSubmitAccessLegacy) == 16 &&
              offsetof(NativeAdrenoAbiSubmitAccessLegacy, offset_pages) == 8 &&
              offsetof(NativeAdrenoAbiSubmitAccessLegacy, pages_and_flags) == 12);
static_assert(sizeof(NativeAdrenoAbiSubmitAccess) == 24 && offsetof(NativeAdrenoAbiSubmitAccess, offset_pages) == 8 &&
              offsetof(NativeAdrenoAbiSubmitAccess, pages_and_flags) == 12 &&
              offsetof(NativeAdrenoAbiSubmitAccess, cpu_tag) == 16);
static_assert(sizeof(NativeAdrenoAbiSubmitManifest) == 4080 && sizeof(NativeAdrenoAbiSubmit) == 3104 &&
              offsetof(NativeAdrenoAbiSubmitManifest, manifest_flags) == 3104 &&
              offsetof(NativeAdrenoAbiSubmitManifest, access_count) == 3108 &&
              offsetof(NativeAdrenoAbiSubmitManifest, manifest_seq) == 3112 &&
              offsetof(NativeAdrenoAbiSubmitManifest, accesses) == 3120);
static_assert(60 * sizeof(NativeAdrenoAbiSubmitAccessLegacy) == 40 * sizeof(NativeAdrenoAbiSubmitAccess));
static_assert(sizeof(NativeAdrenoAbiSubmitReply) == 8 && offsetof(NativeAdrenoAbiSubmitReply, fence) == 0 &&
              sizeof(NativeAdrenoAbiSurfaceGenQuery) == 8 && offsetof(NativeAdrenoAbiSurfaceGenQuery, handle) == 0 &&
              sizeof(NativeAdrenoAbiSurfaceGenReply) == 8 && offsetof(NativeAdrenoAbiSurfaceGenReply, gen) == 0);

constexpr size_t PlaybackFrame = audio::playbackChannels * sizeof(int32_t);
constexpr size_t CaptureFrame = audio::captureChannels * sizeof(int32_t);

bool exact(const Request &request, uint32_t scalars, size_t input = 0, size_t output = 0,
           uint32_t scalarOutput = 0) {
    return request.scalarCount == scalars && request.inputBytes == input &&
           request.outputCapacity == output && request.scalarCapacity == scalarOutput;
}

bool period(size_t bytes, size_t stride) {
    return bytes && bytes <= audio::periodFrames * stride && bytes % stride == 0;
}

Status audioDispatch(uint32_t selector, const Request &request) {
    const auto *s = request.scalars;
    bool valid;
    switch (selector) {
    case audioWire::Start:
        valid = exact(request, 5) && s[0] == audioWire::version && s[1] == audio::sampleRate &&
                s[2] == audio::sampleBits && s[3] == audio::playbackChannels && s[4] == audio::captureChannels;
        break;
    case audioWire::Stop: valid = exact(request, 0); break;
    case audioWire::SetPlaybackControls: valid = exact(request, 2) && s[0] <= 65536 && s[1] <= 1; break;
    case audioWire::SetUsbRoute: valid = exact(request, 1) && s[0] <= 1; break;
    case audioWire::WriteMix:
        valid = exact(request, 0, request.inputBytes) && period(request.inputBytes, PlaybackFrame);
        break;
    case audioWire::ReadInput:
        valid = exact(request, 0, 0, request.outputCapacity) && period(request.outputCapacity, CaptureFrame);
        break;
    default: return Status::Unsupported;
    }
    return valid ? Status::NotReady : Status::BadArgument;
}

bool pcmSession(const Request &request) {
    const auto *s = request.scalars;
    return s[0] && s[0] <= UINT32_MAX &&
           (s[1] == unsigned(bt::AudioDirection::Playback) || s[1] == unsigned(bt::AudioDirection::Capture));
}

Status bluetoothDispatch(uint32_t selector, const Request &request, Reply &out) {
    switch (selector) {
    case btWire::BridgeControl: {
        if (!exact(request, 0, sizeof(bt::ControlRequest), sizeof(bt::ControlReply), 1)) return Status::BadArgument;
        bt::ControlRequest control;
        __builtin_memcpy(&control, request.input, sizeof(control));
        if (control.version != bt::ipcVersion || control.size != sizeof(control) || control.audio.reserved)
            return Status::BadArgument;
        if (control.operation == bt::Operation::OpenAudio || control.operation == bt::Operation::CloseAudio)
            return Status::NotReady;
        if (control.operation != bt::Operation::Query || control.session) return Status::BadArgument;
        // This is the same unavailable status record as UserspaceBridge's cold Query.
        const bt::ControlReply status{bt::ipcVersion, 0, sizeof(status), bt::BridgeState::Unavailable, 0, 0};
        __builtin_memcpy(out.bytes, &status, sizeof(status));
        out.size = sizeof(status);
        out.scalarCount = 1;
        return Status::Ok;
    }
    case btWire::HciSend:
        if (exact(request, 0, request.inputBytes) && request.inputBytes >= 3 && request.inputBytes <= bt::maxH4Frame)
            return Status::NotReady;
        break;
    case btWire::HciReceive:
        if (exact(request, 0, 0, request.outputCapacity) &&
            request.outputCapacity >= 3 && request.outputCapacity <= bt::maxH4Frame)
            return Status::NotReady;
        break;
    case btWire::PcmWrite:
        if (exact(request, 2, request.inputBytes) && pcmSession(request) &&
            request.inputBytes && request.inputBytes <= btWire::maxPcm && request.inputBytes % 2 == 0)
            return Status::NotReady;
        break;
    case btWire::PcmRead:
        if (exact(request, 2, 0, request.outputCapacity) && pcmSession(request) &&
            request.outputCapacity && request.outputCapacity <= btWire::maxPcm && request.outputCapacity % 2 == 0)
            return Status::NotReady;
        break;
    default: return Status::Unsupported;
    }
    return Status::BadArgument;
}

Status gpuDispatch(uint32_t selector, const Request &request) {
    if (selector == NativeAdrenoMethodQuery || selector == NativeAdrenoMethodGetDeviceInfo) {
        const size_t size = selector == NativeAdrenoMethodQuery ? sizeof(NativeAdrenoAbiParams)
                                                              : sizeof(NativeAdrenoAbiDeviceInfo);
        return exact(request, 0, 0, size) ? Status::NotReady : Status::BadArgument;
    }
    if (selector == NativeAdrenoMethodGetSurfaceGen)
        return exact(request, 0, sizeof(NativeAdrenoAbiSurfaceGenQuery), sizeof(NativeAdrenoAbiSurfaceGenReply))
            ? Status::NotReady : Status::BadArgument;
    if (selector != NativeAdrenoMethodSubmitManifest) return Status::Unsupported;
    if (!exact(request, 0, sizeof(NativeAdrenoAbiSubmitManifest), sizeof(NativeAdrenoAbiSubmitReply)))
        return Status::BadArgument;
    uint32_t flags, count;
    const auto *bytes = static_cast<const uint8_t *>(request.input);
    __builtin_memcpy(&flags, bytes + offsetof(NativeAdrenoAbiSubmitManifest, manifest_flags), sizeof(flags));
    __builtin_memcpy(&count, bytes + offsetof(NativeAdrenoAbiSubmitManifest, access_count), sizeof(count));
    const unsigned capacity = flags & NativeAdrenoManifestFlagHasCpuTags ? 40 : 60;
    return (flags & ~NativeAdrenoManifestFlagKnownMask) || count > capacity ? Status::BadArgument : Status::NotReady;
}
} // namespace

Status openStatus(Service service, uint32_t type, bool administrator) {
    if (service == Service::Security) return Status::Unsupported;
    if (service == Service::NfcFp) return Status::NotPrivileged;
    if (type || service >= Service::Count) return Status::Unsupported;
    if ((service == Service::Wifi || service == Service::Bluetooth) && !administrator)
        return Status::NotPrivileged;
    return Status::Ok;
}

Status wifiExchange(const void *input, size_t bytes, size_t capacity, uint64_t session, Reply &reply) {
    reply = {};
    nw_control_view view{};
    if (!input || bytes < NW_CONTROL_HEADER_SIZE || bytes > NW_CONTROL_MAX_MESSAGE ||
        capacity < NW_CONTROL_HEADER_SIZE || capacity > NW_CONTROL_MAX_MESSAGE ||
        nw_control_decode(input, bytes, &view) || view.header.kind != NW_CONTROL_REQUEST ||
        view.header.status != NW_CONTROL_OK || !view.header.sequence || view.header.session != session)
        return Status::BadArgument;
    nw_control_builder builder{};
    if (nw_control_begin(&builder, reply.bytes, sizeof(reply.bytes), NW_CONTROL_REPLY, view.header.operation,
                         view.header.sequence, session, 0, NW_CONTROL_NOT_READY))
        return Status::BadArgument;
    reply.size = builder.length;
    return Status::Ok;
}

bool Connection::start() { return !__atomic_exchange_n(&open_, true, __ATOMIC_ACQ_REL); }
bool Connection::close() { return __atomic_exchange_n(&open_, false, __ATOMIC_ACQ_REL); }

Status Connection::dispatch(Service service, uint32_t selector, const Request &request, Reply &reply) const {
    reply = {};
    if (!__atomic_load_n(&open_, __ATOMIC_ACQUIRE)) return Status::NotOpen;
    if (service == Service::Security || service == Service::NfcFp) return openStatus(service, 0, false);
    if ((request.scalarCount && !request.scalars) || (request.inputBytes && !request.input))
        return Status::BadArgument;
    switch (service) {
    case Service::Audio: return audioDispatch(selector, request);
    case Service::Bluetooth: return bluetoothDispatch(selector, request, reply);
    case Service::Gpu: return gpuDispatch(selector, request);
    case Service::Wifi:
        if (selector != WifiExchange) return Status::Unsupported;
        if (request.scalarCount || request.scalarCapacity) return Status::BadArgument;
        return wifiExchange(request.input, request.inputBytes, request.outputCapacity, 0, reply);
    default: return Status::Unsupported;
    }
}

} // namespace dodge::ipc27

#ifdef KERNEL
#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOUserClient.h>
#include <pexpert/pexpert.h>
#include <sys/errno.h>
#include <sys/kern_control.h>
#include <sys/kpi_mbuf.h>

using namespace dodge::ipc27;

namespace {
IOReturn ioReturn(Status status) {
    switch (status) {
    case Status::Ok: return kIOReturnSuccess;
    case Status::Unsupported: return kIOReturnUnsupported;
    case Status::NotReady: return kIOReturnNotReady;
    case Status::NotPrivileged: return kIOReturnNotPrivileged;
    case Status::NotOpen: return kIOReturnNotOpen;
    case Status::BadArgument: return kIOReturnBadArgument;
    }
    return kIOReturnError;
}
}

class DodgeUserClient27 : public IOUserClient {
    OSDeclareAbstractStructors(DodgeUserClient27)
public:
    bool start(IOService *provider) override {
        return IOUserClient::start(provider) && connection_.start();
    }
    void stop(IOService *provider) override {
        connection_.close();
        IOUserClient::stop(provider);
    }
    IOReturn clientClose() override {
        if (connection_.close()) terminate();
        return kIOReturnSuccess;
    }
    IOService *getService() override { return getProvider(); }
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args, IOExternalMethodDispatch *,
                            OSObject *, void *) override;
    virtual Service endpoint() const = 0;
private:
    Connection connection_;
};

OSDefineMetaClassAndAbstractStructors(DodgeUserClient27, IOUserClient)

IOReturn DodgeUserClient27::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                                         IOExternalMethodDispatch *, OSObject *, void *) {
    if (!args) return kIOReturnBadArgument;
    auto *in = args->structureInputDescriptor;
    auto *out = args->structureOutputDescriptor;
    const size_t inBytes = in ? in->getLength() : args->structureInputSize;
    const size_t outBytes = out ? args->structureOutputDescriptorSize : args->structureOutputSize;
    const bool mixedBuffers = (in && args->structureInputSize) || (out && args->structureOutputSize);
    const auto scalarCapacity = args->scalarOutputCount;
    args->structureOutputSize = 0;
    args->structureOutputDescriptorSize = 0;
    args->scalarOutputCount = 0;
    if (isInactive()) return kIOReturnNotOpen;
    if (args->version != kIOExternalMethodArgumentsCurrentVersion ||
        args->asyncWakePort || args->asyncReference || args->asyncReferenceCount ||
        args->structureVariableOutputData || mixedBuffers || (out && outBytes > out->getLength()) ||
        (outBytes && !out && !args->structureOutput) || (scalarCapacity && !args->scalarOutput) ||
        inBytes > NW_CONTROL_MAX_MESSAGE || outBytes > NW_CONTROL_MAX_MESSAGE)
        return kIOReturnBadArgument;

    const void *input = args->structureInput;
    void *copy = nullptr;
    if (in && inBytes) {
        copy = IOMallocData(inBytes);
        if (!copy) return kIOReturnNoMemory;
        const auto prepared = in->prepare(kIODirectionOut);
        bool copied = false;
        if (prepared == kIOReturnSuccess) {
            copied = in->readBytes(0, copy, inBytes) == inBytes;
            in->complete(kIODirectionOut);
        }
        if (!copied) {
            nw_control_clear(copy, inBytes);
            IOFreeData(copy, inBytes);
            return kIOReturnVMError;
        }
        input = copy;
    }
    Reply reply;
    const auto result = connection_.dispatch(endpoint(), selector,
        {args->scalarInput, args->scalarInputCount, input, inBytes, scalarCapacity, outBytes}, reply);
    if (copy) {
        nw_control_clear(copy, inBytes);
        IOFreeData(copy, inBytes);
    }
    if (result != Status::Ok) return ioReturn(result);
    if (reply.size) {
        if (out) {
            if (out->prepare(kIODirectionIn) != kIOReturnSuccess) return kIOReturnVMError;
            const auto written = out->writeBytes(0, reply.bytes, reply.size);
            out->complete(kIODirectionIn);
            if (written != reply.size) return kIOReturnVMError;
            args->structureOutputDescriptorSize = static_cast<uint32_t>(reply.size);
        } else {
            __builtin_memcpy(args->structureOutput, reply.bytes, reply.size);
            args->structureOutputSize = static_cast<uint32_t>(reply.size);
        }
    }
    if (reply.scalarCount) {
        *args->scalarOutput = reply.scalar;
        args->scalarOutputCount = reply.scalarCount;
    }
    return kIOReturnSuccess;
}

class DodgeIpcService27 : public IOService {
    OSDeclareAbstractStructors(DodgeIpcService27)
public:
    IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, IOUserClient **) override;
    IOReturn newUserClient(task_t task, void *security, UInt32 type, IOUserClient **out) override {
        return newUserClient(task, security, type, nullptr, out);
    }
    virtual Service endpoint() const = 0;
    virtual DodgeUserClient27 *makeClient() const { return nullptr; }
};
OSDefineMetaClassAndAbstractStructors(DodgeIpcService27, IOService)

IOReturn DodgeIpcService27::newUserClient(task_t task, void *security, UInt32 type, OSDictionary *properties,
                                         IOUserClient **out) {
    if (!out) return kIOReturnBadArgument;
    *out = nullptr;
    const Service service = endpoint();
    const bool restricted = service == Service::Wifi || service == Service::Bluetooth;
    const bool admin = restricted && task && IOUserClient::clientHasPrivilege(task, kIOClientPrivilegeAdministrator)
                                              == kIOReturnSuccess;
    const auto permission = openStatus(service, type, admin);
    if (permission != Status::Ok) return ioReturn(permission);
    if (!task) return kIOReturnBadArgument;
    if (isInactive()) return kIOReturnNotReady;
    auto *client = makeClient();
    if (!client) return kIOReturnNoMemory;
    if (!client->initWithTask(task, security, type, properties) ||
        !client->setProperty(kIOUserClientDefaultLockingKey, true) ||
        !client->setProperty(kIOUserClientDefaultLockingSetPropertiesKey, true) ||
        !client->setProperty(kIOUserClientDefaultLockingSingleThreadExternalMethodKey, true) ||
        !client->attach(this)) {
        client->release();
        return kIOReturnNoResources;
    }
    if (!client->start(this)) {
        client->detach(this);
        client->release();
        return kIOReturnNotReady;
    }
    *out = client;
    return kIOReturnSuccess;
}

// Each provider and client has an XNU metaclass. The compatibility subclasses
// preserve the shipped IOServiceMatching names used by Audio, Bluetooth and
// Turnip's direct connection.
#define DODGE_ENDPOINT(Name) \
class Dodge##Name##UserClient27 final : public DodgeUserClient27 { \
    OSDeclareDefaultStructors(Dodge##Name##UserClient27) \
    Service endpoint() const override { return Service::Name; } \
}; \
OSDefineMetaClassAndStructors(Dodge##Name##UserClient27, DodgeUserClient27) \
class Dodge##Name##Service27 : public DodgeIpcService27 { \
    OSDeclareDefaultStructors(Dodge##Name##Service27) \
    Service endpoint() const override { return Service::Name; } \
    DodgeUserClient27 *makeClient() const override { return new Dodge##Name##UserClient27; } \
}; \
OSDefineMetaClassAndStructors(Dodge##Name##Service27, DodgeIpcService27)

#define DODGE_SERVICE(Class, Parent) \
class Class final : public Parent { OSDeclareDefaultStructors(Class) }; \
OSDefineMetaClassAndStructors(Class, Parent)

#define DODGE_DENY_SERVICE(Name) \
class Dodge##Name##Service27 final : public DodgeIpcService27 { \
    OSDeclareDefaultStructors(Dodge##Name##Service27) \
    Service endpoint() const override { return Service::Name; } \
}; \
OSDefineMetaClassAndStructors(Dodge##Name##Service27, DodgeIpcService27)

DODGE_ENDPOINT(Audio)
DODGE_ENDPOINT(Wifi)
DODGE_ENDPOINT(Bluetooth)
DODGE_ENDPOINT(Gpu)
DODGE_SERVICE(DodgeAudio27, DodgeAudioService27)
DODGE_SERVICE(DodgeBluetooth27, DodgeBluetoothService27)
DODGE_SERVICE(NativeAdrenoGpuPublished, DodgeGpuService27)
DODGE_DENY_SERVICE(Security)
DODGE_DENY_SERVICE(NfcFp)

#undef DODGE_ENDPOINT
#undef DODGE_SERVICE
#undef DODGE_DENY_SERVICE

namespace {
template <typename T>
bool publish(IOService *root, const char *matchingName) {
    auto *service = new T;
    if (!service) return false;
    bool verified = false;
    if (service->init() && service->attach(root)) {
        if (service->start(root)) {
            service->registerService(kIOServiceSynchronous);
            const auto matching = IOService::serviceMatching(matchingName);
            const auto registered = matching ? IOService::copyMatchingService(matching) : nullptr;
            verified = registered == service && service->inPlane(gIOServicePlane);
            if (registered) registered->release();
            if (matching) matching->release();
            if (!verified) service->terminate();
        } else {
            service->detach(root);
        }
    }
    service->release();
    return verified;
}

kern_ctl_ref wifiControl;
uint64_t wifiSession;

errno_t wifiConnect(kern_ctl_ref, sockaddr_ctl *, void **state) {
    auto *session = static_cast<uint64_t *>(IOMallocData(sizeof(uint64_t)));
    if (!session) return ENOMEM;
    do { *session = __atomic_add_fetch(&wifiSession, 1, __ATOMIC_RELAXED); } while (!*session);
    *state = session;
    return 0;
}
errno_t wifiDisconnect(kern_ctl_ref, uint32_t, void *state) {
    if (state) IOFreeData(state, sizeof(uint64_t));
    return 0;
}
errno_t wifiGet(kern_ctl_ref, uint32_t, void *state, int name, void *out, size_t *size) {
    if (name != NW_CONTROL_GET_SESSION) return ENOPROTOOPT;
    if (!state || !size) return EINVAL;
    if (!out) { *size = sizeof(uint64_t); return 0; }
    if (*size < sizeof(uint64_t)) return EMSGSIZE;
    __builtin_memcpy(out, state, sizeof(uint64_t));
    *size = sizeof(uint64_t);
    return 0;
}
errno_t wifiSend(kern_ctl_ref control, uint32_t unit, void *state, mbuf_t packet, int) {
    const size_t size = mbuf_pkthdr_len(packet);
    if (!state || size < NW_CONTROL_HEADER_SIZE || size > NW_CONTROL_MAX_MESSAGE) {
        mbuf_freem(packet);
        return EINVAL;
    }
    auto *input = IOMallocData(size);
    if (!input) { mbuf_freem(packet); return ENOMEM; }
    const int error = mbuf_copydata(packet, 0, size, input);
    mbuf_freem(packet);
    Reply reply;
    const auto result = error ? Status::BadArgument
                              : wifiExchange(input, size, MaxReply, *static_cast<const uint64_t *>(state), reply);
    nw_control_clear(input, size);
    IOFreeData(input, size);
    return result == Status::Ok ? ctl_enqueuedata(control, unit, reply.bytes, reply.size, CTL_DATA_EOR) : EINVAL;
}
} // namespace

extern "C" uint32_t dodge_user_clients27_register() {
    auto *root = IOService::getServiceRoot();
    if (!root) return 0;
    uint32_t mask = 0;
    if (publish<DodgeAudio27>(root, dodge::hal::wire::service)) mask |= 1u << unsigned(Service::Audio);
    if (publish<DodgeWifiService27>(root, "DodgeWifiService27")) mask |= 1u << unsigned(Service::Wifi);
    if (publish<DodgeBluetooth27>(root, dodge::bt::user::kernelService)) mask |= 1u << unsigned(Service::Bluetooth);
    if (publish<NativeAdrenoGpuPublished>(root, "NativeAdrenoGpuPublished")) mask |= 1u << unsigned(Service::Gpu);
    if (publish<DodgeSecurityService27>(root, "DodgeSecurityService27")) mask |= 1u << unsigned(Service::Security);
    if (publish<DodgeNfcFpService27>(root, "DodgeNfcFpService27")) mask |= 1u << unsigned(Service::NfcFp);
    return mask;
}

extern "C" {
__attribute__((used)) int dodge_wifi_control27_result = -1;

void dodge_wifi_control27_init(void) {
    uint32_t enabled = 1;
    PE_parse_boot_argn("dodge-drivers", &enabled, sizeof(enabled));
    if (!enabled || wifiControl) return;
    kern_ctl_reg registration{};
    __builtin_memcpy(registration.ctl_name, NW_CONTROL_NAME, sizeof(NW_CONTROL_NAME));
    registration.ctl_flags = CTL_FLAG_PRIVILEGED;
    registration.ctl_sendsize = NW_CONTROL_MAX_MESSAGE;
    registration.ctl_recvsize = NW_CONTROL_MAX_MESSAGE;
    registration.ctl_connect = wifiConnect;
    registration.ctl_disconnect = wifiDisconnect;
    registration.ctl_send = wifiSend;
    registration.ctl_getopt = wifiGet;
    dodge_wifi_control27_result = ctl_register(&registration, &wifiControl);
}

__attribute__((noinline)) void dodge_wifi_control27_checkpoint(void) {
    __asm__ volatile("" ::: "memory");
}
}
#endif
