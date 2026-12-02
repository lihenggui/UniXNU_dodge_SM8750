// SPDX-License-Identifier: BSD-2-Clause-Patent
#include "DodgeBoardRegistry27.h"

#include "../DodgeAudio27/DodgeSoundWireAwinic27.h"
#include "../DodgeBaseband27/DodgeQmiCellular27.h"
#include "../DodgeBluetooth27/DodgeBtBoard27.h"
#include "../DodgeCamera27/DodgeCamssCci27.h"
#include "../DodgeDisplay27/DodgeDpuScanout.h"
#include "../DodgeGpu27/DodgeA830Board27.h"
#include "../DodgeHapticsIr27/DodgeButtonsSlider27.h"
#include "../DodgeInput27/DodgeS3910Geni27.h"
#include "../DodgeNfcFp27/DodgeSn220Nfc27.h"
#include "../DodgePower/DodgePmgrSecurity.h"
#include "../DodgeSecurity27/DodgeTrng27.h"
#include "../DodgeSensors27/DodgeCoreMotionHid27.h"
#include "../DodgeSm8750Platform/Sm8750TlmmSpmi.h"
#include "../DodgeUfs/DodgeUfsController.h"
#include "../DodgeUsb27/DodgeUsbPhy27.h"
#include "../DodgeVideo27/DodgeIrisHfi27.h"
#include "../DodgeWifi27/DodgeWifiBoard27.h"

namespace dodge::board27 {

// These calls exercise the archives' transport-absent behavior with no
// callbacks, DMA, or simulated identity. Each case owns only its cold state.
__attribute__((noinline)) bool checkAbsent(Subsystem id) {
    switch (id) {
    case Subsystem::Sm8750Platform: {
        sm8750::Tlmm pins({});
        bool level = false;
        return pins.read(0, level) == sm8750::Status::invalid && !level;
    }
    case Subsystem::Ufs: {
        ufs::Controller controller({});
        return controller.start() == ufs::Status::Invalid;
    }
    case Subsystem::Power: {
        power::DodgePmgrSecurity domain({}, nullptr, 0, false, {});
        power::SecurityState state = power::SecurityState::Asserted;
        return domain.query(power::SecurityQuery::SecureBoot, state) == power::Result::Unsupported &&
               state == power::SecurityState::Unknown;
    }
    case Subsystem::Security27: {
        security27::DodgeTrng27 trng({});
        security27::DodgeTrng27::Session session;
        return trng.open(0, 0, session) == security27::TrngResult::Invalid;
    }
    case Subsystem::Display27: {
        dodge_display27::DodgeDpuScanout scanout({}, {}, {});
        return !scanout.start();
    }
    case Subsystem::Gpu27: {
        DodgeGpu27::DodgeA830Board27 gpu;
        return gpu.start({}, nullptr) == DodgeGpu27::Result::Invalid && !gpu.ready();
    }
    case Subsystem::Video27: {
        iris27::Ring ring;
        uint32_t packet = 0, bytes = 1;
        return ring.get(&packet, 1, bytes) == iris27::Result::Invalid && bytes == 0;
    }
    case Subsystem::Input27: {
        input27::SharedQup1 qup({});
        input27::S3910Geni geni(qup, {});
        return geni.start() == -22;
    }
    case Subsystem::HapticsIr27: {
        hapticsir27::Buttons buttons;
        hapticsir27::ButtonUpdate update{};
        return buttons.poll({}, 0, update) == -22;
    }
    case Subsystem::Usb27: {
        usb27::Phy phy;
        return phy.start(nullptr) == usb27::Result::Unavailable && !phy.started();
    }
    case Subsystem::Wifi27: {
        wifi27::Board wifi;
        return wifi.start(nullptr) == wifi27::Result::Unavailable;
    }
    case Subsystem::Bluetooth27: {
        bt::SharedRails rails({});
        bt::Board bluetooth(rails, {});
        return bluetooth.start() == bt::Status::Unavailable;
    }
    case Subsystem::Baseband27:
        return modem::probeEsim(modem::Variant::Global, {}) == modem::EsimEvidence::NoGpio;
    case Subsystem::Audio27: {
        audio::DodgeSoundWireAwinic27 soundwire({}, 0);
        return !soundwire.start();
    }
    case Subsystem::Sensors27: {
        sensors::DodgeCoreMotionHid27 bridge(sensors::SensorMode::QemuIdle, {});
        return bridge.tick(0) == 0 && bridge.drain() == 0;
    }
    case Subsystem::Camera27: {
        camera27::CciMaster camera({});
        return camera.initialize() == camera27::Result::Unavailable;
    }
    case Subsystem::NfcFp27: {
        nfcfp27::Sn220Nfc nfc({});
        return nfc.powerOn() == nfcfp27::Result::Unavailable;
    }
    case Subsystem::Count:
        return false;
    }
    return false;
}

} // namespace dodge::board27
