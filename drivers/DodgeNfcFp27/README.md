# Dodge NFC and ultrasonic fingerprint

The freestanding arm64e archive supplies a reader-mode NCI controller, a Core NFC userspace adapter interface, and an ultrasonic fingerprint diagnostic capture pipeline. The test report covers host models of the I²C, GPIO, IRQ, and SPI connections.

## SN220T

Build the I²C adapter around GENI SE `0x00a80000` and SN220T address `0x28`. The captured board wiring in `hardware/dodge-haptics-nfc-fp.json` identifies VEN 34, IRQ 75, VBAT 174 and clock request 35. Provide the documented DWL_REQ pin if available. It is held low during normal startup and shutdown. Use `NoDownloadGpio` when the pin is unavailable. The adapter owns pinmux, clock request handling, and bounded I²C transfers.

The controller supports passive A/B/F polling, selection, ISO-DEP exchange with NCI data segmentation and credit flow control, and NDEF read/write on ISO-DEP Type 4 tags with standard two-byte NLEN. NFC-A Type 2 and NFC-F Type 3 can exchange Frame-interface commands. Their NDEF mappings and extended Type 4 files are outside this API. The reader bridge provides detection and invalidation callbacks and serializes tag operations through the platform's session worker. A native iPadOS Core NFC provider, device-specific RF initialization, and Core NFC entitlement integration require platform bindings. [NCI packet definitions](https://android.googlesource.com/platform/system/nfc/+/885fe09be81cb7a23f3b33bd5b6422662168ced6/tools/casimir/src/nci_packets.pdl). [NFC Forum Type 4 Tag specification](https://nfc-forum.org/build/specifications/type-4-tag-specification). [Core NFC](https://developer.apple.com/documentation/corenfc/).

## Ultrasonic fingerprint capture and Apple trust boundary

The platform adapter uses TLMM reset 78, IRQ 99, and `pm_humu_l9` at 3,008,000 µV with the captured 150,000 µA load vote. The FDT identifies the glue and regulator. Supply the independently verified controller address, SPI mode/speed/chip select, reset polarity, and sensor commands in the board binding and `FpProfile`. `GeniSpiLink` accepts UniXNU's `geni_spi_transfer` and a platform recovery callback. It keeps chip select through the command-to-read transition and requests engine recovery on transport failure.

A capture is raw diagnostic sensor data. The driver checks sensor identity, requires calibration and a fresh capture IRQ, bounds transfer size and wait time, and clears its scratch allocation after consumption, capture failure, or shutdown. The trusted diagnostic consumer owns the returned image and its lifetime.

Apple biometric matching and approval depend on an authenticated sensor-to-SEP channel and SEP hardware keys. Dodge's SPI capture cannot supply those credentials. `authorizeAppleBiometric` denies every Touch ID, Face ID, device unlock, BiometricKit, or Apple Pay request, including requests carrying real captured bytes or an alleged signed approval. The driver emits no authentication event or authorization token. [Apple Platform Security](https://support.apple.com/guide/security/biometric-security-sec067eb0c9e/web). [Apple Pay biometric authorization](https://support.apple.com/en-gb/guide/security/secc5227ff3c/web).
