# Dodge camera and PM8550 flash

The archive provides four sensor power sequences, an SM8750 CCI MMIO controller, CAMSS route ownership, PM8550 flash controls, and an IOSurface capture queue. It targets the arm64e iPadOS 27 kernel ABI. Host tests use MMIO, SPMI, and media endpoint models. An unbound platform reports camera and flash availability as false.

## Bind the camera hardware

The slot table follows `hardware/dodge-camera-flash.json`. The wide and telephoto routes have OIS links. The ultrawide has a VCM link, and the front slot uses GENI I²C at `0x00884000` with the captured address `0x20`. Set the rear sensor I²C addresses, chip IDs, reset and rail delays, and actuator and OIS encodings in the board's `SlotProfile`. The profile uses a two-byte, big-endian sensor chip ID and supports one- or two-byte register addresses. Initialize any required lens firmware and calibration as part of the board integration.

Use `CciMaster` for each mapped and clocked CCI block and bind the front route to GENI I²C. Serialize controller access. The power backend owns pinmux, reset polarity, regulator voltage and current votes, and clock setup. Path callbacks program and quiesce CSIPHY, CSID and IFE for a board-qualified sensor mode, and supply the CAMSS clocks, interconnect votes, interrupts, SMMU mappings, CSI lane settings, and sensor streaming registers. Dual-stream mode leases IFE/CSID pairs 0 and 1. Enable it when both sensor routes and the combined bandwidth are qualified. A partial teardown retains the corresponding resource until the caller retries it.

The CCI timing configuration follows `Thxsry-unixnu-elden/drivers/camera/EldenCamCci.c`. The CAMSS block layout can also be cross-checked against the [Qualcomm SM8750 CAMSS binding](https://lists.openwall.net/linux-kernel/2026/11/14/870).

## Bind a capture endpoint

Provide two to four mapped surfaces per capture session. The platform associates each descriptor with an owned IOSurface reference and an IFE DMA mapping before starting the route. Feed leases to the IFE driver using `queueIfe`, return the same token on completion, and synchronize DMA before publishing the frame. Failed DMA can be canceled once the engine has relinquished the buffer. The ring drops the oldest completed frame when full and only reuses space after a client releases its lease.

A userspace provider can use `MediaEndpoint` for availability, exposure/ISO/AE/AF controls, and synchronous delivery. For asynchronous CoreMedia sample buffers, keep the acquired lease and its IOSurface reference through client release. Aggregate RAW conversion or ISP output to NV12 belongs in the platform pipeline. The archive supplies the adapter interface. iPadOS provider registration and entitlement configuration, the native IFE/SMMU binding, and a live AVCapture session require integration. [Core Video IOSurface sharing](https://developer.apple.com/documentation/corevideo/cvpixelbuffercreatewithiosurface(_:_:_:_:)). [Core Media I/O provider model](https://developer.apple.com/documentation/coremediaio/creating-a-camera-extension-with-core-media-i-o).

## Bind the flash peripheral

Supply the board-qualified torch and flash limits, thermal monitor, monotonic clock, and color order for channels 0 and 1. The driver checks the four-channel peripheral identity at PM8550 SID 1, offset `0xee00`. It verifies current resolution, per-channel current, and strobe timer settings before enabling output. Service the controller periodically and after thermal notifications, and route LED faults to `emergencyOff` on the same serialized worker. Recovery after an emergency requires a fresh normal thermal sample. The register fields follow the [Qualcomm flash peripheral reference](https://github.com/torvalds/linux/blob/master/drivers/leds/flash/leds-qcom-flash.c).
