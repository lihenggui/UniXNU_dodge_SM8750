# OnePlus 13 iPadOS port

The active UniXNU Format 2 target on `main` pairs iPadOS 27.0.1
(`ipados-27.0.1-24A446`, `iPad17,3` restore identity) with the OnePlus 13
(`dodge`, SM8750, PJZ110 CN hardware with CPH2653 global firmware). The source
kernel uses `xnu-12377.121.6`, the `arm64e-apple-ios27.0` target and 4 KiB
translation tables.

Format 2 layers the Dodge defconfig, board device tree, and firmware
reservations over the pinned architecture, OS profile and source feeds.
XnuPrelink builds an arm64e Fileset from the source kernel and the matched
24A446 kernelcache. The unified Android v4 boot image carries the Fileset,
the iPad-based production Dodge ADT, Mu-Silicium and DarwinBoot. QEMU 9.2.2
uses AAVMF and a virtual ADT with VirtIO for storage and input. The U2 fixture
also attaches a read-only USB disk through emulated xHCI. Runtime
bindings and verification scope are tracked in [porting.toml](porting.toml).

All 33 iPadOS 27 reports through Phase 8 host and QEMU preparation pass and
record `hardware_tested: false`.

- **I1** built four signed arm64e PAC00 userspace binaries for Audio HAL, Wi-Fi
  and Bluetooth with 4 KiB signature pages, three Owner TrustCache bundles and
  two `launchd` cache manifests. All 21 host ASan/UBSan tests passed.
- **I2** checked the eight-family stock firmware manifest and fail-closed
  staging with 22 passing host tests.
- **I3** linked all 17 driver archives with XNU/IOKit board glue into one
  `kernel.native` and a 32-entry `kernel.macho` Fileset with zero prelink
  regressions. In QEMU 9.2.2 the Fileset reached `bsd_init` with PAC in the
  default 17/17 graceful-skip run and the `dodge-drivers=0` run.
- **P1** originally packaged a 26,180-byte `production.adt` with 17 Dodge
  subsystems and 24 GiB of captured RAM. Host readback matched the ADT byte for byte.
  XNU's live `SecureDT` audit in QEMU 9.2.2 verified resources for 17/17
  nodes with zero MMIO accesses. The unified `boot.img` was 32,780,288 bytes
  (31.26 MiB) and fits the 96 MiB slot.
- **P2** verified all 17 drivers and 13 IOKit classes in the Fileset with
  `llvm-nm` and recorded zero prelink regressions. All 10 host
  ASan/UBSan/LSan suites passed. QEMU registered six IOKit services and
  the Wi-Fi control socket with zero panics or synchronous faults from
  the board hook through `bsd_init`.
- **P3** packaged six signed arm64e PAC00 binaries into
  `dodge-addon27.bin`, with one sorted six-entry `owner-trust.bundle` and
  one merged two-daemon `launchd-cache.plist`. All 11 host unit tests passed,
  including the optional eight-family firmware staging fixture.
- **U1** passed 13 host tests for the four-partition external USB-C GPT
  builder. It seeds APFS Data with the six-binary add-on and six-entry
  trust bundle, supports optional staging for eight stock firmware families,
  and refuses `/dev/*` output by default.
- **U2** built `dodge-usb-boot.img` at 42,274,816 bytes (40.32 MiB) against
  a 96 MiB slot limit. The image includes eight original 24A446 USB/SCSI
  kexts, 17 Dodge drivers, 13 IOKit classes, `ArmCpu`, `ArmSmmu4K` and the
  signed Adreno 830 Metal/Turnip add-on, with zero prelink regressions.
  All three QEMU cases brought eight vCPUs online with timers and IPIs and
  zero CPU failures. The same kernel exercised both UFS guard states, and
  XNU SecureDT validated all eight CPU and 17 subsystem nodes.

QEMU observed USB attachment and an IOMobileGraphicsFamily client open and
release. USB root mounting, GPU rendering, full graphical userspace and
physical operation remain unverified. [Phase 8 checklist](docs/bring-up.md#phase-8-real-device-bring-up-checklist)

## Getting started

Set up Python 3.12, the pinned UniXNU checkouts, the XNU toolchain under
`.toolchains/xnu-linux` and the simulator under `.toolchains/qemu-9` using the
[build guide](docs/bring-up.md#host-setup). With the local checkouts prepared,
run the following from the repository root.

```sh
cp local.toml.example local.toml
./unixnu defconfig dodge_ipados27_defconfig
./unixnu status --json
./unixnu fetch
```

Builds use four jobs by default and inherit the host's resource limits.

## Phase 0–8 build and verification matrix

Run commands from the repository root. In the table, `$py` refers to
`.venv-uefi/bin/python`. The build guide covers the local inputs for the
[Fileset and firmware](docs/bring-up.md#build-and-validate-the-production-payload)
and the [patched QEMU 9.2.2 emulator](docs/bring-up.md#ipados-27-qemu-entry).

```sh
py=.venv-uefi/bin/python
"$py" sources/UniXNU/scripts/porting-record.py check --device .
"$py" sources/UniXNU/scripts/porting-record.py check --device . --base origin/main
```

| Phase | Task | Verified scope | Build or test command | Evidence |
| --- | --- | --- | --- | --- |
| 0 | T00 | Pinned workspace and source feeds | `./unixnu fetch` | [Host setup](docs/bring-up.md#host-setup) |
| 0 | T01 | Linux arm64e and QEMU toolchains | `./unixnu release --check --no-deps` | [Toolchain setup](docs/bring-up.md#linux-arm64e-compiler-and-lto) |
| 0 | T02 | Offline PJZ110/CPH2653 hardware inventories | `$py scripts/extract_dodge_hardware_inventory.py --check` | [Hardware inventories](hardware/) |
| 1 | T03 | Format 2 profile and Dodge defconfig | `./unixnu defconfig dodge_ipados27_defconfig` and `./unixnu status --json` | [Board configuration](board.toml) |
| 1 | T04 | Paired OSS and verified IPSW members | `./unixnu fetch` and [`./unixnu ipsw fetch …`](docs/bring-up.md#ipados-27-inputs) | [Input verification](docs/bring-up.md#ipados-27-inputs) |
| 1 | T05, T05b | arm64e Fileset, RELEASE reference, PAC fixups and prelink policy | `./unixnu kernel -j 4` and `$py scripts/validate_ipados27_kernel.py` | [Kernel prelink](reports/public/ipados27-kernel-prelink.json) |
| 1 | T06 | Mu-Silicium, DarwinBoot ABI and Android v4 payload readback | `$py scripts/build_uefi.py --with-unixnu-menu`, [firmware readback](docs/bring-up.md#ipados-27-qemu-entry), then `$py scripts/build_ipados27_payload.py` | [UEFI payload](reports/public/ipados27-uefi-payload.json) |
| 2 | T07 | QEMU handoff to XNU EL1 with PAC and three refusal controls | `$py scripts/check_qemu_ipados27_entry.py` | [QEMU entry](reports/public/ipados27-qemu-entry.json) |
| 2 | T08, T08b, T08c | QEMU signed OS/SystemOS, original EL0 services and Data marker recovery | `$py scripts/check_qemu_ipados27_storage_userspace.py` | [QEMU storage/userspace](reports/public/ipados27-qemu-storage-userspace.json) |
| 2 | T09 | QEMU GOP text console, keyboard and tablet | `$py scripts/check_qemu_ipados27_desktop.py` | [QEMU desktop](reports/public/ipados27-qemu-desktop.json) |
| 2 | T10 | Two QEMU vCPUs with single-thread TCG, timers, IPIs and guest security services. AppSync policy tested on the host. | `$py scripts/check_qemu_ipados27_smp.py` | [QEMU SMP](reports/public/ipados27-qemu-smp.json) |
| 3 | T11 | SM8750 clocks, RPMh, SMEM/GLINK, TLMM/SPMI and 4 KiB SMMU | `$py scripts/build_sm8750_platform.py` | [SM8750 platform](reports/public/ipados27-sm8750-platform.json) |
| 3 | T12 | UFS 4.0/MCQ, RPMB and VerifiedRoot windows | `$py scripts/build_dodge_ufs.py` | [UFS](reports/public/ipados27-dodge-ufs.json) |
| 3 | T13 | PMGR, battery, charging, thermal policy and sleep | `$py scripts/build_dodge_power.py` | [Power](reports/public/ipados27-dodge-power.json) |
| 3 | T14 | TRNG, RPMB rollback, seed sync and AES/KeyStore policy | `$py scripts/build_dodge_security27.py` | [Security](reports/public/ipados27-dodge-security.json) |
| 4 | T15 | AA569 panel, DPU scanout and 24A446 Legacy display ABI | `$py scripts/build_dodge_display27.py` | [Display](reports/public/ipados27-dodge-display.json) |
| 4 | T16 | Adreno 830 board, SMMU, submission and recovery | `$py scripts/build_dodge_gpu27.py` | [GPU](reports/public/ipados27-dodge-gpu.json) |
| 4 | T17 | Metal/Turnip add-on cross-build, offline shader and cache tests | `$py scripts/build_dodge_metal27.py` | [Metal](reports/public/ipados27-dodge-metal.json) |
| 4 | T18 | Iris VPU35 HFI and VideoToolbox bridge | `$py scripts/build_dodge_video27.py` | [Video](reports/public/ipados27-dodge-video.json) |
| 5 | T19 | S3910 touch, GENI SPI and iPadOS 27 HID lifecycle | `$py scripts/build_dodge_input27.py` | [Input](reports/public/ipados27-dodge-input.json) |
| 5 | T20 | Buttons, alert slider, PMIH010x haptics and Kookong IR | `$py scripts/build_dodge_haptics_ir27.py` | [Haptics/IR](reports/public/ipados27-dodge-haptics-ir.json) |
| 6 | T21 | USB PHY and roles, DP Alt Mode, usbmux/Lockdown | `$py scripts/build_dodge_usb27.py` | [USB](reports/public/ipados27-dodge-usb.json) |
| 6 | T22 | Peach Wi-Fi board and station policy, AWDL scheduling | `$py scripts/build_dodge_wifi27.py` | [Wi-Fi](reports/public/ipados27-dodge-wifi.json) |
| 6 | T23 | Peach Bluetooth UART, HCI and profile/PCM IPC | `$py scripts/build_dodge_bluetooth27.py` | [Bluetooth](reports/public/ipados27-dodge-bluetooth.json) |
| 6 | T24 | Dual-SIM baseband, IPA/QMAP and QMI LOC GNSS | `$py scripts/build_dodge_baseband27.py` | [Baseband](reports/public/ipados27-dodge-baseband.json) |
| 7 | T25 | AudioReach, SoundWire/Awinic and Core Audio HAL | `$py scripts/build_dodge_audio27.py` | [Audio](reports/public/ipados27-dodge-audio.json) |
| 7 | T26 | SSC sensors, fusion and Core Motion HID | `$py scripts/build_dodge_sensors27.py` | [Sensors](reports/public/ipados27-dodge-sensors.json) |
| 7 | T27 | Four camera paths, PM8550 flash and AVCapture bridge | `$py scripts/build_dodge_camera27.py` | [Camera](reports/public/ipados27-dodge-camera.json) |
| 7 | T28 | SN220T NFC reader and diagnostic ultrasonic fingerprint transport | `$py scripts/build_dodge_nfc_fp27.py` | [NFC/fingerprint](reports/public/ipados27-dodge-nfc-fp.json) |
| 7.5 | I1 | Signed `DodgeAudioHAL.driver`, Owner TrustCache and 4 host sanitizer tests | `$py scripts/build_dodge_audio_hal27.py` | [Audio HAL](reports/public/ipados27-dodge-audio-hal.json) |
| 7.5 | I1 | Signed `dodge-wifid`, Owner TrustCache, `launchd` cache manifest and 8 host sanitizer tests | `$py scripts/build_dodge_wifi_userspace27.py` | [Wi-Fi userspace](reports/public/ipados27-dodge-wifi-userspace.json) |
| 7.5 | I1 | Signed `dodge-btd` and `DodgeBTAudioHAL.driver`, Owner TrustCache, `launchd` cache manifest and 9 host sanitizer tests | `$py scripts/build_dodge_bluetooth_userspace27.py` | [Bluetooth userspace](reports/public/ipados27-dodge-bluetooth-userspace.json) |
| 7.5 | I2 | Eight stock firmware families, five captured pins and 22 fail-closed staging tests | `$py scripts/stage_dodge_firmware27.py --self-test` | [Firmware staging](reports/public/ipados27-dodge-firmware-staging.json) |
| 7.5 | I3 | Unified 17-driver link and symbol audit, 32-entry Fileset, Android v4 readback and two QEMU PAC boot cases | `$py scripts/build_dodge_production_kernel27.py` | [Production kernel integration](reports/public/ipados27-production-kernel-integration.json) |
| 7.5 | P1 | 17-subsystem, 24 GiB `production.adt`, exact boot image readback and 17/17 live QEMU `SecureDT` resource checks | `$py scripts/build_dodge_adt27.py` and `$py scripts/build_dodge_production_kernel27.py` | [Production ADT](reports/public/ipados27-dodge-adt.json), [QEMU audit](reports/public/ipados27-production-kernel-integration.json) |
| 7.5 | P2 | 13 IOKit classes and 17 drivers in the Fileset, 10 host sanitizer suites, six IOKit services and Wi-Fi control socket in QEMU | `$py scripts/build_dodge_production_kernel27.py` | [Production kernel integration](reports/public/ipados27-production-kernel-integration.json) |
| 7.5 | P3 | NGPUADD2 image with six signed arm64e PAC00 binaries, six sorted trust entries and two launchd jobs. Eleven host unit tests. | `$py scripts/build_dodge_data_addon27.py` and `$py -m unittest discover -s tests -p test_dodge_data_addon27.py` | [Unified Data add-on](reports/public/ipados27-dodge-data-addon.json) |
| 8 | U1 | Four-partition external USB-C GPT, VerifiedRoot OS/SystemOS, pre-seeded APFS Data and default block-device refusal. Thirteen host unit tests. | `$py scripts/prepare_dodge_usb_disk27.py --self-test` and `$py -m unittest discover -s tests -p test_dodge_usb_boot27.py` | [USB disk layout](reports/public/ipados27-usb-disk-layout.json) |
| 8 | U2 | 40.32 MiB USB boot image with the Adreno 830 acceleration profile. Three QEMU cases cover eight online vCPUs, xHCI disk attachment, graphics service and client probes, runtime UFS guard states and the SecureDT audit. | `$py scripts/build_dodge_usb_boot27.py` then `$py scripts/check_qemu_ipados27_usb_boot.py` | [USB boot, 8-core SMP and GPU](reports/public/ipados27-usb-boot-8core-gpu.json), [Production ADT](reports/public/ipados27-dodge-adt.json) |

T11–T28 cover host tests and cross-builds, including explicit hardware-absent
fixtures where recorded. Native platform callbacks, Apple framework bindings
and peripheral behavior still require their own verification.

## Earlier iOS 16 work

The iPhone10,3 arm64 / Darwin 22 target used iOS 16.7.16 (20H392). The
following results describe that target.

The native Adreno 830 build includes the CPH2653 board adapter, iPhone IOSurface
handling, Turnip and Metal. Its userspace adapters share compiled shaders between
pipeline caches and connect tile pipelines to the pinned runtime.

The native system source now connects owner-verified UFS OS/SystemOS, Data,
development AES/KeyStore and the captured Qualcomm TRNG. Separate read-only and
persistent-Data-capable kernels produce local boot/root packages. The persistent
variant also synchronizes the original private saved seed and exposes flush
failures through read-only diagnostics. These builds
retain the iPhone source pins and firmware memory patch; native boot, graphics
and hardware security remain unqualified.

Both native kernels also select an HID EventDriver lifecycle overlay. It
serializes startup, dispatch and stop, closes admission before waiting, and
defers cleanup through a software event after the enclosing workloop action
returns. It closes its own report interface before parent cleanup and completes
termination notifications without retaining caller output pointers. Full original
startup, matching, producer/client lifetime and final release still need work.

A separate Wi-Fi transport archive adapts the captured six-rail power topology
and PCIe PHY sequence. Its protocol and ownership checks run on the host;
kernel networking and original iPhone wireless clients still need integration.

Separate QEMU builds mount the original iPhone OS and SystemOS images, run the
original dyld, launchd and system services, including the SpringBoard process.
They complete the userspace crypto and keybag/persona initialization tasks.
Data survives a forced VM stop and cold resume. The graphical interface and
complete system boot are still being brought up.
An isolated seed fixture also verifies that the original iPhone utility saves
through APFS full sync and reads the same private bytes after cold resume.
See [GPU builds](docs/bring-up.md#driver-builds) and [QEMU entry](docs/bring-up.md#qemu-entry).
See [native system packages](docs/bring-up.md#native-system-packages) for the new
source build and its local checks.
The guide lists [remaining source work](docs/bring-up.md#remaining-source-integration)
and the [current upstream review](docs/bring-up.md#upstream-review).

## Repository layout

| Path | Contents |
| --- | --- |
| `board.toml`, `configs/`, `dts/`, `targets/` | Dodge board and OS target configuration |
| `drivers/`, `userspace/`, `profiles/`, `patches/` | Drivers, userspace add-ons, OS-specific interfaces and source patches |
| `scripts/`, `tests/`, `tools/` | Setup, builds, extraction tools and tests |
| `hardware/`, `proprietary-files.txt` | Hardware data and input hashes |
| `upstream.lock.json`, `unixnu.lock`, dependency locks | Source and dependency versions |
| `porting.toml` | Component status and remaining work |
| `reports/public/` | Published build and test reports |

## Local files

Firmware, Apple system files, phone backups, private keys, build outputs and
toolchains stay in ignored local directories. Setup scripts fetch the pinned
sources into `sources/` and `uefi/`; builds write to `build/`.

The [iOS 16 report index](reports/public/index.json) records original and published
hashes for the earlier port. The iPadOS 27 reports are linked in the matrix
above. See [report handling](docs/bring-up.md#reports) for details.

## License

See [NOTICE.md](NOTICE.md) for file licenses and third-party sources. License
texts are included in `LICENSE`, `LICENSES/` and component license files.
