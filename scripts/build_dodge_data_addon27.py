#!/usr/bin/env python3
"""Assemble and verify the offline UniXNU Data addon for Dodge on iPadOS 27.

The output directory holds stage/ (relative to /private/var/ngpu) and
dodge-addon27.bin. Published component builds are reused when available.
"""

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple
import uuid
import zlib

sys.dont_write_bytecode = True
import build_dodge_metal27 as metal
import stage_dodge_firmware27 as firmware

ROOT = metal.ROOT
REFERENCE = metal.REFERENCE
OUTPUT = ROOT / "build/ipados27-dodge-data-addon"
REPORT = ROOT / "reports/public/ipados27-dodge-data-addon.json"
sys.path.insert(0, str(ROOT))
from userspace.DodgeAudioHal27.build_support import bind_bundle_info

IMAGE = "dodge-addon27.bin"
STAGE = "stage"
TRUST = "owner-trust.bundle"
LAUNCHD = "launchd-cache.plist"
DATA_ROOT = "/private/var/ngpu"
JOBS_ROOT = "/System/Library/LaunchDaemons/"
PAGE = 4096
MH_EXECUTE, MH_DYLIB, MH_BUNDLE = 2, 6, 8
ADDON_HEADER = struct.Struct("<8sIIQ")
ADDON_RECORD = struct.Struct("<IIQQ")
TRUST_HEADER = struct.Struct("<III16sI")
TRUST_RECORD = struct.Struct("<20sBBBB")
MODES = (0o644, 0o755)

BINARIES = {
    "metal": {
        "NativeAdrenoMetal.bundle/NativeAdrenoMetal": MH_BUNDLE,
        "NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib": MH_DYLIB,
    },
    "audio-hal": {"DodgeAudioHAL.driver/DodgeAudioHAL": MH_BUNDLE},
    "wifi-userspace": {"bin/dodge-wifid": MH_EXECUTE},
    "bluetooth-userspace": {
        "bin/dodge-btd": MH_EXECUTE,
        "DodgeBTAudioHAL.driver/DodgeBTAudioHAL": MH_BUNDLE,
    },
}
DAEMONS = {
    "wifi-userspace": ("org.unixnu.dodge.wifid", "bin/dodge-wifid"),
    "bluetooth-userspace": ("org.unixnu.dodge.btd", "bin/dodge-btd"),
}
COMPONENT_DIRS = {
    "audio-hal": "DodgeAudioHal27",
    "wifi-userspace": "DodgeWifiUserspace27",
    "bluetooth-userspace": "DodgeBluetoothUserspace27",
}
METAL_BUILD = Path("build/ipados27-dodge-metal")


class AddonError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise AddonError(message)


class UniquePlistDict(dict):
    def __setitem__(self, key, value):
        require(key not in self, f"Duplicate plist key: {key!r}")
        super().__setitem__(key, value)


def read_plist(data):
    return plistlib.loads(data, dict_type=UniquePlistDict)


def binary_source(name, kind):
    return Path(name).name if kind == MH_EXECUTE else name


def info_path(name):
    return Path(name).with_name("Info.plist").as_posix()


def component_inputs(root, component):
    report = root / f"reports/public/ipados27-dodge-{component}.json"
    if not report.is_file():
        return None
    metadata = firmware.read_json(report)
    require(metadata.get("result") == "PASS", f"Missing PASS build metadata for {component}")
    if component == "metal":
        directory = root / METAL_BUILD / "plugin"
        inputs = ["gpuaddon.bin", TRUST]
    else:
        release = Path(metadata["artifacts"])
        parent = Path("userspace") / COMPONENT_DIRS[component] / "build"
        require(release.parent == parent and firmware.SHA256.fullmatch(release.name),
                f"Invalid published artifact path for {component}")
        directory = root / release
        inputs = [TRUST]
    for name, kind in BINARIES[component].items():
        inputs.append(binary_source(name, kind))
        if kind == MH_BUNDLE:
            inputs.append(info_path(name))
    if component in DAEMONS:
        inputs.extend((DAEMONS[component][0] + ".plist", LAUNCHD))
    if all((directory / name).is_file() for name in inputs):
        return directory, metadata
    return None


def build_missing(scratch, reference, missing):
    """Run the producers with their writable paths in a temporary checkout."""
    scratch.mkdir()
    ignore = shutil.ignore_patterns("build", "__pycache__")
    shutil.copytree(ROOT / "scripts", scratch / "scripts", ignore=ignore)
    shutil.copytree(ROOT / "userspace", scratch / "userspace", ignore=ignore)
    for name in ("drivers", "hardware", "patches", "tests", "upstream.lock.json"):
        (scratch / name).symlink_to(ROOT / name)
    (scratch / "sources").symlink_to(reference / "sources", target_is_directory=True)
    (scratch / "reports/public").mkdir(parents=True)
    env = dict(os.environ, DODGE_REFERENCE=str(reference), PYTHONDONTWRITEBYTECODE="1")

    if "metal" in missing:
        # The Metal cache checker records paths relative to DODGE_REFERENCE.
        # Give it a reference root that also contains its temporary outputs.
        for name in (".toolchains", ".venv-gpu"):
            (scratch / name).symlink_to(reference / name, target_is_directory=True)
        # Seed only reusable inputs. The plugin and validation outputs are rebuilt.
        cached = reference / METAL_BUILD
        local = scratch / METAL_BUILD
        local.mkdir(parents=True)
        for name in ("llvm24", "translator-probe", "mesa-copy", "cargo"):
            if (cached / name).is_dir():
                shutil.copytree(cached / name, local / name, symlinks=True)
        if (cached / "rust-src.tar.xz").is_file():
            shutil.copy2(cached / "rust-src.tar.xz", local)
        mesa_cache = Path(".cache/gpu-work/mesa-native-a830")
        if (reference / mesa_cache).is_dir():
            (scratch / mesa_cache.parent).mkdir(parents=True)
            (scratch / mesa_cache).symlink_to(reference / mesa_cache, target_is_directory=True)
    if "wifi-userspace" in missing:
        archive = Path("userspace/DodgeWifiUserspace27/build/wpa_supplicant-2.12.tar.gz")
        if (reference / archive).is_file():
            (scratch / archive.parent).mkdir(parents=True)
            shutil.copy2(reference / archive, scratch / archive)

    for component in missing:
        script = f"build_dodge_{component.replace('-', '_')}27.py"
        args = []
        component_env = env.copy()
        if component == "metal":
            component_env["DODGE_REFERENCE"] = str(scratch)
            sdk = reference / METAL_BUILD / "sdk/iPhoneOS27.0.sdk"
            if sdk.is_dir():
                args = ["--sdk", str(sdk)]
        elif "metal" in missing:
            sdk = scratch / METAL_BUILD / "linux-sdk/iPhoneOS27.0.sdk"
            packages = scratch / METAL_BUILD / "llvm24"
            args = ["--sdk", str(sdk), "--linker", str(packages / "usr/lib/llvm-24/bin/ld64.lld")]
            component_env["LD_LIBRARY_PATH"] = str(packages / "usr/lib/x86_64-linux-gnu")
        print(f"Building missing {component} artifacts", flush=True)
        subprocess.run([sys.executable, scratch / "scripts" / script, *args], cwd=scratch, env=component_env, check=True)


def locate_inputs(reference, scratch, no_rebuild):
    # --no-rebuild gives the prebuilt reference artifacts priority in a worktree.
    roots = (reference, ROOT) if no_rebuild else (ROOT, reference)
    inputs = {}
    for component in BINARIES:
        for root in dict.fromkeys(roots):
            found = component_inputs(root, component)
            if found is not None:
                inputs[component] = found
                break
    missing = [component for component in BINARIES if component not in inputs]
    if missing:
        build_missing(scratch, reference, missing)
        for component in missing:
            found = component_inputs(scratch, component)
            require(found is not None, f"Builder failed to publish {component} inputs")
            inputs[component] = found
    return inputs


class Signature(NamedTuple):
    cdhash: bytes
    pages: int
    info_bound: bool


def signature_extent(data, kind):
    require(len(data) >= 32 and struct.unpack_from("<4I", data) == (0xfeedfacf, 0x0100000c, 0x80000002, kind),
            "Expected a thin Mach-O 64-bit arm64e (PAC00) of the expected file type")
    count, command_bytes = struct.unpack_from("<II", data, 16)
    offset, end = 32, 32 + command_bytes
    require(end <= len(data) and count <= command_bytes // 8, "Truncated Mach-O load commands")
    signature = version = None
    for _ in range(count):
        require(offset + 8 <= end, "Truncated Mach-O command header")
        cmd, length = struct.unpack_from("<II", data, offset)
        require(length >= 8 and length % 8 == 0 and offset + length <= end, "Invalid Mach-O command size")
        if cmd == 0x1d:  # LC_CODE_SIGNATURE
            require(signature is None and length == 16, "Duplicate or invalid LC_CODE_SIGNATURE")
            signature = struct.unpack_from("<II", data, offset + 8)
        if cmd == 0x32:  # LC_BUILD_VERSION
            require(version is None and length >= 24, "Duplicate or invalid LC_BUILD_VERSION")
            version = struct.unpack_from("<III", data, offset + 8)
        offset += length
    require(offset == end and signature is not None, "Missing LC_CODE_SIGNATURE or invalid load command extent")
    require(version == (2, 27 << 16, 27 << 16), "Expected the iOS 27 deployment target and SDK")
    start, extent = signature
    require(start >= end and extent >= 20 and start + extent == len(data), "Invalid signature extent")
    return start, extent


def verify_binary(data, kind, info=None, *, allow_unbound_info=False):
    signed, extent = signature_extent(data, kind)
    magic, length, slots, slot, offset = struct.unpack_from(">5I", data, signed)
    require(magic == 0xfade0cc0 and (slots, slot) == (1, 0) and 20 <= offset <= length - 48
            and length <= extent, "Invalid ad-hoc signature superblob")
    start = signed + offset
    magic, size, version, flags, hashes, identifier, special, pages, limit, width, hash_type, platform, shift = (
        struct.unpack_from(">9I4B", data, start))
    header = {0x20100: 48, 0x20200: 52, 0x20300: 64, 0x20400: 88}.get(version)
    require(magic == 0xfade0c02 and header is not None and header <= size == length - offset and flags & 2,
            "Invalid ad-hoc CodeDirectory")
    require(version < 0x20300 or struct.unpack_from(">Q", data, start + 56)[0] in (0, signed),
            "Invalid 64-bit CodeDirectory code limit")
    require((width, hash_type, platform, shift) == (32, 2, 0, 12)
            and struct.unpack_from(">I", data, start + 44)[0] == 0
            and limit == signed and pages == (signed + PAGE - 1) // PAGE
            and hashes + pages * width == size, "Invalid 4 KiB CodeDirectory page coverage")
    require(special in ((0, 1) if info is not None else (0,)), "Invalid CodeDirectory special-slot count")
    special_start = hashes - special * width
    require(header <= identifier < special_start and data.find(b"\0", start + identifier + 1, start + special_start) >= 0,
            "Invalid CodeDirectory identifier extent")
    for position, digest in metal.signature_pages(data, start, hashes, pages, signed):
        require(data[position:position + width] == digest,
                f"4 KiB code signature page hash mismatch on page {(position - start - hashes) // width}")
    if info is not None:
        require(special == 1 or allow_unbound_info, "Missing Info.plist special slot")
        if special:
            require(data[start + special_start:start + hashes] == hashlib.sha256(info).digest(),
                    "Info.plist special-slot hash mismatch")
    return Signature(hashlib.sha256(data[start:start + size]).digest()[:20], pages, special == 1)


def trust_uuid(hashes):
    return uuid.uuid5(uuid.NAMESPACE_URL, "Dodge/iPadOS27/" + b"".join(hashes).hex()).bytes


def encode_trust(cdhashes):
    hashes = sorted(set(cdhashes))
    require(hashes and all(len(code) == 20 for code in hashes), "Invalid owner CDHash length or count")
    # Format-2 bundle table with one entry, followed by a version-2 TrustCache.
    return TRUST_HEADER.pack(1, 8, 2, trust_uuid(hashes), len(hashes)) + b"".join(
        TRUST_RECORD.pack(code, 2, 0, 0, 0) for code in hashes)


def read_trust(data):
    require(len(data) >= TRUST_HEADER.size, "Truncated owner TrustCache")
    modules, offset, version, identity, count = TRUST_HEADER.unpack_from(data)
    require((modules, offset, version) == (1, 8, 2) and count > 0
            and len(data) == TRUST_HEADER.size + count * TRUST_RECORD.size, "Invalid owner TrustCache header")
    hashes = []
    for code, hash_type, flags, constraints, reserved in TRUST_RECORD.iter_unpack(data[TRUST_HEADER.size:]):
        require((hash_type, flags, constraints, reserved) == (2, 0, 0, 0), "Invalid owner TrustCache entry")
        hashes.append(code)
    require(hashes == sorted(set(hashes)), "Owner TrustCache entries must be strictly sorted and unique")
    require(identity == trust_uuid(hashes), "Invalid owner TrustCache UUID")
    return hashes


def write_file(root, name, data, mode=0o644):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as output:
        output.write(data)
    path.chmod(mode)
    return path


def stage_component(stage, component, source, metadata):
    signatures, source_hashes = {}, []
    for name, kind in BINARIES[component].items():
        data = (source / binary_source(name, kind)).read_bytes()
        info = None
        if kind == MH_BUNDLE:
            info = (source / info_path(name)).read_bytes()
            properties = read_plist(info)
            require(isinstance(properties, dict) and properties.get("CFBundleExecutable") == Path(name).name
                    and isinstance(properties.get("CFBundleIdentifier"), str), f"Invalid bundle Info.plist for {name}")
            info_file = write_file(stage, info_path(name), info)
        try:
            signature = verify_binary(data, kind, info, allow_unbound_info=component == "metal")
        except AddonError as error:
            raise AddonError(f"{name}: {error}") from error
        source_hashes.append(signature.cdhash)
        binary = write_file(stage, name, data, 0o755)
        if info is not None and not signature.info_bound:
            # T17's linker CodeDirectory omitted Info.plist. Authenticate the
            # legacy inputs against the published addon before binding a copy.
            published = metadata["addon"]
            require(metal.sha(source / "gpuaddon.bin") == published["sha256"], "Published Metal addon digest mismatch")
            for filename, payload in ((name, data), (info_path(name), info)):
                require(firmware.sha256(payload) == published["files"]["addons/" + filename]["sha256"],
                        f"Published Metal payload digest mismatch for {filename}")
            bind_bundle_info(binary, metal.code_directory(data, kind), info_file)
            signature = verify_binary(binary.read_bytes(), kind, info)
        signatures[name] = signature
    require(read_trust((source / TRUST).read_bytes()) == sorted(source_hashes),
            f"Published owner TrustCache disagrees with {component} signed binaries")
    return signatures


def launchd_entries(inputs):
    for component, (label, _) in DAEMONS.items():
        source, _ = inputs[component]
        filename = label + ".plist"
        job = read_plist((source / filename).read_bytes())
        cache = read_plist((source / LAUNCHD).read_bytes())
        require(cache == {"LaunchDaemons": {JOBS_ROOT + filename: job}}, f"Source launchd cache disagrees with {filename}")
        yield JOBS_ROOT + filename, job


def merge_launchd(entries, stage, *, installed=False):
    jobs, labels, programs = {}, set(), set()
    expected = dict(DAEMONS.values())
    for path, job in entries:
        require(isinstance(job, dict) and isinstance(job.get("Label"), str), "Invalid launchd label")
        label = job["Label"]
        require(label not in labels, f"Duplicate launchd label: {label}")
        require(path not in jobs, f"Duplicate launchd plist path: {path}")
        args = job.get("ProgramArguments")
        require(isinstance(args, list) and args and all(isinstance(arg, str) and "\0" not in arg for arg in args)
                and "Program" not in job, f"Invalid launchd ProgramArguments for {label}")
        program = args[0]
        if not installed and program.startswith("/usr/libexec/"):
            program = f"{DATA_ROOT}/bin/" + program.removeprefix("/usr/libexec/")
        require(program not in programs, f"Duplicate launchd executable path: {program}")
        name = expected.get(label)
        require(name is not None and path == JOBS_ROOT + label + ".plist", f"Unexpected launchd label or plist path: {label}")
        require(program == f"{DATA_ROOT}/{name}" and stat.S_IMODE((stage / name).stat().st_mode) == 0o755,
                f"Launchd ProgramArguments must point to the staged executable for {label}")
        jobs[path] = dict(job, ProgramArguments=[program, *args[1:]])
        labels.add(label)
        programs.add(program)
    require(labels == expected.keys(), "Expected exactly the Wi-Fi and Bluetooth launchd jobs")
    return {"LaunchDaemons": jobs}


def stage_firmware(source, scratch, stage):
    manifest = firmware.read_json(firmware.MANIFEST)
    firmware.check_manifest(manifest)
    inventory = firmware.stage(manifest, source, scratch)
    require(inventory["staged_families"].keys() == firmware.FAMILIES.keys() and not inventory["missing_families"],
            "Expected all eight firmware families")
    root = scratch / DATA_ROOT.lstrip("/")
    (root / "firmware").rename(stage / "firmware")
    (scratch / firmware.MANIFEST_NAME).rename(stage / "firmware" / firmware.MANIFEST_NAME)
    for item in inventory["files"]:
        name = item["target_path"].removeprefix(DATA_ROOT + "/")
        data = (stage / name).read_bytes()
        require((len(data), firmware.sha256(data)) == (item["bytes"], item["sha256"]),
                f"Staged firmware readback mismatch for {name}")
    return sorted(inventory["staged_families"])


def pad_length(length):
    return (length + 7) & ~7


def addon_path(name):
    firmware.path_parts(name)
    encoded = name.encode() + b"\0"
    require(len(encoded) <= 160 and ".." not in name, f"Invalid NGPUADD2 path: {name}")
    return encoded


def file_record(mode, payload):
    return {"mode": mode, "bytes": len(payload), "sha256": firmware.sha256(payload)}


def pack_addon(stage, image):
    files = {}
    with image.open("xb") as output:
        output.write(bytes(ADDON_HEADER.size))
        paths = sorted(stage.rglob("*"), key=lambda path: path.relative_to(stage).as_posix())
        for path in paths:
            require(not path.is_symlink(), "Symlink in addon tree")
            if path.is_dir():
                continue
            name = path.relative_to(stage).as_posix()
            mode = stat.S_IMODE(path.stat().st_mode)
            require(path.is_file() and mode in MODES, f"Invalid staged file or mode for {name}")
            encoded, payload = addon_path(name), path.read_bytes()
            packed = zlib.compress(payload, 9)
            output.write(ADDON_RECORD.pack(len(encoded), mode, len(payload), len(packed)))
            for field in (encoded, packed):
                output.write(field)
                output.write(bytes(pad_length(len(field)) - len(field)))
            files[name] = file_record(mode, payload)
        end = output.tell()
        output.seek(0)
        output.write(ADDON_HEADER.pack(b"NGPUADD2", len(files), 0, end))
    image.chmod(0o644)
    return files


def read_addon(data):
    require(len(data) >= ADDON_HEADER.size, "Truncated NGPUADD2 header")
    magic, count, reserved, total = ADDON_HEADER.unpack_from(data)
    require(magic == b"NGPUADD2" and 0 < count <= 4096 and reserved == 0 and total == len(data),
            "Invalid NGPUADD2 header")
    offset = ADDON_HEADER.size
    previous = ""
    for _ in range(count):
        require(offset + ADDON_RECORD.size <= total, "Truncated NGPUADD2 record")
        path_bytes, mode, size, compressed = ADDON_RECORD.unpack_from(data, offset)
        offset += ADDON_RECORD.size
        payload_at = offset + pad_length(path_bytes)
        end = payload_at + pad_length(compressed)
        require(1 < path_bytes <= 160 and mode in MODES and 0 <= size <= firmware.MAX_INPUT
                and 0 < compressed and end <= total, "Invalid NGPUADD2 record bounds or mode")
        name = data[offset:offset + path_bytes - 1].decode("ascii")
        require(addon_path(name) == data[offset:offset + path_bytes] and name > previous,
                "Invalid, duplicate or unsorted NGPUADD2 path")
        require(not any(data[offset + path_bytes:payload_at]) and not any(data[payload_at + compressed:end]),
                "Nonzero NGPUADD2 padding")
        stream = zlib.decompressobj()
        payload = stream.decompress(data[payload_at:payload_at + compressed], size + 1)
        require(stream.eof and not stream.unused_data and not stream.unconsumed_tail and len(payload) == size,
                f"Invalid NGPUADD2 compressed payload for {name}")
        yield name, mode, payload
        offset, previous = end, name
    require(offset == total, "Trailing NGPUADD2 data")


def verify_addon(data, stage, expected_files, signatures, launchd):
    expected_hashes = sorted(signature.cdhash for signature in signatures.values())
    binary_types = {name: kind for component in BINARIES.values() for name, kind in component.items()}
    files, trust, jobs = {}, None, None
    for name, mode, payload in read_addon(data):
        record = file_record(mode, payload)
        require(record == expected_files.get(name), f"NGPUADD2 payload SHA-256, size or mode mismatch for {name}")
        files[name] = record
        if name in binary_types:
            kind = binary_types[name]
            info = (stage / info_path(name)).read_bytes() if kind == MH_BUNDLE else None
            require(verify_binary(payload, kind, info) == signatures[name], f"Readback signature mismatch for {name}")
        if name == TRUST:
            trust = read_trust(payload)
        if name == LAUNCHD:
            jobs = read_plist(payload)
    require(files.keys() == expected_files.keys(), "NGPUADD2 readback is missing files")
    require(trust == expected_hashes and len(trust) == 6, "Readback TrustCache disagrees with the six verified binaries")
    require(jobs == launchd and merge_launchd(jobs["LaunchDaemons"].items(), stage, installed=True) == jobs,
            "Readback launchd cache disagrees with the staged daemon jobs")


def publish(snapshot, output, report_path, report):
    serialized = firmware.json_bytes(report)
    require(b"/home/" not in serialized, "Unsanitized public report")
    with tempfile.TemporaryDirectory(dir=report_path.parent, prefix=".dodge-data-addon-") as directory:
        path = write_file(Path(directory), report_path.name, serialized)
        parent = os.open(output.parent, firmware.DIR_FLAGS)
        try:
            fcntl.flock(parent, fcntl.LOCK_EX)
            existing = check_output(output)
            snapshot_name = snapshot.relative_to(output.parent)
            firmware.rename_snapshot(parent, snapshot_name, output.name, existing)
            try:
                path.replace(report_path)
            except OSError:
                firmware.rename_snapshot(parent, output.name, snapshot_name, existing)
                raise
        finally:
            os.close(parent)


def check_output(output):
    require(not output.is_symlink() and (not output.exists() or output.is_dir()), "Invalid addon output directory")
    if not output.exists():
        return False
    if not any(output.iterdir()):
        return True
    stage, image = output / STAGE, output / IMAGE
    require(set(output.iterdir()) == {stage, image} and stage.is_dir() and image.is_file()
            and not stage.is_symlink() and not image.is_symlink(), "Output contains files outside the addon snapshot")
    allowed = {stage / name for name, _, _ in read_addon(image.read_bytes())}
    allowed.update(parent for path in tuple(allowed) for parent in path.parents if stage in parent.parents)
    paths = set(stage.rglob("*"))
    require(paths == allowed and not any(path.is_symlink() for path in paths),
            "Output contains entries outside the addon inventory")
    return True


def build_addon(output, *, firmware_source=None, no_rebuild=False, reference=REFERENCE, report_path=REPORT):
    output = Path(output).absolute()
    require(output != Path("/") and ".." not in output.parts, "Invalid addon output path")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".dodge-data-addon-", dir=output.parent) as directory:
        scratch = Path(directory)
        snapshot = scratch / "snapshot"
        stage = snapshot / STAGE
        stage.mkdir(parents=True)
        inputs = locate_inputs(reference, scratch / "builders", no_rebuild)
        signatures = {}
        for component, (source, metadata) in inputs.items():
            signatures.update(stage_component(stage, component, source, metadata))
        hashes = {signature.cdhash for signature in signatures.values()}
        require(len(signatures) == len(hashes) == 6, "Expected six distinct signed binary CDHashes")
        write_file(stage, TRUST, encode_trust(hashes))
        launchd = merge_launchd(launchd_entries(inputs), stage)
        write_file(stage, LAUNCHD, plistlib.dumps(launchd, fmt=plistlib.FMT_BINARY, sort_keys=True))
        families = stage_firmware(firmware_source, scratch / "firmware", stage) if firmware_source is not None else []

        image = snapshot / IMAGE
        files = pack_addon(stage, image)
        readback = image.read_bytes()
        verify_addon(readback, stage, files, signatures, launchd)
        report = {
            "result": "PASS", "hardware_tested": False, "target": "dodge/SM8750/iPadOS 27 (24A446)",
            "signed_binaries_count": len(signatures), "trust_cache_entries": len(hashes),
            "launchd_daemons_count": len(launchd["LaunchDaemons"]), "firmware_included": bool(families),
            "firmware_families": families, "hash_page_bytes": PAGE,
            "signed_binaries": {
                name: {"cdhash": signature.cdhash.hex(), "signed_pages": signature.pages,
                       "info_plist_bound": signature.info_bound}
                for name, signature in signatures.items()
            },
            "addon": {"name": IMAGE, "format": "NGPUADD2", "sha256": firmware.sha256(readback), "files": len(files)},
        }
        publish(snapshot, output, Path(report_path), report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT, help="addon output directory (default: %(default)s)")
    parser.add_argument("--firmware-source", type=Path, help="local stock firmware extraction to stage")
    parser.add_argument("--no-rebuild", action="store_true", help="prefer prebuilt reference artifacts and build missing components")
    args = parser.parse_args(argv)
    try:
        result = build_addon(args.output, firmware_source=args.firmware_source, no_rebuild=args.no_rebuild)
    except (OSError, ValueError, TypeError, KeyError, plistlib.InvalidFileException, zlib.error,
            subprocess.CalledProcessError) as error:
        print(f"Dodge Data addon failed: {error}", file=sys.stderr)
        return 1
    print(f"PASS {IMAGE}: {result['signed_binaries_count']} PAC00 binaries, {result['trust_cache_entries']} trust entries, "
          f"{result['launchd_daemons_count']} launchd daemons, {len(result['firmware_families'])} firmware families. "
          "Hardware untested.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
