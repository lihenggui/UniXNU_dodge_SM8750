"""Shared Linux/iOS build and verification for the Dodge userspace add-ons."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "scripts"))
from build_dodge_metal27 import (CLANG, LLD_PACKAGES, LLD_RELEASE, REFERENCE, SDK_REV,
                                 TARGET, code_directory, git, require, run, sha, signature_pages)

WIFI_REF = REFERENCE / "sources/refs/Ath12kWifi"
METAL = REFERENCE / "build/ipados27-dodge-metal"
HOST_FLAGS = ["-O1", "-g", "-Wall", "-Wextra", "-Werror", "-fno-omit-frame-pointer",
              "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-pie"]


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def load_commands(data):
    offset = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        command, length = struct.unpack_from("<II", data, offset)
        yield command, length, offset
        offset += length


def bind_bundle_info(path, layout, info_path):
    """Add the bundle Info.plist hash to the linker's ad-hoc CodeDirectory."""
    final = path.read_bytes()
    start, _, _, pages, _ = layout
    limit = struct.unpack_from(">I", final, start + 32)[0]
    name = struct.unpack_from(">I", final, start + 20)[0]
    code = bytearray(final[start:start + name])
    info = info_path.read_bytes()
    code += plistlib.loads(info)["CFBundleIdentifier"].encode("ascii") + b"\0"
    code += hashlib.sha256(info).digest()
    hashes = len(code)
    code += bytes(pages * 32)
    struct.pack_into(">I", code, 4, len(code))
    struct.pack_into(">I", code, 12, 2)  # CS_ADHOC
    struct.pack_into(">I", code, 16, hashes)
    struct.pack_into(">I", code, 24, 1)  # CSSLOT_INFOSLOT
    extent = (20 + len(code) + 15) & ~15

    signed = bytearray(final[:limit])
    linkedit = None
    for command, _, pos in load_commands(final):
        if command == 0x1d:  # LC_CODE_SIGNATURE
            struct.pack_into("<I", signed, pos + 12, extent)
        if command == 0x19 and final[pos + 8:pos + 24].rstrip(b"\0") == b"__LINKEDIT":
            linkedit = pos
    require(linkedit is not None, "Missing __LINKEDIT")
    file_offset = struct.unpack_from("<Q", final, linkedit + 40)[0]
    segment_size = limit + extent - file_offset
    struct.pack_into("<Q", signed, linkedit + 32, segment_size)
    struct.pack_into("<Q", signed, linkedit + 48, segment_size)
    for pos, digest in signature_pages(signed, 0, hashes, pages, limit):
        code[pos:pos + 32] = digest
    signature = struct.pack(">5I", 0xfade0cc0, 20 + len(code), 1, 0, 20) + code
    path.write_bytes(signed + signature.ljust(extent, b"\0"))

    data = path.read_bytes()
    _, _, command = next(row for row in load_commands(data) if row[0] == 0x1d)
    signed_end, blob_size = struct.unpack_from("<II", data, command + 8)
    require(signed_end == limit and blob_size == len(data) - limit, "Invalid bundle signature extent")
    magic, length, slots, slot, offset = struct.unpack_from(">5I", data, limit)
    require((magic, length, slots, slot, offset) == (0xfade0cc0, 20 + len(code), 1, 0, 20),
            "Invalid bundle signature SuperBlob")
    start = signed_end + offset
    fields = struct.unpack_from(">9I4B", data, start)
    require(fields[0] == 0xfade0c02 and fields[1] == length - offset and
            fields[3:] == (2, hashes, name, 1, pages, limit, 32, 2, 0, 12),
            "Invalid bundle CodeDirectory")
    require(data[start + hashes - 32:start + hashes] == hashlib.sha256(info_path.read_bytes()).digest(),
            "Bundle Info.plist signature mismatch")
    return start, fields[1], hashes, pages, layout[-1]


class Build:
    def __init__(self, component, report, args):
        self.source = ROOT / "userspace" / component
        self.build = self.source / "build"
        self.build.mkdir(exist_ok=True)
        self.stage = Path(tempfile.mkdtemp(prefix="verify-", dir=self.build))
        self.payload = self.stage / "payload"
        self.payload.mkdir()
        self.report = ROOT / "reports/public" / f"ipados27-dodge-{report}.json"
        self.sdk = (args.sdk or METAL / "linux-sdk/iPhoneOS27.0.sdk").resolve()
        settings = self.sdk / "SDKSettings.json"
        require(json.loads(settings.read_text())["Version"] == "27.0", "Expected iPhoneOS 27.0 SDK")
        self.sdk_info = {"version": "27.0", "settings_sha256": sha(settings)}
        if args.sdk is None:
            require(git(METAL / "sdk", "rev-parse", "HEAD", text=True).strip() == SDK_REV and
                    not git(METAL / "sdk", "status", "--porcelain"), "Expected the clean pinned iOS SDK mirror")
            self.sdk_info["mirror_revision"] = SDK_REV
        packages = METAL / "llvm24"
        self.linker = (args.linker or packages / "usr/lib/llvm-24/bin/ld64.lld").absolute()
        self.env = dict(os.environ, TMPDIR=str(self.stage), PYTHONDONTWRITEBYTECODE="1",
                        LD_LIBRARY_PATH=str(packages / "usr/lib/x86_64-linux-gnu") +
                        (":" + os.environ["LD_LIBRARY_PATH"] if os.environ.get("LD_LIBRARY_PATH") else ""))
        if args.linker is None:
            for name, checksum in LLD_PACKAGES.items():
                require(sha(packages / (name + ".deb")) == checksum, f"{name} archive digest mismatch")
        self.target_flags = ["-target", TARGET, "-isysroot", str(self.sdk), "-O2", "-g0"]
        self.link_flags = ["-mlinker-version=1115", f"--ld-path={self.linker}", "-Wl,-fixup_chains",
                           "-Wl,-adhoc_codesign", "-Wl,-dead_strip"]
        self.binaries = {}

    def close(self):
        shutil.rmtree(self.stage)

    def target(self, sources, destination, frameworks, factory=None):
        flags = ["-bundle", f"-Wl,-exported_symbol,_{factory}"] if factory else []
        libs = [arg for name in frameworks for arg in ("-framework", name)]
        run([CLANG / "clang++", *self.target_flags, *self.link_flags, "-std=c++17", "-fblocks",
             "-Wall", "-Wextra", "-Werror", "-fvisibility=hidden", "-fstack-protector-strong",
             *flags, *sources, *libs, "-o", destination], env=self.env)

    def binary(self, path, factory=None):
        kind, description = (8, "bundle") if factory else (2, "executable")
        final = path.read_bytes()
        layout = code_directory(final, kind)
        if factory:
            layout = bind_bundle_info(path, layout, path.parent / "Info.plist")
            final = path.read_bytes()
        start, size, hashes, pages, image_id = layout

        def page_hashes_match(data):
            return all(data[pos:pos + 32] == digest for pos, digest in
                       signature_pages(data, start, hashes, pages, struct.unpack_from(">I", data, start + 32)[0]))

        require(page_hashes_match(final), "Linker ad-hoc signature failed page verification")
        limit = struct.unpack_from(">I", final, start + 32)[0]
        changed = bytearray(final)
        changed[limit - 1] ^= 1
        require(not page_hashes_match(changed), "Tampered signed page accepted")
        file_type = run(["file", "-b", path], capture_output=True, text=True).stdout.strip()
        require(file_type.startswith(f"Mach-O 64-bit arm64e (caps: PAC00) {description}"), file_type)
        if factory:
            symbols = run(["llvm-nm-14", "-g", "--defined-only", path], capture_output=True, text=True).stdout
            require(any(line.split()[-1:] == ["_" + factory] for line in symbols.splitlines()),
                    "AudioServerPlugIn factory export is missing")
        else:
            for command, length, offset in load_commands(final):
                if command == 0x80000028:  # LC_MAIN
                    require(length == 24 and 0 < struct.unpack_from("<Q", final, offset + 8)[0] < limit,
                            "Invalid LC_MAIN entry offset")
                    break
            else:
                raise ValueError("Missing LC_MAIN")
        self.binaries[path.relative_to(self.payload).as_posix()] = {
            "format": f"Mach-O 64-bit arm64e (caps: PAC00) {description}",
            "cdhash": hashlib.sha256(final[start:start + size]).hexdigest()[:40],
            "hash_page_bytes": 4096, "signed_pages": pages, "macho_uuid": image_id,
            "sha256": sha(path), "tamper_control": "rejected",
            **({"factory": factory, "info_plist_bound": True} if factory else {}),
        }

    def plugin(self, name, factory, identifier, factory_id, sources, frameworks, **properties):
        bundle = self.payload / (name + ".driver")
        bundle.mkdir()
        exe = bundle / name
        info = plistlib.dumps(dict(
            CFBundleIdentifier=identifier, CFBundleExecutable=name, CFBundleName=name,
            CFBundlePackageType="BNDL", CFBundleVersion="1", MinimumOSVersion="27.0",
            CFBundleSupportedPlatforms=["iPhoneOS"], CFPlugInFactories={factory_id: factory},
            CFPlugInTypes={"443ABAB8-E7B3-491A-B985-BEB9187030DB": [factory_id]}, **properties))
        (bundle / "Info.plist").write_bytes(info)
        self.target(sources, exe, frameworks, factory)
        self.binary(exe, factory)

    def launchd(self, label, program, **properties):
        name = label + ".plist"
        job = dict(Label=label, ProgramArguments=[f"/usr/libexec/{program}"], RunAtLoad=True,
                   KeepAlive={"SuccessfulExit": False}, ThrottleInterval=3, UserName="root",
                   Umask=0o077, ProcessType="Interactive", **properties)
        encoded = plistlib.dumps(job)
        (self.payload / name).write_bytes(encoded)
        manifest = {"LaunchDaemons": {"/System/Library/LaunchDaemons/" + name: job}}
        path = self.payload / "launchd-cache.plist"
        path.write_bytes(plistlib.dumps(manifest, fmt=plistlib.FMT_BINARY))
        require(plistlib.loads(path.read_bytes())["LaunchDaemons"].popitem()[1] == plistlib.loads(encoded),
                "Launchd cache entry differs from its plist")

    def finish(self, tests, scope, **details):
        hashes = sorted(bytes.fromhex(entry["cdhash"]) for entry in self.binaries.values())
        require(hashes and len(set(hashes)) == len(hashes), "Expected distinct owner CDHashes")
        module_id = uuid.uuid5(uuid.NAMESPACE_URL, "Dodge/iPadOS27/" + b"".join(hashes).hex())
        trust = self.payload / "owner-trust.bundle"
        # Format-2 bundle table, then a TrustCache v2 module with SHA-256 records.
        trust.write_bytes(struct.pack("<III16sI", 1, 8, 2, module_id.bytes, len(hashes)) +
                          b"".join(code + bytes([2, 0, 0, 0]) for code in hashes))
        data = trust.read_bytes()
        modules, offset = struct.unpack_from("<II", data)
        version, identifier, count = struct.unpack_from("<I16sI", data, offset)
        records = list(struct.iter_unpack("<20s4B", data[offset + 24:]))
        require((modules, offset, version, identifier, count) == (1, 8, 2, module_id.bytes, len(hashes)) and
                records == [(code, 2, 0, 0, 0) for code in hashes], "Owner TrustCache readback failed")
        manifest = {"trust_cache_version": version, "module_uuid": str(module_id), "entries": len(records),
                    "hash_page_bytes": 4096, "sha256": sha(trust),
                    "cdhashes": {name: entry["cdhash"] for name, entry in self.binaries.items()}}
        if len(hashes) == 1:
            manifest["cdhash"] = hashes[0].hex()
        write_json(self.payload / "trust.json", manifest)

        # Use immutable content-addressed artifacts so a failed or concurrent rebuild
        # cannot invalidate an existing public report.
        files = {path.relative_to(self.payload).as_posix(): sha(path)
                 for path in sorted(self.payload.rglob("*")) if path.is_file()}
        release_id = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
        release = self.build / release_id
        try:
            self.payload.rename(release)
        except OSError:
            require(release.is_dir() and files == {
                path.relative_to(release).as_posix(): sha(path)
                for path in sorted(release.rglob("*")) if path.is_file()}, "Existing artifact directory differs")
        result = dict(result="PASS", target=TARGET, hardware_tested=False, scope=scope, sdk=self.sdk_info,
                      linker=LLD_RELEASE if self.linker == (METAL / "llvm24/usr/lib/llvm-24/bin/ld64.lld")
                      else self.linker.name,
                      artifacts=release.relative_to(ROOT).as_posix(), files=files, arm64e_binaries=self.binaries,
                      owner_trust_cache=manifest, host_tests=tests, **details)
        serialized = json.dumps(result, indent=2) + "\n"
        require("/home/" not in serialized, "Unsanitized public report")
        report = self.stage / self.report.name
        report.write_text(serialized)
        report.replace(self.report)
        print(f"PASS {self.source.name}: {len(self.binaries)} PAC00 Mach-O, 4 KiB signatures, "
              f"{len(hashes)} trust entries, {tests['passed']}/{tests['total']} ASan/UBSan tests. Hardware untested.")

    def host(self, group, sources, objects=(), include=()):
        executable = self.stage / ("host-" + group)
        run(["clang++-14", "-std=c++17", "-fblocks", *HOST_FLAGS, "-no-pie", "-pthread",
             f'-DDODGE_TEST_{group.upper()}', *include, ROOT / "tests/DodgeUserspaceAddons27Test.cpp",
             *sources, *objects, "-o", executable], env=self.env)
        output = run([executable], env={**self.env, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                                       "UBSAN_OPTIONS": "halt_on_error=1"}, capture_output=True, text=True).stdout
        cases = [line[5:] for line in output.splitlines() if line.startswith("PASS ")]
        require(cases and len(set(cases)) == len(cases), "No distinct host test results")
        return {"sanitizers": ["address", "undefined"], "passed": len(cases), "total": len(cases), "cases": cases}


def build_args(description):
    import argparse

    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--sdk", type=Path, help="Use an existing staged iPhoneOS 27.0 SDK")
    parser.add_argument("--linker", type=Path, help="Use an existing ld64.lld with arm64e fixups")
    return parser.parse_args()


def host_audio_include(build):
    host = build.stage / "headers/CoreAudio"
    host.mkdir(parents=True)
    sdk_headers = build.sdk / "System/Library/Frameworks/CoreAudio.framework/Headers"
    for name in ("AudioHardwareBase.h", "AudioServerPlugIn.h"):
        source = (sdk_headers / name).read_text()
        # Use Clang nullability keywords without Darwin cdefs aliases on Linux.
        (host / name).write_text(source.replace("__nullable", "_Nullable").replace("__nonnull", "_Nonnull"))
    return ["-I", host.parent, "-I", ROOT / "userspace/DodgeAudioHal27/host",
            "-Wno-nullability-completeness", "-Wno-availability"]
