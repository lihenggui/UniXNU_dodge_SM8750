#!/usr/bin/env python3
"""Build a Dodge 24A446 GPT disk image from raw APFS roots and an offline Data seed.

Each root partition starts with the unmodified APFS image. Its VROOT01
envelope follows at the next logical sector. The ESP manifest describes the
byte ranges a boot loader must use. The optional reference boot image is
carried as a file in the ESP.
"""
# SPDX-License-Identifier: BSD-2-Clause-Patent

import argparse
from dataclasses import dataclass
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import uuid
import zlib

sys.dont_write_bytecode = True
import build_dodge_data_addon27 as addon

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = addon.REFERENCE
CORE = REFERENCE / "sources/UniXNU"
VROOT = CORE / "kits/VerifiedRoot"
sys.path.insert(0, str(CORE / "kits/XnuPrelink"))
from prepare_data_image import compare_inventory, validate_inventory

REPORT = ROOT / "reports/public/ipados27-usb-disk-layout.json"
BUILD = "24A446"
ADDON_DIR = Path("build/ipados27-dodge-data-addon")
APFS_TOOLS = Path("build/ipados27-qemu-apfs-tools")
POLICIES = Path("build/ipados27-production-kernel/owner-policy")
MANIFEST = "usb-disk-manifest.json"
BOOT = "dodge-usb-boot.img"
ASSETS = (addon.IMAGE, addon.TRUST, addon.LAUNCHD)
MIB = 1 << 20
MIN_DISK_BYTES = 32_000_000_000
FIXED_TIME = 1735689600
DEV = Path("/dev")
SYS = Path("/sys")
# UniXNU/profiles/os/ipados-27.0.1-24A446/profile.toml, [root].
ROOT_PINS = {
    "OS": ("2F8E6EED-68D5-4261-B8A3-12571BAA2DD4",
           "8a12cdad43f8f0d33dadcf01a800a560222baf40c05f71374c460ba57ba3a739"),
    "SystemOS": ("F914C62A-AD00-47C6-8281-5746291C339A",
                 "d5b4873d35c85f96eaafaa31c59602b485afe33b5067eff1af67ba31204cdb4a"),
}
EFI_TYPE = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")
APFS_TYPE = uuid.UUID("7c3457ef-0000-11aa-aa11-00306543ecac")
READ_ONLY = 1 << 60
NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "UniXNU/dodge/24A446/USB")
GPT_HEADER = struct.Struct("<8sIIIIQQQQ16sQIII")
GPT_ENTRY = struct.Struct("<16s16sQQQ72s")
GPT_COUNT = 128
GPT_ARRAY_BYTES = GPT_COUNT * GPT_ENTRY.size
VROOT_HEADER = struct.Struct("<8s4I2Q16s32s32s32sQ")
BLKSSZGET = 0x1268
BLKGETSIZE64 = 0x80081272


def require(condition, message):
    if not condition:
        raise ValueError(message)


def aligned(value, boundary):
    return ((value + boundary - 1) // boundary) * boundary


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def run(*args, env=None, quiet=False):
    proc = subprocess.run(args, env=env, capture_output=True, text=True)
    if proc.returncode or (quiet and (proc.stdout or proc.stderr)):
        raise ValueError(f"{Path(args[0]).name} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout


def in_dev(path):
    return path == DEV or DEV in path.parents


def input_path(path):
    path = Path(os.path.abspath(path))
    require(not in_dev(path), "Refusing input under /dev")
    path = path.resolve()
    require(not in_dev(path), "Refusing input under /dev")
    return path


def regular(path):
    path = input_path(path)
    require(path.is_file(), f"Expected a regular input file: {path.name}")
    return path


def read_exact(stream, length):
    value = stream.read(length)
    require(len(value) == length, "Unexpected end of image")
    return value


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def hash_region(stream, offset, length):
    stream.seek(offset)
    sha = hashlib.sha256()
    while length:
        chunk = read_exact(stream, min(MIB, length))
        sha.update(chunk)
        length -= len(chunk)
    return sha.hexdigest()


@dataclass(frozen=True)
class BlockTarget:
    path: Path
    rdev: int
    size: int
    sector: int


def target_path(path, allow=False, confirm=False, *, sysfs=SYS):
    """Inspect an output without opening it or trusting a device's filename."""
    requested = Path(os.path.abspath(path))
    if in_dev(requested):
        require(allow and confirm, "Refusing /dev output without both block-device flags")
    resolved = requested.resolve()
    if in_dev(resolved):
        require(allow and confirm, "Refusing /dev output without both block-device flags")
    try:
        info = resolved.stat()
    except FileNotFoundError:
        info = None
    if in_dev(resolved) or (info and stat.S_ISBLK(info.st_mode)):
        require(allow and confirm, "Refusing block output without both block-device flags")
        require(info and stat.S_ISBLK(info.st_mode), "Expected an existing block device")
        number = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        node = (sysfs / "dev/block" / number).resolve(strict=True)
        require(sysfs / "devices" in node.parents and not (node / "partition").exists()
                and (node / "dev").read_text().strip() == number, "Expected a whole sysfs block disk")
        removable_flag = node / "removable"
        removable = removable_flag.is_file() and removable_flag.read_text().strip() == "1"
        usb = any((parent / "subsystem").resolve() == sysfs / "bus/usb"
                  for parent in node.parents if sysfs / "devices" in parent.parents)
        require(removable or usb, "Sysfs did not identify a removable or USB disk")
        return BlockTarget(resolved, info.st_rdev, int((node / "size").read_text()) * 512,
                           int((node / "queue/logical_block_size").read_text()))
    require(not requested.is_symlink() and info is None, "Output must be a new regular file")
    require(resolved.parent.is_dir(), "Output directory must exist")
    return resolved


def publish_block(image, target, partitions):
    # O_EXCL rejects disks with mounted or otherwise claimed partitions on Linux.
    flags = os.O_RDWR | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(target.path, flags)
    with os.fdopen(fd, "r+b") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISBLK(info.st_mode) and info.st_rdev == target.rdev,
                "Block output identity changed")
        sector, = struct.unpack("=I", fcntl.ioctl(fd, BLKSSZGET, bytes(4)))
        size, = struct.unpack("=Q", fcntl.ioctl(fd, BLKGETSIZE64, bytes(8)))
        require((size, sector) == (target.size, target.sector), "Block output geometry changed")
        with image.open("rb") as source:
            require(os.fstat(source.fileno()).st_size == size, "Verified image size changed")
            shutil.copyfileobj(source, stream, MIB)
        stream.flush()
        os.fsync(fd)
        verify_disk(stream, sector, partitions, size)


@dataclass
class Partition:
    name: str
    type_guid: uuid.UUID
    bytes: int
    attributes: int = 0
    first: int = 0
    last: int = 0
    guid: uuid.UUID | None = None
    sha256: str = ""

    def describe(self):
        return dict(name=self.name, type_guid=str(self.type_guid), partition_guid=str(self.guid),
                    first_lba=self.first, last_lba=self.last, bytes=self.bytes,
                    read_only=bool(self.attributes & READ_ONLY))


def layout(parts, sector, minimum, identity, exact=None):
    require(sector in (512, 4096), "Unsupported logical sector size")
    cursor = MIB
    for part in parts:
        part.bytes = aligned(part.bytes, sector)
        part.first = cursor // sector
        part.last = part.first + part.bytes // sector - 1
        cursor = aligned(cursor + part.bytes, MIB)
    required = (parts[-1].last + 1) * sector + aligned(GPT_ARRAY_BYTES, sector) + sector
    size = max(aligned(minimum, sector), aligned(required, MIB)) if exact is None else exact
    require(size >= max(minimum, required) and size % sector == 0, "Disk geometry cannot fit the GPT layout")
    disk_id = uuid.uuid5(NAMESPACE, json_bytes([sector, size, identity]).decode())
    for part in parts:
        part.guid = uuid.uuid5(disk_id, part.name)
    return size, disk_id


def protective_mbr(sector, last):
    mbr = bytearray(sector)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\x02\0", 0xee, b"\xff" * 3,
                     1, min(last, 0xffffffff))
    mbr[510:512] = b"\x55\xaa"
    return mbr


def write_gpt(stream, sector, size, disk_id, parts):
    last = size // sector - 1
    array_sectors = GPT_ARRAY_BYTES // sector
    array = bytearray(GPT_ARRAY_BYTES)
    for index, part in enumerate(parts):
        GPT_ENTRY.pack_into(array, index * GPT_ENTRY.size, part.type_guid.bytes_le, part.guid.bytes_le,
                            part.first, part.last, part.attributes, part.name.encode("utf-16-le"))
    stream.seek(0)
    stream.write(protective_mbr(sector, last))
    for own, other, entries in ((1, last, 2), (last, 1, last - array_sectors)):
        header = bytearray(sector)
        GPT_HEADER.pack_into(header, 0, b"EFI PART", 0x10000, GPT_HEADER.size, 0, 0, own, other,
                             2 + array_sectors, last - array_sectors - 1, disk_id.bytes_le,
                             entries, GPT_COUNT, GPT_ENTRY.size, zlib.crc32(array))
        struct.pack_into("<I", header, 16, zlib.crc32(header[:GPT_HEADER.size]))
        stream.seek(entries * sector)
        stream.write(array)
        stream.seek(own * sector)
        stream.write(header)


def verify_gpt(stream, sector, size, parts):
    last = size // sector - 1
    count = GPT_ARRAY_BYTES // sector
    stream.seek(0)
    require(read_exact(stream, sector) == protective_mbr(sector, last), "Invalid protective MBR")
    copies = []
    for own, other, entries in ((1, last, 2), (last, 1, last - count)):
        stream.seek(own * sector)
        header = bytearray(read_exact(stream, sector))
        magic, version, width, crc, reserved, current, alternate, first, end, disk, table, n, step, table_crc = (
            GPT_HEADER.unpack_from(header))
        require((magic, version, width, reserved) == (b"EFI PART", 0x10000, GPT_HEADER.size, 0),
                "Invalid GPT header format")
        struct.pack_into("<I", header, 16, 0)
        require(zlib.crc32(header[:width]) == crc, "Invalid GPT header CRC32")
        require((current, alternate, first, end, table, n, step)
                == (own, other, 2 + count, last - count - 1, entries, GPT_COUNT, GPT_ENTRY.size)
                and any(disk), "Invalid GPT geometry")
        stream.seek(table * sector)
        array = read_exact(stream, GPT_ARRAY_BYTES)
        require(zlib.crc32(array) == table_crc, "Invalid GPT array CRC32")
        copies.append((disk, array))
    require(copies[0] == copies[1], "GPT copies differ")
    previous = first - 1
    for row, part in zip(GPT_ENTRY.iter_unpack(copies[0][1]), parts):
        kind, identity, start, stop, flags, label = row
        require(previous < start <= stop <= end and start * sector % MIB == 0,
                "Overlapping, out-of-bounds or unaligned GPT partition")
        require((kind, identity, start, stop, flags, label.decode("utf-16-le").rstrip("\0"))
                == (part.type_guid.bytes_le, part.guid.bytes_le, part.first, part.last, part.attributes,
                    part.name), "GPT partition differs from planned layout")
        previous = stop
    require(not any(copies[0][1][len(parts) * GPT_ENTRY.size:]), "Unexpected extra GPT entries")


def verify_disk(stream, sector, parts, size):
    verify_gpt(stream, sector, size, parts)
    for part in parts:
        require(hash_region(stream, part.first * sector, part.bytes) == part.sha256,
                f"{part.name} partition SHA-256 readback mismatch")


def asset_sources(directory):
    """Accept the addon producer's stage layout and a flat exported layout."""
    directory = input_path(directory)
    paths = {addon.IMAGE: regular(directory / addon.IMAGE)}
    for name in (addon.TRUST, addon.LAUNCHD):
        outside = directory / name
        stage = directory / addon.STAGE / name
        paths[name] = regular(outside if outside.exists() or outside.is_symlink() else stage)
    return paths


def stage_assets(directory, esp):
    for name, source in asset_sources(directory).items():
        shutil.copyfile(source, esp / name)
    records = {name: (mode, payload) for name, mode, payload in addon.read_addon((esp / addon.IMAGE).read_bytes())}
    for name in (addon.TRUST, addon.LAUNCHD):
        require(records.get(name) == (0o644, (esp / name).read_bytes()),
                f"{name} differs from the merged addon")
    signatures = []
    for component in addon.BINARIES.values():
        for name, kind in component.items():
            require(name in records and records[name][0] == 0o755, f"Missing signed addon binary: {name}")
            data = records[name][1]
            info = records[addon.info_path(name)][1] if kind == addon.MH_BUNDLE else None
            signatures.append(addon.verify_binary(data, kind, info).cdhash)
    hashes = addon.read_trust((esp / addon.TRUST).read_bytes())
    require(len(hashes) == 6 and sorted(signatures) == hashes, "Trust cache does not match six signed binaries")
    jobs = addon.read_plist((esp / addon.LAUNCHD).read_bytes())
    require(isinstance(jobs, dict) and set(jobs) == {"LaunchDaemons"}
            and isinstance(jobs["LaunchDaemons"], dict), "Invalid merged launchd cache")
    # Reuse the addon's installed-path and daemon validation.
    staged = esp.parent / "launchd-validation"
    for _, executable in addon.DAEMONS.values():
        addon.write_file(staged, executable, records[executable][1], 0o755)
    require(addon.merge_launchd(jobs["LaunchDaemons"].items(), staged, installed=True) == jobs,
            "Invalid merged launchd jobs")
    return len(hashes)


def apfs_tools(directory):
    return {
        "reader": regular(directory / "apfs-data-verify"),
        "writer": regular(directory / "apfs-data-build"),
        "checker": regular(directory / "apfsprogs-apple-signature/apfsck/apfsck"),
    }


def read_data(tools, image, blobs):
    blobs.mkdir()
    volume, *entries = map(json.loads, run(tools["reader"], image, blobs).splitlines())
    require(volume["kind"] == "volume", "Data inventory missing volume metadata")
    for entry in entries:
        path = entry["path"]
        require(path == "Data" or path.startswith("Data/"), "Invalid Data inventory prefix")
        entry["path"] = path[5:]
    validate_inventory(entries, blobs)
    return volume, entries


def data_profile(volume):
    return dict(schema_version=1, product="iPad17,3", build=BUILD, size_bytes=volume["bytes"],
                fixed_time_ns=FIXED_TIME * 10**9,
                container_uuid=str(uuid.UUID(hex=volume["container_uuid_hex"])),
                volume_uuid=str(uuid.UUID(hex=volume["volume_uuid_hex"])))


def data_entry(path, mode, inode):
    return dict(path=path, mode=mode, inode=inode, uid=0, gid=0, bsd_flags=0, protection_class=0,
                type="directory" if stat.S_ISDIR(mode) else "file", xattrs_hex={},
                **{f"{k}_time_ns": FIXED_TIME * 10**9 for k in ("create", "mod", "access", "change")})


def build_data(tools, source, esp, firmware_source, work):
    blobs = work / "data-blobs"
    volume, entries = read_data(tools, source, blobs)
    by_path = {entry["path"]: entry for entry in entries}
    inode = max(entry["inode"] for entry in entries)
    files = {f"ngpu/{name}": esp / name for name in ASSETS}
    families = []
    if firmware_source is not None:
        tree = work / "firmware-tree"
        tree.mkdir()
        input_path(firmware_source)
        families = addon.stage_firmware(firmware_source, work / "firmware-snapshot", tree)
        files.update({f"ngpu/{path.relative_to(tree).as_posix()}": path
                      for path in (tree / "firmware").rglob("*") if path.is_file()})
    for name, source_file in sorted(files.items()):
        for parent in reversed(Path(name).parents):
            if parent == Path("."):
                continue
            path = parent.as_posix()
            if path not in by_path:
                inode += 1
                by_path[path] = data_entry(path, 0o40755, inode)
            require(by_path[path]["type"] == "directory", f"Data path is not a directory: {path}")
        require(name not in by_path or by_path[name]["type"] == "file", f"Data file conflicts with {name}")
        inode += 1
        entry = data_entry(name, 0o100644, inode)
        blob = f"inode-{inode}"
        dest = blobs / blob
        shutil.copyfile(source_file, dest)
        entry.update(blob=blob, bytes=dest.stat().st_size, sha256=digest(dest), decompressed=False)
        by_path[name] = entry
    seeded = [by_path[path] for path in sorted(by_path)]
    profile = data_profile(volume)
    spec = work / "data.json"
    spec.write_bytes(json_bytes({**profile, "entries": seeded}))
    result = work / "data.apfs"
    run(tools["writer"], spec, blobs, result)
    run(tools["checker"], "-cuw", result, quiet=True)
    readback = work / "data-readback"
    checked, actual = read_data(tools, result, readback)
    require(checked == volume, "Seeded Data volume identity or format changed")
    compare_inventory(actual, readback, seeded)
    return result, profile, families


def local_build(relative):
    local = ROOT / relative
    return local if local.exists() else REFERENCE / relative


def root_table(image, label, override):
    if override is not None:
        return regular(override)
    sidecar = image.with_name(image.name + ".vroot")
    if sidecar.exists() or sidecar.is_symlink():
        return regular(sidecar)
    return regular(local_build(POLICIES) / label / "manifest.bin")


def root_verifier(work):
    library = work / "verified-root.so"
    run("cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        "-I", VROOT / "include", VROOT / "src/verified_root.c", VROOT / "tests/openssl_provider.c",
        "-o", library, "-lcrypto")
    return library


def prepare_root(work, library, name, source, manifest, key, sector, *, fixture=False):
    volume, pinned_sha = ROOT_PINS[name]
    size = source.stat().st_size
    if not fixture:
        with source.open("rb") as stream:
            magic, block, count = struct.unpack_from("<4sIQ", read_exact(stream, 48), 32)
        require(magic == b"NXSB" and block == 4096 and count * block == size,
                f"{name} must be an exact raw APFS container")
    local = work / f"{name}.vroot"
    shutil.copyfile(manifest, local)
    facts = work / f"{name}.json"
    run(sys.executable, "-B", VROOT / "tools/verify_image.py", "--library", library, "--manifest", local,
        "--trusted-key", key, "--image", source, "--volume-uuid", volume, "--minimum-generation", "1",
        "--output", facts)
    report = json.loads(facts.read_bytes())
    require(report["image_bytes"] == size and (fixture or report["image_sha256"] == pinned_sha),
            f"{name} differs from the pinned {BUILD} image")
    return local, dict(volume_uuid=volume, image_bytes=size, image_sha256=report["image_sha256"],
                       vroot_offset_bytes=aligned(size, sector), vroot_bytes=local.stat().st_size,
                       vroot_sha256=digest(local), trusted_key_sha256=report["trusted_key_sha256"])


def esp_image(staged, path, size, sector, first):
    # One sector per cluster keeps even the compact fixtures above the FAT32
    # minimum cluster count. mcopy -m uses the fixed source timestamps.
    env = dict(os.environ, TZ="UTC", LC_ALL="C", MTOOLSRC="/nonexistent")
    with path.open("xb") as stream:
        stream.truncate(size)
    run("mkfs.fat", "--invariant", "-F", "32", "-S", str(sector), "-s", "1", "-h", str(first),
        "-n", "UNIXNU_EFI", path, env=env)
    names = sorted(staged.iterdir())
    for source in names:
        os.utime(source, (FIXED_TIME, FIXED_TIME))
    run("mcopy", "-m", "-i", path, *names, "::/", env=env)


def verify_esp(image, offset, staged, work):
    readback = work / "esp-readback"
    readback.mkdir()
    image_at_offset = f"{image}@@{offset}"
    env = dict(os.environ, TZ="UTC", LC_ALL="C", MTOOLSRC="/nonexistent")
    for source in sorted(staged.iterdir()):
        run("mcopy", "-i", image_at_offset, f"::/{source.name}", readback / source.name, env=env)
        require(digest(readback / source.name) == digest(source), f"ESP readback differs: {source.name}")


def place_partition(disk, part, sector, components):
    """Copy payloads with zero-filled gaps and verify the source and partition digests."""
    partition_hash = hashlib.sha256()
    zeroes = bytes(MIB)
    start = part.first * sector
    cursor = 0
    for path, offset, size, expected in components:
        require(cursor <= offset and offset + size <= part.bytes, "Invalid partition component extent")
        partition_hash.update(zeroes[:offset - cursor])
        disk.seek(start + offset)
        sha = hashlib.sha256()
        with path.open("rb") as source:
            require(os.fstat(source.fileno()).st_size == size, "Payload size changed during build")
            while size:
                chunk = read_exact(source, min(MIB, size))
                if chunk != zeroes[:len(chunk)]:
                    disk.write(chunk)
                else:
                    disk.seek(len(chunk), os.SEEK_CUR)
                sha.update(chunk)
                partition_hash.update(chunk)
                size -= len(chunk)
            cursor = disk.tell() - start
        require(sha.hexdigest() == expected, f"Input changed during build: {path.name}")
    partition_hash.update(zeroes[:part.bytes - cursor])
    part.sha256 = partition_hash.hexdigest()


def segment(path, offset=0):
    return path, offset, path.stat().st_size, digest(path)


def make_image(work, image, sources, addon_dir, tools, *, sector=512, boot=None, firmware_source=None,
               tables=None, trusted_key=None, fixture=False, disk_size=None):
    require(sector in (512, 4096), "Unsupported logical sector size")
    esp = work / "esp"
    esp.mkdir()
    count = stage_assets(addon_dir, esp)
    if boot is not None:
        shutil.copyfile(regular(boot), esp / BOOT)
    files = {path.name: {"bytes": path.stat().st_size, "sha256": digest(path)} for path in sorted(esp.iterdir())}
    roots = {name: regular(sources[name]) for name in ROOT_PINS}
    tables = tables or {}
    policies = {name: root_table(path, name, tables.get(name)) for name, path in roots.items()}
    key_source = trusted_key if trusted_key is not None else policies["OS"].parent / "trusted-key.bin"
    key = work / "trusted-key.bin"
    shutil.copyfile(regular(key_source), key)
    library = root_verifier(work)
    root_parts, root_info = {}, {}
    for name, source in roots.items():
        table, facts = prepare_root(work, library, name, source, policies[name], key, sector, fixture=fixture)
        root_info[name] = facts
        root_parts[name] = [(source, 0, facts["image_bytes"], facts["image_sha256"]),
                            (table, facts["vroot_offset_bytes"], facts["vroot_bytes"], facts["vroot_sha256"])]
    data, data_info, families = build_data(tools, regular(sources["Data"]), esp, firmware_source, work)
    data_segment = segment(data)
    # Reserve at least 70,000 sectors for FAT32 and room for the payload,
    # manifest, and FAT tables even when supplied with a large boot image.
    fat_size = aligned(max(70_000 * sector, sum(item["bytes"] for item in files.values()) * 2 + MIB), MIB)
    parts = [Partition("UNIXNU_EFI", EFI_TYPE, fat_size)]
    parts.extend(Partition(f"iPadOS27-{name}", APFS_TYPE, info["vroot_offset_bytes"] + info["vroot_bytes"], READ_ONLY)
                 for name, info in root_info.items())
    parts.append(Partition("iPadOS27-Data", APFS_TYPE, data_segment[2]))
    identity = [files, root_info, data_segment[3]]
    size, disk_id = layout(parts, sector, 0 if fixture else MIN_DISK_BYTES, identity, exact=disk_size)
    manifest = {
        "schema_version": 1, "device": "dodge", "soc": "SM8750", "build": BUILD,
        "logical_sector_bytes": sector, "disk_bytes": size, "disk_guid": str(disk_id),
        "storage": {"boot_media": "external USB", "internal_ufs_required": False,
                    "internal_ufs_fallback": False},
        "partitions": [
            dict(parts[0].describe(), filesystem="FAT32", files=files),
            *(dict(part.describe(), filesystem="APFS" if not fixture else "synthetic root",
                   **facts) for part, facts in zip(parts[1:3], root_info.values())),
            dict(parts[3].describe(), filesystem="APFS", container_uuid=data_info["container_uuid"],
                 volume_uuid=data_info["volume_uuid"], image_sha256=data_segment[3],
                 addon_directory="/private/var/ngpu", firmware_families=families),
        ],
    }
    (esp / MANIFEST).write_bytes(json_bytes(manifest))
    fat = work / "esp.fat32"
    esp_image(esp, fat, fat_size, sector, parts[0].first)
    payloads = [[segment(fat)], *root_parts.values(), [data_segment]]
    with image.open("x+b") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.truncate(size)
        write_gpt(stream, sector, size, disk_id, parts)
        for part, components in zip(parts, payloads):
            place_partition(stream, part, sector, components)
        stream.flush()
        verify_disk(stream, sector, parts, size)
        os.fsync(stream.fileno())
    verify_esp(image, parts[0].first * sector, esp, work)
    return manifest, parts, count


# Public anchor and detached signatures for the two synthetic byte strings
# below. The throwaway signing key is not used by the builder.
FIXTURE_ANCHOR = bytes.fromhex(
    "56524f4f544b4559a2e8b13f016fe8c9ffd4432b0f6c82f05daabceba1e7280ad44be8a33199d6afad8c6e3d3299"
    "77195824f6ffece3cdf98975bdcdc1c2eb224fad7fa09f4962c7d7ae2d520ce210e35236d459d2a4ed9eeb4c3780"
    "6ca68042497043703172cbb523999c4f5a947515bc9aa679b920342eb50c7f40e61ec27a3b329e7f920ca78c9796"
    "e007e4be13f52b0df7f06e52414191b32b7367b80cc0b0494bfc8619b74cb1668e77b080646ca9efa87073cf803f"
    "3cbce304c84dc13a6c66f55071d136aeb85cc36b903eb10e0109260d15d5792df4c1f617c79979c3a87229a3e56b"
    "94967179de887c42de3496d6d9777cdbacc3de4c7bc9b777d1f193ef68291dca0740754e0d5deae7f4a44e84fce0"
    "a8da845090dc55bc841401d6c7880238434296d84fd1455f8dd1d85276702a4ce2428626cefcc0556a30dec0e087"
    "2238f8f7f345240180ba28fde96b333ced1c8c07d8bd8bc9d94f1fbbfbac1286c1c3a74a9a6f835cfb318032633d"
    "3883f00018a0453b5d983e39c661b2d9b2e79a17e9b8323f010001"
)
FIXTURE_SIGNATURES = {
    "OS": bytes.fromhex(
        "8209f0b006ad2f7900a4ca7ed353a62d990d3d3200baf7cc76f197f4fa7770c1eeb2a14f6acd8312a31628201147"
        "8f6ef6bfbeac435c2f0c1aa2791a19c306f2a2e9742c4a0c8a8ad5bffa1148e407c763101d6535ebe3a9a29e6c5c"
        "7bafdb85857fc58ffabe0c041f55bbcc09748671d631a3481620027c0eea34dae10adaa958f2068d6e6b84ae2dae"
        "94c48472cb2157fb515d688757929d703a4c512941e9d94d07d34bdcc47fb701502e21676fd27152d54acc61eda5"
        "391ff610f584229cb0349796392992a7cb91101de7e8a27a42c796a86189ad5b8da3bafe74bee8d7b74b43da99a9"
        "6d8c4d2b4a0212fb78abcb89dbafff16ec79b5a1f2d2718941ada7272e9e26fa111a19722e3516ae85c23321c081"
        "e3cf700e08dee86f8039d45d5359f379efe8cdf8c110a91ba0ed3c9aa28280cb3d7d1cf4243e8ec37a79607c8544"
        "86a8b12e62b91402f9c9cd21f0452081079b8586f0074079d79f7bc5e804e1f35a5cb6af00c847521909bb520305"
        "08a7074ce071e0ff5f3621f36b4d1a00"
    ),
    "SystemOS": bytes.fromhex(
        "8e71241a168561c2b3da4f5915c3fc46b83bd05e14352cf69292bdce1ef2c3440489328c3f6258f7ff428d67153e"
        "49a7fcb8e12245160912b260008d1e008c689f5dbb17e5ed5444f3239fa0110e9dff86b70544991a3c5da3ef1f79"
        "d8ffcd8bfb8141179918b18e5011d703be0826a6c0b87d0eec2fd7c00196ef1262682a09e971aae742699974a781"
        "0329ec148ff47b91faf50c577988e4a865ecc96aca896ae1d1cf8389c439af2b76adad45e7841cdce11d66b56e99"
        "14f90cd90b7b28842d5833e6b5fc97953e593af504ad025f8ed118ce6ab41e447c5cfe6d09b2144ad0a024ffe9f0"
        "a40114315d058fe744d422ea4e1e9a1b083c8b7fc9034dbc5b34fdd853cdc859aadce7701a2a5b43360455d27c00"
        "ff2e2d97ea61c77ec00fa2b50f9242abde0da9551382387a100f3bfc9016930f09a14bc55cabcf39ac8329e3858b"
        "df33e2cbbec568ead7a4a04132ecf168b65ada04ae1153774c9e833c73df6a58e65eb5d0f40323aa03aee468eff3"
        "28b2cd50ca46ea9fc8fdcc62c5b186cb"
    ),
}


def fixtures(work, tools):
    work.mkdir()
    (work / "trusted-key.bin").write_bytes(FIXTURE_ANCHOR)
    images = {}
    for name, seed, repeat in (("OS", bytes(range(256)), 32), ("SystemOS", bytes(reversed(range(256))), 48)):
        payload = seed * repeat
        image = work / f"{name}.img"
        image.write_bytes(payload)
        table = b"".join(hashlib.sha256(payload[i:i + 4096]).digest() for i in range(0, len(payload), 4096))
        header = VROOT_HEADER.pack(b"VROOT01\0", 1, VROOT_HEADER.size, 4096, 0, len(payload), len(table) // 32,
                                   uuid.UUID(ROOT_PINS[name][0]).bytes, hashlib.sha256(payload).digest(),
                                   hashlib.sha256(table).digest(), hashlib.sha256(FIXTURE_ANCHOR).digest(), 1)
        image.with_name(image.name + ".vroot").write_bytes(header + FIXTURE_SIGNATURES[name] + table)
        images[name] = image
    blobs = work / "blobs"
    blobs.mkdir()
    data_uuid = uuid.uuid5(NAMESPACE, "synthetic Data volume")
    entries = [data_entry("", 0o40755, 2), data_entry("db", 0o40755, 3)]
    marker = b"Existing Data seed content\n"
    (blobs / "inode-4").write_bytes(marker)
    entries.append(dict(data_entry("db/seed-marker", 0o100600, 4), blob="inode-4", bytes=len(marker),
                        sha256=hashlib.sha256(marker).hexdigest(), decompressed=False))
    spec = work / "seed.json"
    spec.write_bytes(json_bytes(dict(schema_version=1, product="iPad17,3", build=BUILD,
                                     size_bytes=512 * MIB, fixed_time_ns=FIXED_TIME * 10**9,
                                     volume_uuid=str(data_uuid), container_uuid=str(uuid.uuid5(data_uuid, "container")),
                                     entries=entries)))
    images["Data"] = work / "seed.apfs"
    run(tools["writer"], spec, blobs, images["Data"])
    return images


def safety_controls(work):
    symlink = work / "device-alias"
    symlink.symlink_to("/dev")
    for path, allow, confirm in ((DEV / "sda", False, False), (DEV / "nvme0n1", True, False),
                                 (DEV / "nvme0n1", False, True), (symlink / "sda", False, False)):
        try:
            target_path(path, allow, confirm)
        except ValueError as error:
            require("Refusing /dev output" in str(error), "Unexpected negative control result")
        else:
            raise ValueError("Safety control allowed a /dev output")


def self_test(work, addon_dir, tools, sector, report):
    sources = fixtures(work / "fixtures", tools)
    scratch = work / "assemble"
    scratch.mkdir()
    image = work / "self-test.img"
    manifest, parts, count = make_image(scratch, image, sources, addon_dir, tools, sector=sector, fixture=True)
    safety_controls(work)
    report_data = {
        "schema_version": 1, "result": "PASS", "device": "OnePlus 13 (dodge)", "soc": "SM8750",
        "build": BUILD, "hardware_tested": False, "boot_tested": False, "partitions": len(parts),
        "gpu_metal_addon_staged": True, "trust_cache_entries": count,
        "scope": "Host test with synthetic OS and SystemOS bytes and a synthetic APFS Data seed",
        "logical_sector_bytes": sector, "disk_bytes": manifest["disk_bytes"], "disk_guid": manifest["disk_guid"],
        "checks": {"protective_mbr": True, "primary_gpt_crc32": True, "backup_gpt_crc32": True,
                   "partition_sha256_readback": True, "fat32_mcopy_readback": True,
                   "verified_root_signatures_and_blocks": True, "apfs_checker_and_readback": True,
                   "dev_and_symlink_refused": True},
        "layout": [dict(info, partition_sha256=part.sha256)
                   for info, part in zip(manifest["partitions"], parts)],
    }
    encoded = json_bytes(report_data)
    require(b"/home/" not in encoded, "Unsanitized public report")
    # Reject special files and symlinks before truncating an existing report.
    require(not report.is_symlink() and (not report.exists() or report.is_file()), "Unsafe report path")
    fd = os.open(report, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o644)
    with os.fdopen(fd, "wb") as stream:
        require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Report is not a regular file")
        stream.truncate()
        stream.write(encoded)
    return count


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--build", action="store_true", help="build a full-size image from pinned roots")
    operation.add_argument("--self-test", action="store_true", help="verify a compact fixture and publish the host report")
    parser.add_argument("--sector-size", type=int, choices=(512, 4096), default=512)
    parser.add_argument("--output", type=Path, help="new disk image file")
    parser.add_argument("--disk-size", type=int, metavar="BYTES",
                        help="exact file-image size for a target with a known capacity (minimum 32 GB)")
    parser.add_argument("--os-image", type=Path, help="original raw 24A446 OS container")
    parser.add_argument("--systemos-image", type=Path, help="original raw 24A446 SystemOS container")
    parser.add_argument("--data-image", type=Path, help="writable APFS Data seed in the repository writer format")
    parser.add_argument("--os-vroot", type=Path, help="OS VROOT01 envelope (default: image.vroot or local owner policy)")
    parser.add_argument("--systemos-vroot", type=Path, help="SystemOS VROOT01 envelope (same lookup as OS)")
    parser.add_argument("--trusted-key", type=Path, help="VROOTKEY public anchor (default: trusted-key.bin next to OS policy)")
    parser.add_argument("--addon-dir", type=Path, default=local_build(ADDON_DIR))
    parser.add_argument("--apfs-tools", type=Path, default=local_build(APFS_TOOLS), help="directory of built APFS seed tools")
    parser.add_argument("--boot-img", type=Path, help="reference boot image file to carry on the ESP")
    parser.add_argument("--firmware-source", type=Path, help="offline stock extraction for all eight firmware families")
    parser.add_argument("--allow-block-device", action="store_true", help="permit a raw block output")
    parser.add_argument("--confirm-removable", action="store_true", help="confirm the removable or USB block output")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            build_only = (args.output, args.disk_size, args.os_image, args.systemos_image, args.data_image,
                          args.os_vroot, args.systemos_vroot, args.trusted_key, args.boot_img, args.firmware_source)
            if any(value is not None for value in build_only) or args.allow_block_device or args.confirm_removable:
                parser.error("Image inputs and output options require --build")
            with tempfile.TemporaryDirectory(prefix="dodge-usb-self-test-") as temporary:
                count = self_test(Path(temporary), args.addon_dir, apfs_tools(args.apfs_tools), args.sector_size, REPORT)
        else:
            if args.output is None:
                parser.error("--build requires --output")
            target = target_path(args.output, args.allow_block_device, args.confirm_removable)
            sources = {"OS": args.os_image, "SystemOS": args.systemos_image, "Data": args.data_image}
            if None in sources.values():
                parser.error("--build requires --os-image, --systemos-image and --data-image")
            block = isinstance(target, BlockTarget)
            if block:
                require(args.disk_size is None, "Block output takes its size from the device")
                require(target.sector == args.sector_size and target.size >= MIN_DISK_BYTES,
                        "Disk must fit the image and match --sector-size")
            elif args.disk_size is not None:
                require(args.disk_size >= MIN_DISK_BYTES and args.disk_size % args.sector_size == 0,
                        "--disk-size must be at least 32 GB and a multiple of --sector-size")
            with tempfile.TemporaryDirectory(prefix=".dodge-usb-", dir=None if block else target.parent) as temporary:
                scratch = Path(temporary)
                image = scratch / "usb.img"
                _, parts, count = make_image(
                    scratch, image, sources, args.addon_dir, apfs_tools(args.apfs_tools),
                    sector=args.sector_size, boot=args.boot_img, firmware_source=args.firmware_source,
                    tables={"OS": args.os_vroot, "SystemOS": args.systemos_vroot},
                    trusted_key=args.trusted_key, disk_size=target.size if block else args.disk_size)
                if block:
                    require(target_path(args.output, True, True) == target, "Block output changed during build")
                    publish_block(image, target, parts)
                else:
                    parent = os.open(target.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
                    try:
                        os.link(image, target.name, dst_dir_fd=parent, follow_symlinks=False)
                        os.fsync(parent)
                    finally:
                        os.close(parent)
        print(f"Dodge USB disk PASS | 4 partitions | {args.sector_size}-byte logical sectors | "
              f"{count} trusted binaries | hardware_tested=false")
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, plistlib.InvalidFileException,
            subprocess.SubprocessError, zlib.error) as error:
        print(f"Dodge USB disk failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
