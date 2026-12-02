#!/usr/bin/env python3
"""Verify local Dodge firmware and publish a dedicated UniXNU Data-addon snapshot.

Use <source>/<partition>/<partition-relative path> from the manifest. The output
is a Data-volume root with private/var/ngpu/firmware/dodge and staged-manifest.json.
A subsequent run replaces the previous snapshot. Keep the output outside git.
"""

import argparse
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import struct
import sys
import unittest
import zlib


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "hardware/dodge-firmware-manifest27.json"
PUBLIC_REPORT = ROOT / "reports/public/ipados27-dodge-firmware-staging.json"
BUILD = "CPH2653_16.0.1.304(EX01)"
TARGET = "/private/var/ngpu/firmware/dodge"
FAMILIES = {
    "gpu_adreno830": "gpu",
    "video_iris_vpu35": "video",
    "wifi_peach_wcn7851": "wifi",
    "bluetooth_peach_wcn7851": "bluetooth",
    "audio_adsp_pil": "audio",
    "sensors_slpi_pil": "sensors",
    "modem_mpss_pil": "modem",
    "touch_geni_spi": "touch",
}
MAX_INPUT = 128 * 1024**2
MANIFEST_NAME = "staged-manifest.json"
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
PATH_PART = re.compile(r"[A-Za-z0-9_.-]+")
SHA256 = re.compile(r"[0-9a-f]{64}")
QCOM_HASH = 2 << 24
QCOM_TYPE_MASK = 7 << 24


class StagingError(ValueError):
    """Manifest, source, or output failed validation."""


def require(condition, message):
    if not condition:
        raise StagingError(message)


def path_parts(path):
    parts = path.split("/")
    require(all(PATH_PART.fullmatch(part) and part not in (".", "..") for part in parts),
            f"Unsafe relative path {path!r}")
    return parts


def target_parts(path):
    require(path.startswith(TARGET + "/"), f"Target outside firmware root: {path!r}")
    return path_parts(path[1:])


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def read_json(path):
    return json.loads(path.read_text(), object_pairs_hook=unique_object)


def json_bytes(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def source_path(source):
    return "/".join((source["partition"], source["path"]))


def validate_manifest(manifest):
    require(manifest["schema_version"] == 1 and manifest["stock_build"] == BUILD
            and manifest["target_root"] == TARGET, "Unexpected stock manifest identity")
    require(set(manifest["families"]) == set(FAMILIES), "Expected all eight Dodge firmware families")
    require(set(manifest["format_rules"]) == set(FORMATS), "Unexpected firmware format rules")
    for name, family in manifest["families"].items():
        directory = f"{TARGET}/{FAMILIES[name]}"
        require(family["target_directory"] == directory, f"{name}: unexpected target directory")
        files = family["files"]
        required = family["required_sets"]
        require(required and all(group and len(set(group)) == len(group) and set(group) <= files.keys()
                                 for group in required.values()), f"{name}: invalid required sets")
        pinned = {key for key, entry in files.items() if entry["digest_policy"] == "pinned-sha256"}
        require(all(pinned <= set(group) for group in required.values()),
                f"{name}: every captured pin must be required")
        targets, sources = set(), set()
        for key, entry in files.items():
            source = entry["source"]
            require(len(path_parts(source["partition"])) == 1, f"{key}: invalid stock partition")
            relative = source_path(source)
            path_parts(relative)
            target = entry["target_path"]
            target_parts(target)
            require(target.startswith(directory + "/"), f"{key}: wrong target family")
            require(target not in targets and relative not in sources, f"{key}: duplicate path")
            require(not any(target.startswith(old + "/") or old.startswith(target + "/") for old in targets),
                    f"{key}: conflicting target paths")
            targets.add(target)
            sources.add(relative)
            fmt = entry["format"]
            require(fmt in FORMATS, f"{key}: unsupported firmware format")
            minimum, maximum = entry["min_bytes"], entry["max_bytes"]
            require(type(minimum) is type(maximum) is int and 0 < minimum <= maximum <= MAX_INPUT,
                    f"{key}: invalid size bounds")
            require(entry["digest_policy"] in ("pinned-sha256", "device-extract-recorded"),
                    f"{key}: unknown digest policy")
            if entry["digest_policy"] == "pinned-sha256":
                require(SHA256.fullmatch(entry["sha256"]) and minimum == maximum,
                        f"{key}: invalid captured digest or size")
            else:
                require("sha256" not in entry, f"{key}: device extract must record its own digest")
            if fmt == "pil-mdt":
                limit = entry["split_segment_max_bytes"]
                require(relative.endswith(".mdt") and target.endswith(".mdt")
                        and type(limit) is int and 0 < limit <= MAX_INPUT,
                        f"{key}: invalid split PIL rule")
            if fmt == "geni-sefw":
                require(entry["digest_policy"] == "pinned-sha256" and SHA256.fullmatch(source["sha256"])
                        and type(source["offset"]) is int and type(source["bytes"]) is int
                        and 0 <= source["offset"] <= source["bytes"] - maximum <= MAX_INPUT
                        and source["bytes"] <= MAX_INPUT, f"{key}: invalid SPI module extent")
            if "board_nvm_suffix" in entry:
                require(fmt == "qca-nvm" and entry["board_nvm_suffix"] == r"b[0-9a-f]{2,4}"
                        and relative.endswith(".bin") and target.endswith(".bin"),
                        f"{key}: invalid board NVM rule")


def runtime_node(inventory, component, path):
    return next(node for node in inventory["components"][component]["runtime_nodes"] if node["path"] == path)


def check_manifest(manifest, root=ROOT):
    validate_manifest(manifest)
    families = manifest["families"]
    reference_names = {
        "gpu_adreno830": ["gpu-firmware"],
        "video_iris_vpu35": ["video"],
        "wifi_peach_wcn7851": ["wifi"],
        "bluetooth_peach_wcn7851": ["bluetooth"],
        "audio_adsp_pil": ["audio"],
        "sensors_slpi_pil": ["sensors", "audio"],
        "modem_mpss_pil": ["modem-gnss"],
        "touch_geni_spi": ["spi-firmware", "input"],
    }
    inventories = {}
    for family, names in reference_names.items():
        paths = [f"hardware/dodge-{name}.json" for name in names]
        require(families[family]["inventory"] == paths, f"{family}: inventory references drifted")
        for name, path in zip(names, paths):
            if name not in inventories:
                inventory = inventories[name] = read_json(root / path)
                device = inventory["device"]
                if isinstance(device, dict):
                    require(device["firmware_build"] == BUILD, f"{path}: stock build drifted")

    gpu = inventories["gpu-firmware"]
    spi = inventories["spi-firmware"]
    require(gpu["captured_version"] == spi["stock_version"] == BUILD, "Captured build drifted")
    touch = families["touch_geni_spi"]
    payload = spi["payload"]
    module = spi["source_module"]
    module_path = "uefi/" + module["path"].split("/boot-firmware/modules/uefi/", 1)[1]
    spi_path = touch["files"]["stock-spi-sefw.bin"]["source"]
    require(source_path(spi_path) == module_path and spi_path["sha256"] == module["sha256"]
            and spi_path["bytes"] == module["bytes"] and spi_path["offset"] == int(payload["module_file_offset"], 0)
            and spi_path["capture_path"] == module["path"] and spi_path["file_guid"] == module["guid"]
            and touch["independent_stock_module"] == spi["independent_stock_module_comparison"],
            "Pinned SPI module provenance drifted")

    expected = {
        ("gpu_adreno830", f'vendor{gpu["firmware"]["directory"]}/{name}'): (pin["sha256"], pin["bytes"])
        for name, pin in gpu["firmware"]["files"].items()
    }
    expected["touch_geni_spi", module_path] = (payload["sha256"], payload["bytes"])
    actual = {
        (family, source_path(entry["source"])): (entry["sha256"], entry["min_bytes"])
        for family, spec in families.items() for entry in spec["files"].values()
        if entry["digest_policy"] == "pinned-sha256"
    }
    require(actual == expected, "Captured firmware SHA-256, size, or path drifted")
    require(touch["uefi_donor_list"] == "proprietary-files.txt"
            and touch["uefi_donor_entry"] == "QcomPkg/Drivers/SPIDxe/SPIDxe.efi",
            "SPI donor provenance drifted")
    donor = [line.split() for line in (root / "proprietary-files.txt").read_text().splitlines()
             if line.endswith("  " + touch["uefi_donor_entry"])]
    require(len(donor) == 1 and SHA256.fullmatch(donor[0][0]) and donor[0][0] != module["sha256"],
            "SPI donor identity is missing or conflicts with the captured stock module")

    iris = inventories["video"]["upstream_platform_reference"]["firmware"].rsplit("/", 1)[-1]
    require(inventory_sources(families["video_iris_vpu35"]) == {f"vendor/firmware/{iris}"},
            "Iris firmware name drifted")
    wifi = inventories["wifi"]
    require(wifi["compatible"] == "qcom,cnss-peach" and wifi["supported_pci_device"] == "17cb:110e",
            "Peach WLAN identity drifted")
    bt = runtime_node(inventories["bluetooth"], "bluetooth_power", "/soc/bt_peach")
    require("qcom,peach-bt" in bt["compatible"], "Peach Bluetooth identity drifted")
    require(inventories["input"]["compatible"] == "synaptics,tcm-spi-hbp", "Touch identity drifted")

    audio = runtime_node(inventories["audio"], "adsp_lpass", "/soc/remoteproc-adsp@03000000")
    modem = runtime_node(inventories["modem-gnss"], "modem_pas_pil_mss", "/soc/remoteproc-mss@04080000")
    ssc = runtime_node(inventories["sensors"], "ssc_slpi_qmi", "/reserved-memory/adspslpi_region@9ee00000")
    require(ssc["path"] in {ref["provider"] for ref in audio["references"]["memory-region"]},
            "Shared ADSP/SLPI memory reference drifted")
    audio_sources = {f"modem/image/{name}" for name in audio["properties"]["firmware-name"]}
    modem_sources = {f"modem/image/{name}" for name in modem["properties"]["firmware-name"]}
    require(inventory_sources(families["audio_adsp_pil"]) == audio_sources
            and inventory_sources(families["modem_mpss_pil"]) == modem_sources,
            "Captured PIL firmware names drifted")
    sensors = families["sensors_slpi_pil"]
    require({source_path(sensors["files"][key]["source"]) for key in sensors["required_sets"]["shared_adspslpi"]}
            == audio_sources, "Shared SSC firmware names drifted")
    return len(expected)


def inventory_sources(family):
    return {source_path(entry["source"]) for entry in family["files"].values()}


def elf_segments(data, split=False):
    require(len(data) >= 52 and data[:4] == b"\x7fELF" and data[5:7] == b"\x01\x01",
            "Invalid or truncated little-endian ELF/MBN header")
    elf_class = data[4]
    require(elf_class == 1 or (elf_class == 2 and not split), "Unsupported ELF/MBN class")
    header = struct.Struct("<HHIIIIIHHHHHH" if elf_class == 1 else "<HHIQQQIHHHHHH")
    header_end = 16 + header.size
    require(len(data) >= header_end, "Truncated ELF/MBN file header")
    kind, machine, version, _, phoff, shoff, _, ehsize, phsize, phnum, shsize, shnum, shstr = header.unpack_from(data, 16)
    phdr = struct.Struct("<8I" if elf_class == 1 else "<II6Q")
    require(kind in (2, 3) and machine != 0 and version == 1 and ehsize == header_end,
            "Invalid ELF/MBN file header")
    require(phsize == phdr.size and 0 < phnum <= (100 if split else 1024)
            and ehsize <= phoff <= len(data) - phnum * phsize, "Invalid ELF/MBN program header table")
    require((shoff == shnum == shstr == 0) or
            (0 < shnum and shstr < shnum and shsize == (40 if elf_class == 1 else 64)
             and ehsize <= shoff <= len(data) - shsize * shnum), "Invalid ELF/MBN section header table")
    segments = []
    for index in range(phnum):
        fields = phdr.unpack_from(data, phoff + index * phsize)
        if elf_class == 1:
            typ, offset, _, _, size, memory, flags, align = fields
        else:
            typ, flags, offset, _, _, size, memory, align = fields
        require(typ != 1 or (size <= memory and (not align or align & (align - 1) == 0)),
                "Invalid ELF/MBN load segment")
        require(split or not size or offset + size <= len(data), "Truncated ELF/MBN segment")
        segments.append((typ, offset, size, flags))
    require(any(typ == 1 and size and flags & QCOM_TYPE_MASK != QCOM_HASH
                for typ, _, size, flags in segments), "ELF/MBN has no loadable data")
    return phoff + phsize * phnum, segments


def elf_image(data):
    elf_segments(data)


def pil_segments(data):
    table_end, segments = elf_segments(data, split=True)
    typ, offset, header_size, _ = segments[0]
    require(typ == offset == 0 and table_end <= header_size <= len(data), "Invalid PIL metadata header segment")
    hashes = [index for index, (_, _, size, flags) in enumerate(segments)
              if size and flags & QCOM_TYPE_MASK == QCOM_HASH]
    require(len(hashes) == 1 and hashes[0] != 0, "PIL metadata needs exactly one hash segment")
    hash_index = hashes[0]
    _, hash_offset, hash_size, _ = segments[hash_index]
    packed_hash = header_size + hash_size == len(data)
    inline_hash = header_size <= hash_offset <= len(data) - hash_size
    detached_hash = hash_offset >= len(data) and len(data) == header_size
    require(packed_hash or inline_hash or detached_hash, "Truncated PIL hash segment")
    split = any(size and offset + size > len(data) for _, offset, size, _ in segments)
    companions = {0: (header_size, False, data[:header_size])}
    if packed_hash:
        hash_offset = header_size
    hash_data = data[hash_offset:hash_offset + hash_size] if packed_hash or inline_hash else None
    companions[hash_index] = (hash_size, hash_data is None, hash_data)
    for index, (typ, offset, size, _) in enumerate(segments):
        if index in companions or typ != 1 or not size:
            continue
        require(offset >= header_size, "PIL load segment overlaps metadata")
        inline = None if split else data[offset:offset + size]
        companions[index] = (size, split, inline)
    return companions


def raw_data(data):
    require(data.count(0) != len(data) and data.count(255) != len(data), "Blank firmware data")


def raw_gpu(data):
    require(len(data) % 4 == 0, "Unaligned raw GPU microcode")
    raw_data(data)


def board_data(data):
    if data.startswith(b"\x7fELF"):
        elf_image(data)
    else:
        raw_data(data)


def peach_amss(data):
    if data.startswith(b"\x7fELF"):
        elf_image(data)
        return
    require(len(data) >= 40, "Truncated MHI/MBN boot header")
    image_id, version, _, dest, total, code, sig_ptr, sig, chain_ptr, chain = struct.unpack_from("<10I", data)
    require(image_id and version == 3 and 0 < code <= total <= len(data) - 40
            and 0 <= total - code - sig - chain < 4
            and (not sig or sig_ptr == dest + code)
            and (not chain or chain_ptr == dest + code + sig), "Invalid MHI/MBN boot header")


def qca_tlv(data):
    require(len(data) >= 4 and int.from_bytes(data[1:4], "little") == len(data) - 4, "Invalid QCA TLV length")
    return data[0], data[4:]


def qca_patch(data):
    typ, payload = qca_tlv(data)
    require(typ == 1 and len(payload) > 24, "Invalid QCA rampatch header")
    total, code = struct.unpack_from("<II", payload)
    require(0 < code <= total <= len(payload), "Invalid QCA rampatch sizes")


def qca_nvm(data):
    typ, payload = qca_tlv(data)
    if typ == 2:
        validate_nvm_tags(payload)
        return
    require(typ == 4 and payload, "Invalid QCA NVM type")
    while payload:
        require(len(payload) >= 4, "Truncated QCA NVM set")
        end = 4 + int.from_bytes(payload[1:4], "little")
        require(payload[0] == 2 and end <= len(payload), "Invalid QCA NVM set")
        validate_nvm_tags(payload[4:end])
        payload = payload[end:]


def validate_nvm_tags(data):
    require(len(data) >= 12, "Empty QCA NVM tags")
    offset = 0
    while offset < len(data):
        require(offset + 12 <= len(data), "Truncated QCA NVM tag")
        _, length = struct.unpack_from("<HH", data, offset)
        offset += 12 + length
        require(offset <= len(data), "Truncated QCA NVM tag payload")


def geni_sefw(data):
    require(len(data) >= 28, "Truncated GENI SEFW header")
    magic, version, hardware, protocol, _, _, words, words_at, configs, indexes_at, values_at = struct.unpack_from("<III8H", data)
    require(magic == 0x57464553 and version == 1 and hardware == 0x40000000 and protocol == 1
            and words and configs and words_at == 28 and words_at + 4 * words == values_at
            and values_at + 4 * configs == indexes_at and indexes_at + configs == len(data),
            "Invalid GENI SEFW header or table bounds")


def s3910_image(data):
    require(len(data) >= 8, "Truncated S3910 image")
    magic, count = struct.unpack_from("<II", data)
    table_end = 8 + 4 * count
    require(magic == 0x4818472B and 0 < count <= 256 and table_end <= len(data), "Invalid S3910 image header")
    spans = []
    for index in range(count):
        offset, = struct.unpack_from("<I", data, 8 + 4 * index)
        require(table_end <= offset <= len(data) - 36, "Truncated S3910 area descriptor")
        magic, _, _, _, size, checksum = struct.unpack_from("<I16sIIII", data, offset)
        start = offset + 36
        end = start + size
        require(magic == 0x7C05E516 and end <= len(data), "Invalid S3910 area extent")
        require(zlib.crc32(memoryview(data)[start:end]) == checksum, "S3910 area CRC32 mismatch")
        spans.append((offset, end))
    spans.sort()
    require(all(end <= start for (_, end), (start, _) in zip(spans, spans[1:])), "Overlapping S3910 areas")


FORMATS = {
    "raw-gpu": raw_gpu,
    "elf-mbn": elf_image,
    "pil-mdt": pil_segments,
    "peach-amss": peach_amss,
    "bdf-elf": elf_image,
    "bdf-board": board_data,
    "raw-data": raw_data,
    "qca-rampatch": qca_patch,
    "qca-nvm": qca_nvm,
    "geni-sefw": geni_sefw,
    "s3910-image": s3910_image,
}


@contextmanager
def open_directory(start, parts, create=False):
    """Walk relative to directory descriptors and reject all symlink components."""
    fd = os.dup(start)
    try:
        for part in parts:
            if create:
                try:
                    os.mkdir(part, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def read_file(root, relative, minimum, maximum):
    parts = path_parts(relative)
    try:
        with open_directory(root, parts[:-1]) as parent:
            fd = os.open(parts[-1], FILE_FLAGS, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode), f"{relative}: expected a regular file")
                require(minimum <= info.st_size <= maximum, f"{relative}: size outside {minimum}..{maximum} bytes")
                data = stream.read(maximum + 1)
                require(len(data) == info.st_size, f"{relative}: file size changed during read")
                return data
    except FileNotFoundError:
        return None
    except OSError as error:
        raise StagingError(f"{relative}: unsafe or unreadable source ({error.strerror})") from error


def write_file(root, parts, data):
    with open_directory(root, parts[:-1], create=True) as parent:
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            os.fchmod(stream.fileno(), 0o644)
            stream.flush()
            os.fsync(stream.fileno())


def companion_path(path, suffix):
    return path.rsplit(".", 1)[0] + "." + suffix


def collect_entry(source_fd, entry):
    source = entry["source"]
    relative, target = source_path(source), entry["target_path"]
    source_size = source.get("bytes")
    data = read_file(source_fd, relative, source_size or entry["min_bytes"], source_size or entry["max_bytes"])
    if data is None:
        return [], [relative]

    try:
        if entry["format"] == "geni-sefw":
            require(sha256(data) == source["sha256"], "SPI module SHA-256 mismatch")
            offset = source["offset"]
            data = data[offset:offset + entry["max_bytes"]]
        if entry["digest_policy"] == "pinned-sha256":
            require(sha256(data) == entry["sha256"], "pinned SHA-256 mismatch")
        segments = FORMATS[entry["format"]](data)
    except StagingError as error:
        raise StagingError(f"{relative}: {error}") from error

    blobs = [(relative, target, data, entry["digest_policy"], entry["format"])]
    missing = []
    if segments:
        for index, (size, required, inline) in segments.items():
            require(size <= entry["split_segment_max_bytes"], f"{relative}: PIL segment exceeds size limit")
            suffix = f"b{index:02d}"
            path = companion_path(relative, suffix)
            payload = read_file(source_fd, path, size, size)
            if payload is not None:
                require(inline is None or payload == inline, f"{path}: differs from inline PIL segment")
                blobs.append((path, companion_path(target, suffix), payload, "device-extract-recorded", "pil-segment"))
            elif required:
                missing.append(path)

    if "board_nvm_suffix" in entry:
        parts = path_parts(relative)
        stem = parts[-1].rsplit(".", 1)[0]
        with open_directory(source_fd, parts[:-1]) as directory:
            names = sorted(os.listdir(directory))
        for name in names:
            if re.fullmatch(re.escape(stem) + r"\." + entry["board_nvm_suffix"], name):
                path = "/".join([*parts[:-1], name])
                payload = read_file(source_fd, path, entry["min_bytes"], entry["max_bytes"])
                require(payload is not None, f"{path}: board NVM disappeared during staging")
                try:
                    qca_nvm(payload)
                except StagingError as error:
                    raise StagingError(f"{path}: {error}") from error
                blobs.append((path, companion_path(target, name.rsplit(".", 1)[1]), payload,
                              "device-extract-recorded", "qca-nvm"))
    return ([] if missing else blobs), missing


def stage_family(source, scratch, family_name, spec):
    inventory, missing = [], {}
    # Validate present files even if another required input in the family is absent.
    for key, entry in sorted(spec["files"].items()):
        blobs, absent = collect_entry(source, entry)
        if absent:
            missing[key] = absent
        for relative, target, data, policy, fmt in blobs:
            write_file(scratch, target_parts(target), data)
            inventory.append({"family": family_name, "source": relative, "target_path": target,
                              "sha256": sha256(data), "bytes": len(data), "mode": "0644",
                              "digest_policy": policy, "format": fmt})
    complete = sorted(name for name, keys in spec["required_sets"].items() if not missing.keys() & set(keys))
    if not complete:
        directory = path_parts(spec["target_directory"][1:])
        if inventory:
            with open_directory(scratch, directory[:-1]) as fd:
                shutil.rmtree(directory[-1], dir_fd=fd)
        required = {key for keys in spec["required_sets"].values() for key in keys}
        return [], [], sorted(path for key in required & missing.keys() for path in missing[key])
    return inventory, complete, []


def inspect_output(root):
    """Only an empty directory or an inventory-owned snapshot may be exchanged."""
    directories = set()

    def walk(fd, prefix):
        for name in os.listdir(fd):
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                directories.add(prefix + name)
                with open_directory(fd, [name]) as child:
                    yield from walk(child, prefix + name + "/")
            else:
                require(stat.S_ISREG(info.st_mode), f"Unsafe output entry: {prefix}{name}")
                yield prefix + name

    if not os.listdir(root):
        return
    paths = set(walk(root, ""))
    data = read_file(root, MANIFEST_NAME, 1, 4 * 1024**2)
    require(data is not None, "Output is nonempty and has no staged-manifest.json")
    try:
        old = json.loads(data, object_pairs_hook=unique_object)
        require(old["schema_version"] == 1 and old["stock_build"] == BUILD and old["target_root"] == TARGET,
                "Output inventory has the wrong identity")
        expected = {"/".join(target_parts(entry["target_path"])) for entry in old["files"]}
    except (KeyError, TypeError, ValueError) as error:
        raise StagingError("Invalid existing output inventory") from error
    require(paths == expected | {MANIFEST_NAME}, "Output contains files outside its inventory or an incomplete snapshot")
    owned_directories = {str(parent) for name in expected for parent in Path(name).parents if parent != Path(".")}
    require(directories == owned_directories, "Output contains directories outside its inventory")


def rename_snapshot(parent, scratch, output, existing):
    # Linux renameat2 publishes a complete tree in one operation, including on reruns.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    require(rename is not None, "Atomic snapshot publication requires Linux renameat2")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    flag = 2 if existing else 1  # RENAME_EXCHANGE / RENAME_NOREPLACE
    if rename(parent, os.fsencode(scratch), parent, os.fsencode(output), flag):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), output)


def publish(manifest, requested, source, parent, output, allow_partial):
    # Serialize publishers sharing an output parent. The lock needs no sidecar file.
    fcntl.flock(parent, fcntl.LOCK_EX)
    try:
        info = os.stat(output, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        info = None
    if info is not None:
        require(stat.S_ISDIR(info.st_mode), "Unsafe output root: expected a real directory")
        with open_directory(parent, [output]) as old:
            inspect_output(old)
    scratch = ".dodge-firmware-" + secrets.token_hex(16)
    os.mkdir(scratch, 0o700, dir_fd=parent)
    published = False
    try:
        with open_directory(parent, [scratch]) as fd:
            inventory, complete, missing = [], {}, {}
            for family in requested:
                files, sets, absent = stage_family(source, fd, family, manifest["families"][family])
                if sets:
                    inventory.extend(files)
                    complete[family] = sets
                else:
                    missing[family] = absent
            if missing and (not allow_partial or not complete):
                details = "; ".join(f"{name}: {', '.join(paths)}" for name, paths in missing.items())
                raise StagingError(f"Missing required firmware: {details}")
            result = {"schema_version": 1, "stock_build": BUILD, "target_root": TARGET,
                      "requested_families": requested, "staged_families": complete,
                      "missing_families": missing, "hardware_tested": False,
                      "files": sorted(inventory, key=lambda item: item["target_path"])}
            write_file(fd, [MANIFEST_NAME], json_bytes(result))

        # Do not replace a destination independently changed while this run prepared its tree.
        try:
            current = os.stat(output, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            current = None
        require(directory_identity(info) == directory_identity(current), "Output changed during staging")
        if info is not None:
            with open_directory(parent, [output]) as old:
                inspect_output(old)
        rename_snapshot(parent, scratch, output, info is not None)
        published = True
        return result
    finally:
        if not published or info is not None:
            shutil.rmtree(scratch, dir_fd=parent)


def directory_identity(info):
    if info is not None:
        return info.st_dev, info.st_ino, info.st_ctime_ns
    return None


def stage(manifest, source, output, families=None, allow_partial=False):
    validate_manifest(manifest)
    requested = sorted(FAMILIES if families is None else set(families))
    require(requested and set(requested) <= FAMILIES.keys(), "Unknown or empty firmware family selection")
    source, output = Path(source).absolute(), Path(output).absolute()
    require(source.anchor == output.anchor == "/" and ".." not in source.parts and ".." not in output.parts,
            "Unsafe source or output traversal")
    require(output != Path("/") and source != output and output not in source.parents and source not in output.parents,
            "Source and output must be separate directory trees")
    root = os.open("/", DIR_FLAGS)
    try:
        with open_directory(root, source.parts[1:]) as source_fd:
            with open_directory(root, output.parts[1:-1], create=True) as parent:
                return publish(manifest, requested, source_fd, parent, output.name, allow_partial)
    finally:
        os.close(root)


def self_test(manifest, report_path=PUBLIC_REPORT):
    pinned = check_manifest(manifest)
    sys.dont_write_bytecode = True
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), pattern="test_stage_dodge_firmware27.py")
    results = unittest.TextTestRunner(verbosity=1).run(suite)
    require(results.testsRun > 0 and results.wasSuccessful() and not results.skipped
            and not results.expectedFailures, "Synthetic firmware staging suite failed")
    report = {"schema_version": 1, "result": "PASS", "scope": "Host synthetic fixtures and captured inventory comparison",
              "stock_build": BUILD, "hardware_tested": False, "families": sorted(FAMILIES),
              "pinned_firmware_entries": pinned, "tests_run": results.testsRun,
              "tests_passed": results.testsRun}
    report_path.write_bytes(json_bytes(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--check-manifest", action="store_true")
    modes.add_argument("--stage", action="store_true")
    modes.add_argument("--self-test", action="store_true")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--families", nargs="+", action="extend", choices=tuple(FAMILIES))
    parser.add_argument("--allow-partial", action="store_true", help="publish only complete requested families")
    args = parser.parse_args(argv)
    if args.stage:
        if args.source is None or args.output is None:
            parser.error("--stage requires --source and --output")
    elif args.source is not None or args.output is not None or args.families is not None or args.allow_partial:
        parser.error("staging options require --stage")

    try:
        manifest = read_json(MANIFEST)
        if args.check_manifest:
            pinned = check_manifest(manifest)
            print(f"PASS: {len(FAMILIES)} families, {pinned} captured firmware pins match")
        elif args.stage:
            check_manifest(manifest)
            result = stage(manifest, args.source, args.output, args.families, args.allow_partial)
            print(f"Staged {len(result['files'])} files across {len(result['staged_families'])} families")
            if result["missing_families"]:
                print("Skipped incomplete families: " + ", ".join(result["missing_families"]))
        else:
            report = self_test(manifest)
            print(f"PASS: {report['tests_passed']}/{report['tests_run']} host tests, "
                  f"{len(FAMILIES)} families, {report['pinned_firmware_entries']} captured firmware pins")
    except (OSError, ValueError, TypeError, KeyError, StopIteration) as error:
        print(f"Firmware staging failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
