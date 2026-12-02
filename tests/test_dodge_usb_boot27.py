"""Host round-trip tests for the Dodge 24A446 external USB layout."""
# SPDX-License-Identifier: BSD-2-Clause-Patent

import binascii
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import prepare_dodge_usb_disk27 as usb
import test_stage_dodge_firmware27 as firmware_fixtures

MIB = 1 << 20


def le(data, offset, width):
    return int.from_bytes(data[offset:offset + width], "little")


def read_at(stream, offset, length):
    stream.seek(offset)
    return stream.read(length)


def independent_gpt(image, sector):
    """Decode on-disk fields without using the builder's structs or parser."""
    with image.open("rb") as stream:
        last = image.stat().st_size // sector - 1
        mbr = read_at(stream, 0, sector)
        if (mbr[510:512] != b"\x55\xaa" or mbr[446] != 0 or mbr[450] != 0xee
                or le(mbr, 454, 4) != 1 or le(mbr, 458, 4) != min(last, 0xffffffff)
                or any(mbr[462:510]) or any(mbr[512:])):
            raise ValueError("protective MBR")
        headers = []
        for loc, alt in ((1, last), (last, 1)):
            header = read_at(stream, loc * sector, sector)
            if header[:8] != b"EFI PART" or (le(header, 8, 4), le(header, 12, 4)) != (65536, 92):
                raise ValueError("GPT format")
            if binascii.crc32(header[:16] + bytes(4) + header[20:92]) != le(header, 16, 4):
                raise ValueError("GPT header CRC")
            n, width, entry_lba = le(header, 80, 4), le(header, 84, 4), le(header, 72, 8)
            entry_sectors = (n * width + sector - 1) // sector
            first, end = le(header, 40, 8), le(header, 48, 8)
            if ((le(header, 24, 8), le(header, 32, 8)) != (loc, alt) or le(header, 20, 4) != 0
                    or (n, width) != (128, 128) or (first, end) != (2 + entry_sectors, last - entry_sectors - 1)
                    or entry_lba != (2 if loc == 1 else last - entry_sectors)):
                raise ValueError("GPT geometry")
            entries = read_at(stream, entry_lba * sector, n * width)
            if binascii.crc32(entries) != le(header, 88, 4):
                raise ValueError("GPT array CRC")
            headers.append((header[56:72], entries))
        if headers[0] != headers[1]:
            raise ValueError("GPT copies differ")
        disk_id, entries = headers[0]
        parts = []
        for offset in range(0, len(entries), width):
            item = entries[offset:offset + width]
            if item[:16] == bytes(16):
                if any(item):
                    raise ValueError("nonzero empty GPT entry")
                continue
            a, b = le(item, 32, 8), le(item, 40, 8)
            if not first <= a <= b <= end or a * sector % MIB:
                raise ValueError("GPT extent")
            parts.append(dict(name=item[56:].decode("utf-16-le").rstrip("\0"), first_lba=a, last_lba=b,
                              type_guid=str(uuid.UUID(bytes_le=item[:16])),
                              partition_guid=str(uuid.UUID(bytes_le=item[16:32])), flags=le(item, 48, 8)))
        ordered = sorted(parts, key=lambda part: part["first_lba"])
        if any(a["last_lba"] >= b["first_lba"] for a, b in zip(ordered, ordered[1:])):
            raise ValueError("overlapping GPT extents")
        identifiers = {uuid.UUID(part["partition_guid"]).int for part in parts}
        if 0 in identifiers or len(identifiers) != len(parts) or not any(disk_id):
            raise ValueError("GPT identifiers")
        return str(uuid.UUID(bytes_le=disk_id)), parts


def sha_region(stream, start, size, out=None):
    stream.seek(start)
    sha = hashlib.sha256()
    zeroes = bytes(MIB)
    while size:
        data = stream.read(min(MIB, size))
        if not data:
            raise ValueError("truncated partition")
        sha.update(data)
        if out is not None:
            if data != zeroes[:len(data)]:
                out.write(data)
            else:
                out.seek(len(data), os.SEEK_CUR)
        size -= len(data)
    if out is not None:
        out.truncate(out.tell())
    return sha.hexdigest()


class UsbDiskTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="test-dodge-usb-")
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        cls.addon_dir = usb.local_build(usb.ADDON_DIR)
        cls.tools = usb.apfs_tools(usb.local_build(usb.APFS_TOOLS))
        cls.report = cls.root / "report.json"
        cls.count = usb.self_test(cls.root, cls.addon_dir, cls.tools, 512, cls.report)
        cls.image = cls.root / "self-test.img"
        cls.fixture = cls.root / "fixtures"
        cls.sources = {"OS": cls.fixture / "OS.img", "SystemOS": cls.fixture / "SystemOS.img",
                       "Data": cls.fixture / "seed.apfs"}
        cls.assets = usb.asset_sources(cls.addon_dir)
        cls.disk_id, cls.parts = independent_gpt(cls.image, 512)

    def make_variant(self, work, **kwargs):
        work.mkdir()
        image = work / "disk.img"
        manifest, parts, _ = usb.make_image(work, image, self.sources, self.addon_dir, self.tools,
                                            fixture=True, **kwargs)
        return image, manifest, parts

    def from_fat(self, image, sector, part, name, work):
        destination = work / name
        usb.run("mcopy", "-i", f"{image}@@{part['first_lba'] * sector}", f"::/{name}", destination)
        return destination.read_bytes()

    def assert_layout(self, parts):
        self.assertEqual(["UNIXNU_EFI", "iPadOS27-OS", "iPadOS27-SystemOS", "iPadOS27-Data"],
                         [part["name"] for part in parts])
        self.assertEqual(["c12a7328-f81f-11d2-ba4b-00a0c93ec93b"] + ["7c3457ef-0000-11aa-aa11-00306543ecac"] * 3,
                         [part["type_guid"] for part in parts])
        self.assertEqual([0, 1 << 60, 1 << 60, 0], [part["flags"] for part in parts])

    def test_protective_mbr_and_both_gpts_with_linux_tools(self):
        self.assert_layout(self.parts)
        gpt = usb.run("sgdisk", "--verify", self.image)
        self.assertIn("No problems found", gpt)
        parted = usb.run("parted", "-sm", self.image, "unit", "B", "print").splitlines()
        self.assertIn(":512:512:gpt:", parted[1])
        self.assertEqual([part["name"] for part in self.parts], [line.split(":")[5] for line in parted[2:]])

    def test_fat32_and_manifest_exact_files(self):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            work = Path(scratch)
            raw = {name: self.from_fat(self.image, 512, self.parts[0], name, work)
                   for name in (*usb.ASSETS, usb.MANIFEST)}
        for name, source in self.assets.items():
            self.assertEqual(raw[name], source.read_bytes())
        trust = raw[usb.addon.TRUST]
        self.assertEqual((1, 8, 2, 6), (*struct.unpack_from("<III", trust), le(trust, 28, 4)))
        cdhashes = [trust[offset:offset + 20] for offset in range(32, len(trust), 24)]
        self.assertEqual(6, len(cdhashes))
        self.assertEqual(cdhashes, sorted(set(cdhashes)))
        manifest_bytes = raw[usb.MANIFEST]
        manifest = json.loads(manifest_bytes)
        self.assertEqual(manifest_bytes, (self.root / "assemble/esp" / usb.MANIFEST).read_bytes())
        self.assertEqual(self.disk_id, manifest["disk_guid"])
        self.assertFalse(manifest["storage"]["internal_ufs_required"])
        self.assertNotIn(b"/home/", manifest_bytes)
        for expected, part in zip(self.parts, manifest["partitions"]):
            self.assertEqual({k: v for k, v in expected.items() if k != "flags"},
                             {k: part[k] for k in expected if k != "flags"})
        with self.image.open("rb") as stream:
            bpb = read_at(stream, self.parts[0]["first_lba"] * 512, 512)
        self.assertEqual((b"FAT32   ", b"UNIXNU_EFI ", 512), (bpb[82:90], bpb[71:82], le(bpb, 11, 2)))

    def assert_root_payloads(self, image, sector, parts, layout):
        with image.open("rb") as stream:
            for name, part, info in zip(("OS", "SystemOS"), parts[1:3], layout[1:3]):
                offset = part["first_lba"] * sector
                original = self.sources[name].read_bytes()
                table = self.sources[name].with_name(name + ".img.vroot").read_bytes()
                self.assertEqual(original, read_at(stream, offset, info["image_bytes"]))
                self.assertEqual(table, read_at(stream, offset + info["vroot_offset_bytes"], info["vroot_bytes"]))
                self.assertEqual(uuid.UUID(usb.ROOT_PINS[name][0]).bytes, table[40:56])
                self.assertEqual(hashlib.sha256(original).hexdigest(), info["image_sha256"])
                self.assertEqual(hashlib.sha256(table).hexdigest(), info["vroot_sha256"])

    def test_roots_data_and_partition_hashes_read_back_exactly(self):
        layout = json.loads(self.report.read_bytes())["layout"]
        self.assert_root_payloads(self.image, 512, self.parts, layout)
        with tempfile.TemporaryDirectory(dir=self.root) as scratch, self.image.open("rb") as stream:
            work = Path(scratch)
            for part, info in zip(self.parts, layout):
                start = part["first_lba"] * 512
                size = (part["last_lba"] + 1 - part["first_lba"]) * 512
                if info["name"] == "iPadOS27-Data":
                    raw = work / "on-disk.apfs"
                    with raw.open("wb") as out:
                        actual = sha_region(stream, start, size, out)
                    self.assertEqual(usb.digest(self.root / "assemble/data.apfs"), actual)
                    volume, rows = usb.read_data(self.tools, raw, work / "blobs")
                    self.assertEqual(info["volume_uuid"], str(uuid.UUID(hex=volume["volume_uuid_hex"])))
                    by_path = {row["path"]: row for row in rows}
                    marker = by_path["db/seed-marker"]
                    self.assertEqual(0o100600, marker["mode"])
                    self.assertEqual(b"Existing Data seed content\n", (work / "blobs" / marker["blob"]).read_bytes())
                    for name, source in self.assets.items():
                        row = by_path[f"ngpu/{name}"]
                        self.assertEqual(source.read_bytes(), (work / "blobs" / row["blob"]).read_bytes())
                else:
                    actual = sha_region(stream, start, size)
                self.assertEqual(info["partition_sha256"], actual)

    def test_4k_fat_and_optional_boot_file(self):
        boot = self.root / "reference-boot.img"
        boot.write_bytes(b"Reference USB boot image fixture\n")
        image, manifest, _ = self.make_variant(self.root / "four-k", sector=4096, boot=boot)
        disk, parts = independent_gpt(image, 4096)
        self.assert_layout(parts)
        self.assertEqual(disk, manifest["disk_guid"])
        self.assert_root_payloads(image, 4096, parts, manifest["partitions"])
        with tempfile.TemporaryDirectory(dir=self.root) as scratch, image.open("rb") as stream:
            self.assertEqual(boot.read_bytes(), self.from_fat(image, 4096, parts[0], usb.BOOT, Path(scratch)))
            bpb = read_at(stream, parts[0]["first_lba"] * 4096, 512)
            self.assertEqual((4096, parts[0]["first_lba"]), (le(bpb, 11, 2), le(bpb, 28, 4)))
        self.assert_qemu_usb_storage(image, 4096)

    def assert_qemu_usb_storage(self, image, sector):
        requests = [{"execute": "qmp_capabilities", "id": "init"},
                    {"execute": "query-block", "id": "raw"},
                    {"execute": "qom-get", "id": "sector", "arguments":
                     {"path": "/machine/peripheral/media", "property": "logical_block_size"}},
                    {"execute": "quit", "id": "exit"}]
        result = subprocess.run(
            ["qemu-system-aarch64", "-machine", "virt", "-nodefaults", "-display", "none", "-S", "-accel", "tcg",
             "-device", "qemu-xhci", "-drive", f"if=none,format=raw,file={image},id=usb-disk,readonly=on",
             "-device", f"usb-storage,drive=usb-disk,id=media,logical_block_size={sector},physical_block_size={sector}",
             "-qmp", "stdio"],
            input="".join(json.dumps(command) + "\n" for command in requests), capture_output=True,
            text=True, timeout=20)
        self.assertEqual(0, result.returncode, result.stderr)
        replies = {reply.get("id"): reply for reply in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(sector, replies["sector"]["return"])
        self.assertTrue(replies["raw"]["return"][0]["inserted"]["ro"])

    def test_default_geometry_attaches_as_qemu_usb_storage(self):
        self.assert_qemu_usb_storage(self.image, 512)

    def test_repeated_build_is_byte_identical(self):
        image, manifest, _ = self.make_variant(self.root / "repeat")
        self.assertEqual(self.disk_id, manifest["disk_guid"])
        self.assertEqual(usb.digest(self.image), usb.digest(image))

    def test_all_eight_families_are_seeded_in_data(self):
        stock = firmware_fixtures.FirmwareStagingTests("test_full_staging_and_idempotency")
        stock.setUp()
        self.addCleanup(stock.doCleanups)
        stock.populate()
        firmware = usb.addon.firmware
        real_check = firmware.check_manifest
        real_read = firmware.read_json

        def validate_fixture(manifest):
            self.assertEqual(stock.fixture, manifest)
            return real_check(stock.stock)

        work = self.root / "with-firmware"
        with mock.patch.object(firmware, "read_json",
                               side_effect=lambda path: stock.fixture if path == firmware.MANIFEST else real_read(path)), \
                mock.patch.object(firmware, "check_manifest", side_effect=validate_fixture):
            image, manifest, _ = self.make_variant(work, firmware_source=stock.source)
        _, parts = independent_gpt(image, 512)
        data = manifest["partitions"][3]
        self.assertEqual(sorted(firmware.FAMILIES), data["firmware_families"])
        with image.open("rb") as stream:
            self.assertEqual(data["image_sha256"], sha_region(stream, parts[3]["first_lba"] * 512, data["bytes"]))
        _, rows = usb.read_data(self.tools, work / "data.apfs", work / "firmware-blobs")
        found = {row["path"]: row for row in rows if row["type"] == "file"}
        row = found["ngpu/firmware/staged-manifest.json"]
        inventory = json.loads((work / "firmware-blobs" / row["blob"]).read_bytes())
        self.assertEqual(set(firmware.FAMILIES), set(inventory["staged_families"]))
        for item in inventory["files"]:
            name = item["target_path"].removeprefix("/private/var/")
            row = found[name]
            payload = (work / "firmware-blobs" / row["blob"]).read_bytes()
            self.assertEqual(item["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(item["bytes"], len(payload))

    def test_missing_addon_and_tampered_trust_are_refused(self):
        with tempfile.TemporaryDirectory(dir=self.root) as scratch:
            work = Path(scratch)
            addon = work / "addon"
            addon.mkdir()
            for name, source in self.assets.items():
                shutil.copyfile(source, addon / name)
            esp = work / "esp"
            esp.mkdir()
            trust = addon / usb.addon.TRUST
            tampered = bytearray(trust.read_bytes())
            tampered[32] ^= 1
            trust.write_bytes(tampered)
            with self.assertRaisesRegex(ValueError, "owner-trust.bundle"):
                usb.stage_assets(addon, esp)
            (addon / usb.addon.IMAGE).unlink()
            with self.assertRaisesRegex(ValueError, "dodge-addon27.bin"):
                usb.stage_assets(addon, esp)

    def test_bad_signed_root_payload_is_refused(self):
        work = self.root / "bad-root"
        work.mkdir()
        library = usb.root_verifier(work)
        source = work / "tampered.img"
        payload = bytearray(self.sources["OS"].read_bytes())
        payload[4096] ^= 1
        source.write_bytes(payload)
        with self.assertRaisesRegex(ValueError, "block authentication failed at index 1"):
            usb.prepare_root(work, library, "OS", source, self.fixture / "OS.img.vroot",
                             self.fixture / "trusted-key.bin", 512, fixture=True)

    def test_block_paths_and_symlinks_are_refused_without_both_flags(self):
        symlink = self.root / "block-link"
        symlink.symlink_to("/dev/nvme0n1")
        with mock.patch.object(os, "open", side_effect=AssertionError("unexpected device open")):
            for path in (Path("/dev/sda"), Path("/dev/nvme0n1"), symlink):
                for allow, confirm in ((False, False), (True, False), (False, True)):
                    with self.subTest(path=path, allow=allow, confirm=confirm), \
                            self.assertRaisesRegex(ValueError, "Refusing /dev output"):
                        usb.target_path(path, allow, confirm)

    def test_block_flags_still_require_whole_removable_or_usb_disk(self):
        path = self.root / "simulated-block-node"
        path.touch()
        sysfs = self.root / "sys"
        controller = sysfs / "devices/pci/controller"
        node = controller / "host/block/sdz"
        (node / "queue").mkdir(parents=True)
        (node / "queue/logical_block_size").write_text("4096\n")
        (node / "size").write_text("62500000\n")
        (node / "dev").write_text("8:240\n")
        (node / "removable").write_text("0\n")
        (sysfs / "dev/block").mkdir(parents=True)
        (sysfs / "bus/usb").mkdir(parents=True)
        (sysfs / "dev/block/8:240").symlink_to(node)
        rdev = os.makedev(8, 240)
        original_stat = Path.stat

        def fake_stat(candidate, *args, **kwargs):
            if candidate == path:
                return SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=rdev)
            return original_stat(candidate, *args, **kwargs)

        with mock.patch.object(Path, "stat", fake_stat):
            with self.assertRaisesRegex(ValueError, "both block-device flags"):
                usb.target_path(path, False, True, sysfs=sysfs)
            with self.assertRaisesRegex(ValueError, "removable or USB"):
                usb.target_path(path, True, True, sysfs=sysfs)
            (node / "removable").write_text("1\n")
            expected = usb.BlockTarget(path, rdev, 32_000_000_000, 4096)
            self.assertEqual(expected, usb.target_path(path, True, True, sysfs=sysfs))
            (node / "removable").write_text("0\n")
            (controller / "subsystem").symlink_to(sysfs / "bus/usb")
            self.assertEqual(expected, usb.target_path(path, True, True, sysfs=sysfs))
            (node / "partition").write_text("1\n")
            with self.assertRaisesRegex(ValueError, "whole sysfs block disk"):
                usb.target_path(path, True, True, sysfs=sysfs)

    def test_overlapping_and_corrupt_gpts_are_detected(self):
        work = self.root / "bad-gpt"
        work.mkdir()
        last = self.image.stat().st_size // 512 - 1
        for mode, message in (("header", "header CRC"), ("array", "array CRC"), ("overlap", "overlapping GPT")):
            with self.subTest(mode=mode):
                image = work / mode
                with image.open("wb") as stream, self.image.open("rb") as original:
                    stream.truncate(self.image.stat().st_size)
                    stream.write(read_at(original, 0, 512))
                    for loc in (1, last):
                        header = bytearray(read_at(original, loc * 512, 512))
                        entries_lba = le(header, 72, 8)
                        entries = bytearray(read_at(original, entries_lba * 512, 16384))
                        if mode == "header" and loc == last:
                            header[16] ^= 1
                        if mode == "array" and loc == 1:
                            entries[60] ^= 1
                        if mode == "overlap":
                            entries[128 + 32:128 + 40] = entries[32:40]
                            struct.pack_into("<I", header, 88, binascii.crc32(entries))
                            header[16:20] = bytes(4)
                            struct.pack_into("<I", header, 16, binascii.crc32(header[:92]))
                        stream.seek(loc * 512)
                        stream.write(header)
                        stream.seek(entries_lba * 512)
                        stream.write(entries)
                with self.assertRaisesRegex(ValueError, message):
                    independent_gpt(image, 512)
                with image.open("rb") as stream, self.assertRaisesRegex(ValueError, "CRC32|Overlapping"):
                    parts = [usb.Partition(item["name"], uuid.UUID(item["type_guid"]),
                                           (item["last_lba"] + 1 - item["first_lba"]) * 512, item["flags"],
                                           item["first_lba"], item["last_lba"], uuid.UUID(item["partition_guid"]))
                             for item in self.parts]
                    usb.verify_gpt(stream, 512, image.stat().st_size, parts)

    def test_public_report_is_sanitized_host_evidence(self):
        raw = self.report.read_bytes()
        data = json.loads(raw)
        self.assertNotIn(b"/home/", raw)
        self.assertEqual(("PASS", False, 4, True, 6),
                         (data["result"], data["hardware_tested"], data["partitions"], data["gpu_metal_addon_staged"],
                          data["trust_cache_entries"]))
        self.assertEqual(self.count, 6)
        self.assertTrue(all(data["checks"].values()))


if __name__ == "__main__":
    unittest.main()
