import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import stage_dodge_firmware27 as staging


def elf_header(headers):
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    return ident + struct.pack("<HHIIIIIHHHHHH", 2, 164, 1, 0, 52, 0, 0, 52, 32, headers, 0, 0, 0)


def program_header(kind, offset, size, flags=5):
    return struct.pack("<8I", kind, offset, 0, 0, size, size, flags, 1)


def elf_image(size):
    length = size - 84
    return elf_header(1) + program_header(1, 84, length) + b"E" * length


def split_pil():
    header_size = 52 + 4 * 32
    segment = b"synthetic load segment"
    hash_data = b"H" * 32
    metadata = (elf_header(4) + program_header(0, 0, header_size)
                + program_header(0, 0x1000, len(hash_data), 2 << 24)
                + program_header(1, 0x2000, len(segment))
                + program_header(1, 0x3000, 0))
    return metadata + hash_data, {"b00": metadata, "b01": hash_data, "b02": segment}


def tlv(kind, value):
    return bytes([kind]) + len(value).to_bytes(3, "little") + value


def touch_image():
    block = b"touch fixture"
    descriptor = struct.pack("<I16sIIII", 0x7C05E516, b"APP_CODE", 0, 0, len(block), zlib.crc32(block))
    return struct.pack("<III", 0x4818472B, 1, 12) + descriptor + block


def fixture_data(entry, minimum):
    fmt = entry["format"]
    if fmt in ("elf-mbn", "bdf-elf", "peach-amss"):
        return elf_image(max(minimum, 128))
    if fmt == "qca-rampatch":
        return tlv(1, struct.pack("<II", 32, 8) + b"\0" * 16 + b"P" * 8)
    if fmt == "qca-nvm":
        return tlv(2, struct.pack("<HHII", 17, 3, 0, 0) + b"NVM")
    if fmt == "geni-sefw":
        header = struct.pack("<III8H", 0x57464553, 1, 0x40000000, 1, 2818, 9, 442, 28, 69, 2072, 1796)
        return header + b"G" * (minimum - len(header))
    if fmt == "s3910-image":
        return touch_image()
    return b"R" * max(minimum, 64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FirmwareStagingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.output = self.root / "stage"
        self.stock = staging.read_json(staging.MANIFEST)
        self.fixture = copy.deepcopy(self.stock)

    def entry(self, family, key):
        return self.fixture["families"][family]["files"][key]

    def input_path(self, family, key):
        return self.source / staging.source_path(self.entry(family, key)["source"])

    def write_input(self, path, data):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    def populate(self, *families):
        for family in families or staging.FAMILIES:
            spec = self.fixture["families"][family]
            first = next(iter(spec["required_sets"].values()))
            for key in first:
                entry = spec["files"][key]
                source = entry["source"]
                path = self.input_path(family, key)
                if entry["format"] == "pil-mdt":
                    data, parts = split_pil()
                    for suffix, segment in parts.items():
                        self.write_input(path.with_suffix("." + suffix), segment)
                else:
                    data = fixture_data(entry, entry["min_bytes"])
                # The fixtures use synthetic bytes with fixture-only pins. The
                # checked-in manifest always retains the real captured pins.
                if entry["digest_policy"] == "pinned-sha256":
                    entry["sha256"] = sha(data)
                if entry["format"] == "geni-sefw":
                    module = bytearray(source["bytes"])
                    module[source["offset"]:source["offset"] + len(data)] = data
                    data = bytes(module)
                    source["sha256"] = sha(data)
                if path.exists():
                    self.assertEqual(data, path.read_bytes())
                self.write_input(path, data)

    def stage(self, families=None, partial=False):
        return staging.stage(self.fixture, self.source, self.output, families, partial)

    def assert_sealed(self, inventory):
        published = self.output / staging.MANIFEST_NAME
        self.assertEqual(0o644, stat.S_IMODE(published.stat().st_mode))
        self.assertEqual(inventory, json.loads(published.read_bytes()))
        expected = {item["target_path"][1:] for item in inventory["files"]}
        actual = {p.relative_to(self.output).as_posix() for p in self.output.rglob("*") if p.is_file()}
        self.assertEqual(expected | {staging.MANIFEST_NAME}, actual)
        for item in inventory["files"]:
            target = self.output / item["target_path"][1:]
            data = target.read_bytes()
            self.assertEqual((len(data), sha(data), "0644"), (item["bytes"], item["sha256"], item["mode"]))
            self.assertEqual(0o644, stat.S_IMODE(target.stat().st_mode))

    def test_manifest_matches_captured_inventories(self):
        self.assertEqual(5, staging.check_manifest(self.stock))
        self.assertEqual(set(staging.FAMILIES), self.stock["families"].keys())

    def test_manifest_rejects_digest_module_and_policy_drift(self):
        for family, key in (("gpu_adreno830", "gen80000_zap.mbn"), ("touch_geni_spi", "stock-spi-sefw.bin")):
            with self.subTest(family=family):
                entry = self.entry(family, key)
                captured = entry["sha256"]
                entry["sha256"] = "0" * 64
                with self.assertRaisesRegex(staging.StagingError, "drifted"):
                    staging.check_manifest(self.fixture)
                entry["sha256"] = captured
        source = self.entry("touch_geni_spi", "stock-spi-sefw.bin")["source"]
        source["sha256"] = "0" * 64
        with self.assertRaisesRegex(staging.StagingError, "module provenance drifted"):
            staging.check_manifest(self.fixture)
        source["sha256"] = self.stock["families"]["touch_geni_spi"]["files"]["stock-spi-sefw.bin"]["source"]["sha256"]
        entry = self.entry("gpu_adreno830", "gen80000_sqe.fw")
        del entry["sha256"]
        entry["digest_policy"] = "device-extract-recorded"
        with self.assertRaisesRegex(staging.StagingError, "drifted"):
            staging.check_manifest(self.fixture)

    def test_full_staging_and_idempotency(self):
        self.populate()
        self.output.mkdir()
        result = self.stage()
        self.assertEqual(set(staging.FAMILIES), result["staged_families"].keys())
        self.assertEqual({}, result["missing_families"])
        self.assertEqual(5, sum(item["digest_policy"] == "pinned-sha256" for item in result["files"]))
        self.assertFalse(result["hardware_tested"])
        self.assert_sealed(result)
        first = (self.output / staging.MANIFEST_NAME).read_bytes()
        self.assertEqual(result, self.stage())
        self.assertEqual(first, (self.output / staging.MANIFEST_NAME).read_bytes())
        self.assert_sealed(result)
        self.assertEqual({"source", "stage"}, {p.name for p in self.root.iterdir()})

    def test_pinned_mismatch_preserves_previous_output_even_with_allow_partial(self):
        self.populate("gpu_adreno830")
        result = self.stage(["gpu_adreno830"])
        path = self.input_path("gpu_adreno830", "gen80000_gmu.bin")
        path.write_bytes(b"X" * path.stat().st_size)
        with self.assertRaisesRegex(staging.StagingError, "pinned SHA-256 mismatch"):
            self.stage(["gpu_adreno830", "audio_adsp_pil"], partial=True)
        self.assert_sealed(result)

    def test_pin_rejects_changed_spi_pe_module_outside_payload(self):
        self.populate("touch_geni_spi")
        path = self.input_path("touch_geni_spi", "stock-spi-sefw.bin")
        data = path.read_bytes()
        path.write_bytes(b"X" + data[1:])
        with self.assertRaisesRegex(staging.StagingError, "SPI module SHA-256 mismatch"):
            self.stage(["touch_geni_spi"])
        self.assertFalse(self.output.exists())

    def test_video_elf_rejects_truncation_bad_magic_and_bad_table(self):
        key = "video_iris_vpu35"
        self.populate(key)
        path = self.input_path(key, "vpu35_4v.mbn")
        original = path.read_bytes()
        controls = [b"\x7fELF", b"NOPE" + original[4:], original[:-1],
                    original[:28] + b"\xff" * 4 + original[32:]]
        for data in controls:
            with self.subTest(length=len(data), delta=data[:4]):
                path.write_bytes(data)
                with self.assertRaisesRegex(staging.StagingError, "size outside|ELF/MBN"):
                    self.stage([key])
                self.assertFalse(self.output.exists())

    def test_amss_mbn_size_validation(self):
        data = struct.pack("<10I", 1, 3, 0, 0x1000, 40, 16, 0x1010, 12, 0x101C, 12) + b"M" * 40
        staging.peach_amss(data)
        for damaged in (data[:-1], data[:4] + b"\0" * 4 + data[8:], data[:24] + b"\0" * 4 + data[28:]):
            with self.assertRaisesRegex(staging.StagingError, "MBN"):
                staging.peach_amss(damaged)

    def test_pil_requires_segments_and_rejects_bad_segment_sizes(self):
        key = "audio_adsp_pil"
        self.populate(key)
        path = self.input_path(key, "adsp.mdt").with_suffix(".b02")
        good = path.read_bytes()
        path.unlink()
        with self.assertRaisesRegex(staging.StagingError, r"Missing required firmware: .*adsp.b02"):
            self.stage([key])
        path.write_bytes(good[:-1])
        with self.assertRaisesRegex(staging.StagingError, r"adsp.b02: size outside"):
            self.stage([key])
        self.assertFalse(self.output.exists())

    def test_pil_checks_header_and_optional_packed_hash_copy(self):
        key = "modem_mpss_pil"
        self.populate(key)
        path = self.input_path(key, "modem.mdt")
        good = path.read_bytes()
        path.write_bytes(good[:-1])
        with self.assertRaisesRegex(staging.StagingError, r"modem"):
            self.stage([key])
        self.assertFalse(self.output.exists())
        path.write_bytes(good)
        path.with_suffix(".b01").write_bytes(b"X" * 32)
        with self.assertRaisesRegex(staging.StagingError, "differs from inline PIL segment"):
            self.stage([key])

    def test_pil_accepts_a_detached_hash_and_rejects_its_absence(self):
        key = "audio_adsp_pil"
        self.populate(key)
        metadata = self.input_path(key, "adsp.mdt")
        header = metadata.with_suffix(".b00").read_bytes()
        metadata.write_bytes(header)
        result = self.stage([key])
        self.assert_sealed(result)
        metadata.with_suffix(".b01").unlink()
        with self.assertRaisesRegex(staging.StagingError, r"adsp.b01"):
            self.stage([key])
        self.assert_sealed(result)

    def test_qca_patch_and_nvm_reject_corrupt_lengths(self):
        key = "bluetooth_peach_wcn7851"
        self.populate(key)
        for name, offset in (("hmtbtfw10.tlv", 1), ("hmtbtfw10.tlv", 4), ("hmtnv10.bin", 6)):
            path = self.input_path(key, name)
            good = path.read_bytes()
            data = bytearray(good)
            data[offset] = 0xFF
            with self.subTest(name=name, offset=offset):
                path.write_bytes(data)
                with self.assertRaisesRegex(staging.StagingError, "QCA"):
                    self.stage([key])
                self.assertFalse(self.output.exists())
                path.write_bytes(good)

    def test_nested_and_board_specific_nvm(self):
        key = "bluetooth_peach_wcn7851"
        self.populate(key)
        nvm = self.input_path(key, "hmtnv10.bin")
        board = nvm.with_suffix(".b0c")
        board.write_bytes(tlv(4, nvm.read_bytes() * 2))
        inventory = self.stage([key])
        self.assertIn("bluetooth/image/hmtnv10.b0c", {item["source"] for item in inventory["files"]})
        self.assert_sealed(inventory)
        board.write_bytes(tlv(4, nvm.read_bytes() + b"\xff"))
        with self.assertRaisesRegex(staging.StagingError, "Truncated QCA NVM set"):
            self.stage([key])
        self.assert_sealed(inventory)

    def test_controller_image_crc_and_wifi_bdf_format(self):
        for family, key, message in (
            ("touch_geni_spi", "FW_S3910_BOE.img", "CRC32"),
            ("wifi_peach_wcn7851", "bdwlang.elf", "ELF/MBN"),
        ):
            with self.subTest(family=family):
                self.populate(family)
                path = self.input_path(family, key)
                data = bytearray(path.read_bytes())
                data[-1 if family == "touch_geni_spi" else 0] ^= 1
                path.write_bytes(data)
                with self.assertRaisesRegex(staging.StagingError, message):
                    self.stage([family])
                self.assertFalse(self.output.exists())

    def test_raw_wifi_board_variant(self):
        key = "wifi_peach_wcn7851"
        self.populate(key)
        board = self.input_path(key, "bdwlang.b0e")
        board.write_bytes(b"board fixture" * 16)
        result = self.stage([key])
        self.assertIn("bdf-board", {item["format"] for item in result["files"]})
        self.assert_sealed(result)
        board.write_bytes(bytes(208))
        with self.assertRaisesRegex(staging.StagingError, "Blank firmware data"):
            self.stage([key])
        self.assert_sealed(result)

    def test_source_file_and_parent_symlinks_are_rejected(self):
        key = "video_iris_vpu35"
        self.populate(key)
        path = self.input_path(key, "vpu35_4v.mbn")
        external = self.root / "outside.mbn"
        path.rename(external)
        path.symlink_to(external)
        with self.assertRaisesRegex(staging.StagingError, "unsafe"):
            self.stage([key], partial=True)
        path.unlink()
        original_parent = self.root / "outside-firmware"
        path.parent.rename(original_parent)
        (original_parent / path.name).write_bytes(external.read_bytes())
        path.parent.symlink_to(original_parent, target_is_directory=True)
        with self.assertRaisesRegex(staging.StagingError, "unsafe"):
            self.stage([key])
        self.assertFalse(self.output.exists())

    def test_output_root_parent_and_nested_symlinks_are_rejected(self):
        key = "video_iris_vpu35"
        self.populate(key)
        outside = self.root / "outside"
        outside.mkdir()
        self.output.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(staging.StagingError, "Unsafe output root"):
            self.stage([key])
        with self.assertRaises(OSError):
            staging.stage(self.fixture, self.source, self.output / "stage", [key])
        self.output.unlink()
        self.output.mkdir()
        (self.output / "private").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(staging.StagingError, "Unsafe output entry"):
            self.stage([key])
        self.assertEqual([], list(outside.iterdir()))

    def test_traversal_rejected_in_inputs_and_targets(self):
        entry = self.entry("video_iris_vpu35", "vpu35_4v.mbn")
        path = entry["source"]["path"]
        entry["source"]["path"] = "firmware/../vpu35_4v.mbn"
        with self.assertRaisesRegex(staging.StagingError, "Unsafe relative path"):
            self.stage()
        entry["source"]["path"] = path
        entry["target_path"] = staging.TARGET + "/video/../../escape"
        with self.assertRaisesRegex(staging.StagingError, "Unsafe relative path"):
            self.stage()

    def test_missing_family_requires_allow_partial(self):
        key = "video_iris_vpu35"
        self.populate(key)
        self.populate("audio_adsp_pil")
        self.input_path("audio_adsp_pil", "adsp_dtb.mdt").unlink()
        with self.assertRaisesRegex(staging.StagingError, "Missing required firmware"):
            self.stage()
        self.assertFalse(self.output.exists())
        result = self.stage(partial=True)
        self.assertEqual({key}, result["staged_families"].keys())
        self.assertEqual(set(staging.FAMILIES) - {key}, result["missing_families"].keys())
        self.assert_sealed(result)
        self.assertEqual(result, self.stage(partial=True))
        with self.assertRaisesRegex(staging.StagingError, "Missing required firmware"):
            self.stage(["audio_adsp_pil"], partial=True)
        self.assert_sealed(result)

    def test_rename_failure_keeps_existing_output(self):
        self.populate("video_iris_vpu35")
        result = self.stage(["video_iris_vpu35"])
        with mock.patch.object(staging, "rename_snapshot", side_effect=OSError("simulated publish failure")):
            with self.assertRaisesRegex(OSError, "simulated publish failure"):
                self.stage(["video_iris_vpu35"])
        self.assert_sealed(result)
        self.assertEqual({"source", "stage"}, {p.name for p in self.root.iterdir()})

    def test_unmanaged_output_is_preserved(self):
        self.populate("video_iris_vpu35")
        self.output.mkdir()
        unrelated = self.output / "keep.txt"
        unrelated.write_text("keep")
        with self.assertRaisesRegex(staging.StagingError, "nonempty"):
            self.stage(["video_iris_vpu35"])
        self.assertEqual("keep", unrelated.read_text())

    def test_cli_stage_family_with_repository_manifest(self):
        key = "video_iris_vpu35"
        self.populate(key)
        args = [sys.executable, str(staging.ROOT / "scripts/stage_dodge_firmware27.py"),
                "--stage", "--source", str(self.source), "--output", str(self.output), "--families", key]
        result = subprocess.run(args, capture_output=True, text=True, check=False)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Staged 1 files across 1 families", result.stdout)
        self.assert_sealed(json.loads((self.output / staging.MANIFEST_NAME).read_bytes()))

    def test_report_sanitization(self):
        report_path = self.root / "public.json"
        # Exercise the public-report path without recursively running this suite.
        suite = unittest.TestSuite([unittest.FunctionTestCase(lambda: None)])
        with mock.patch.object(unittest.defaultTestLoader, "discover", return_value=suite), \
                mock.patch("sys.stderr", new=io.StringIO()):
            report = staging.self_test(self.stock, report_path)
        self.assertFalse(report["hardware_tested"])
        self.assertEqual("PASS", report["result"])
        self.assertEqual(1, report["tests_passed"])
        text = report_path.read_text()
        self.assertNotIn("/home/", text)
        self.assertNotIn("/tmp/", text)
        self.assertNotIn(str(self.root), text)
        self.assertNotIn(".cache/", text)
        self.assertEqual(report, json.loads(text))


if __name__ == "__main__":
    unittest.main()
