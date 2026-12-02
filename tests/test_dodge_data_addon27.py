import hashlib
import json
from pathlib import Path
import plistlib
import stat
import struct
import sys
import tempfile
import unittest
from unittest import mock
import uuid
import zlib

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import build_dodge_data_addon27 as addon
import test_stage_dodge_firmware27 as firmware_tests


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unpack_addon(data):
    """Decode the documented NGPUADD2 header, records and zlib streams."""
    magic, count, reserved, total = struct.unpack_from("<8sIIQ", data)
    if (magic, reserved, total) != (b"NGPUADD2", 0, len(data)):
        raise AssertionError("Incorrect NGPUADD2 header")
    files = {}
    offset = 24
    for _ in range(count):
        path_length, mode, size, packed_size = struct.unpack_from("<IIQQ", data, offset)
        offset += 24
        path = data[offset:offset + path_length]
        offset += (path_length + 7) & ~7
        payload = zlib.decompress(data[offset:offset + packed_size])
        offset += (packed_size + 7) & ~7
        if not path.endswith(b"\0") or len(payload) != size:
            raise AssertionError("Incorrect NGPUADD2 record")
        files[path[:-1].decode()] = {"mode": mode, "bytes": size, "sha256": sha(payload)}
    if offset != total or len(files) != count:
        raise AssertionError("Incorrect NGPUADD2 extent or file count")
    return files


def signed_macho(name, kind, info=None):
    """Create a PAC00 fixture with two pages, the second one partially signed."""
    identifier = name.encode() + b"\0"
    special = hashlib.sha256(info).digest() if info is not None else b""
    limit = 4624
    hash_start = 88 + len(identifier) + len(special)
    code_size = hash_start + 64
    extent = (20 + code_size + 15) & ~15
    linkedit_size = limit + extent - 4096
    commands = b"".join((
        struct.pack("<II16s4Q4I", 0x19, 72, b"__LINKEDIT", 4096, linkedit_size, 4096, linkedit_size, 1, 1, 0, 0),
        struct.pack("<II16s", 0x1b, 24, uuid.uuid5(uuid.NAMESPACE_URL, name).bytes),
        struct.pack("<6I", 0x32, 24, 2, 27 << 16, 27 << 16, 0),
        struct.pack("<4I", 0x80000034, 16, 4096, 16),
        struct.pack("<4I", 0x1d, 16, limit, extent),
    ))
    header = struct.pack("<8I", 0xfeedfacf, 0x0100000c, 0x80000002, kind, 5, len(commands), 0, 0)
    pages = (header + commands).ljust(limit, b"X")
    code = struct.pack(">9I4B", 0xfade0c02, code_size, 0x20400, 2, hash_start, 88, int(info is not None),
                       2, limit, 32, 2, 0, 12).ljust(88, b"\0") + identifier + special
    code += hashlib.sha256(pages[:4096]).digest() + hashlib.sha256(pages[4096:]).digest()
    superblob = struct.pack(">5I", 0xfade0cc0, 20 + code_size, 1, 0, 20) + code
    return pages + superblob.ljust(extent, b"\0")


def cdhash(data):
    count, = struct.unpack_from("<I", data, 16)
    offset = 32
    for _ in range(count):
        command, length = struct.unpack_from("<II", data, offset)
        if command == 0x1d:
            signature, = struct.unpack_from("<I", data, offset + 8)
            directory = signature + struct.unpack_from(">I", data, signature + 16)[0]
            directory_size, = struct.unpack_from(">I", data, directory + 4)
            return hashlib.sha256(data[directory:directory + directory_size]).digest()[:20]
        offset += length
    raise AssertionError("Missing fixture signature")


def source_trust(hashes):
    hashes = sorted(hashes)
    identity = uuid.uuid5(uuid.NAMESPACE_URL, "Dodge/iPadOS27/" + b"".join(hashes).hex()).bytes
    return struct.pack("<III16sI", 1, 8, 2, identity, len(hashes)) + b"".join(
        digest + b"\2\0\0\0" for digest in hashes)


class DataAddonTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "home" / "fixture"
        self.reference = self.root / "reference"
        self.output = self.root / "output"
        self.report = self.root / "result.json"
        self.sources = {}
        self.originals = {}
        for component in addon.BINARIES:
            self.make_component(component)

    def make_component(self, component):
        report = self.reference / f"reports/public/ipados27-dodge-{component}.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        metadata = {"result": "PASS"}
        if component == "metal":
            release = addon.METAL_BUILD / "plugin"
        else:
            release = Path("userspace") / addon.COMPONENT_DIRS[component] / "build" / sha(component.encode())
            metadata["artifacts"] = release.as_posix()
        source = self.reference / release
        source.mkdir(parents=True, exist_ok=True)
        self.sources[component] = source
        hashes = []
        for name, kind in addon.BINARIES[component].items():
            info = None
            if kind == addon.MH_BUNDLE:
                info = plistlib.dumps({"CFBundleExecutable": Path(name).name,
                                       "CFBundleIdentifier": f"org.unixnu.fixture.{component}"})
                addon.write_file(source, addon.info_path(name), info)
            data = signed_macho(name, kind, None if component == "metal" else info)
            addon.write_file(source, addon.binary_source(name, kind), data, 0o755)
            self.originals[name] = data
            hashes.append(cdhash(data))
        addon.write_file(source, addon.TRUST, source_trust(hashes))
        if component in addon.DAEMONS:
            label, program = addon.DAEMONS[component]
            self.write_job(component, {"Label": label, "ProgramArguments": [f"/usr/libexec/{Path(program).name}", "--fixture"],
                                       "RunAtLoad": True, "MachServices": {label: True}})
        if component == "metal":
            metal_tree = self.root / "metal-addon"
            copy = metal_tree / "addons"
            for path in source.glob("NativeAdrenoMetal.bundle/*"):
                addon.write_file(copy, path.relative_to(source).as_posix(), path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            image = source / "gpuaddon.bin"
            files = addon.pack_addon(metal_tree, image)
            metadata["addon"] = {"sha256": sha(image.read_bytes()), "files": files}
        report.write_text(json.dumps(metadata))

    def write_job(self, component, job, cache_path=None):
        label, _ = addon.DAEMONS[component]
        name = label + ".plist"
        source = self.sources[component]
        (source / name).write_bytes(plistlib.dumps(job))
        cache = {"LaunchDaemons": {cache_path or addon.JOBS_ROOT + name: job}}
        (source / addon.LAUNCHD).write_bytes(plistlib.dumps(cache, fmt=plistlib.FMT_BINARY))

    def source_job(self, component):
        label, _ = addon.DAEMONS[component]
        return plistlib.loads((self.sources[component] / (label + ".plist")).read_bytes())

    def build(self, **kwargs):
        return addon.build_addon(self.output, reference=self.reference, report_path=self.report,
                                 no_rebuild=True, **kwargs)

    @property
    def stage(self):
        return self.output / "stage"

    @property
    def image(self):
        return self.output / "dodge-addon27.bin"

    def test_full_packaging_and_deterministic_ngpuadd2_round_trip(self):
        report = self.build()
        image = self.image.read_bytes()
        expected = {
            "NativeAdrenoMetal.bundle/NativeAdrenoMetal", "NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib",
            "DodgeAudioHAL.driver/DodgeAudioHAL", "bin/dodge-wifid", "bin/dodge-btd",
            "DodgeBTAudioHAL.driver/DodgeBTAudioHAL", "NativeAdrenoMetal.bundle/Info.plist",
            "DodgeAudioHAL.driver/Info.plist", "DodgeBTAudioHAL.driver/Info.plist", addon.TRUST, addon.LAUNCHD,
        }
        decoded = unpack_addon(image)
        self.assertEqual(sorted(expected), list(decoded))
        self.assertEqual(sha(image), report["addon"]["sha256"])
        self.assertEqual(sorted(expected), sorted(path.relative_to(self.stage).as_posix()
                                                for path in self.stage.rglob("*") if path.is_file()))
        for name, record in decoded.items():
            with self.subTest(name=name):
                target = self.stage / name
                mode = 0o755 if name in self.originals else 0o644
                self.assertEqual(mode, stat.S_IMODE(target.stat().st_mode))
                self.assertEqual({"mode": mode, "bytes": target.stat().st_size, "sha256": sha(target.read_bytes())}, record)
        metal_name = "NativeAdrenoMetal.bundle/NativeAdrenoMetal"
        for name, original in self.originals.items():
            packaged = (self.stage / name).read_bytes()
            if name == metal_name:
                self.assertNotEqual(cdhash(original), cdhash(packaged))
                self.assertEqual(original, (self.sources["metal"] / name).read_bytes())
            else:
                self.assertEqual(original, packaged)
            self.assertEqual(cdhash(packaged).hex(), report["signed_binaries"][name]["cdhash"])
        self.assertEqual(3, sum(row["info_plist_bound"] for row in report["signed_binaries"].values()))
        self.assertEqual(report, self.build())
        self.assertEqual(image, self.image.read_bytes())

    def test_merged_trust_cache_has_six_sorted_unique_cdhashes(self):
        self.build()
        archive = {name: payload for name, _, payload in addon.read_addon(self.image.read_bytes())}
        bundle = archive[addon.TRUST]
        self.assertEqual(bundle, (self.stage / addon.TRUST).read_bytes())
        module = bundle[8:]
        self.assertEqual((1, 8, 2), struct.unpack_from("<III", bundle))
        self.assertEqual((6,), struct.unpack_from("<I", module, 20))
        records = list(struct.iter_unpack("<20s4B", module[24:]))
        expected = sorted(cdhash((self.stage / name).read_bytes()) for name in self.originals)
        self.assertEqual(6, len(set(expected)))
        self.assertEqual([(digest, 2, 0, 0, 0) for digest in expected], records)
        self.assertEqual(bundle, addon.encode_trust(expected + expected[::-1]))
        for first_two in (bundle[56:80] + bundle[32:56], bundle[32:56] * 2):
            with self.assertRaisesRegex(ValueError, "strictly sorted and unique"):
                addon.read_trust(bundle[:32] + first_two + bundle[80:])

    def test_merged_launchd_cache_contains_both_staged_daemons(self):
        self.build()
        payload = (self.stage / addon.LAUNCHD).read_bytes()
        self.assertTrue(payload.startswith(b"bplist00"))
        archive = {name: data for name, _, data in addon.read_addon(self.image.read_bytes())}
        self.assertEqual(payload, archive[addon.LAUNCHD])
        jobs = plistlib.loads(payload)["LaunchDaemons"]
        self.assertEqual(2, len(jobs))
        for component, (label, program) in addon.DAEMONS.items():
            expected = self.source_job(component)
            expected["ProgramArguments"][0] = f"/private/var/ngpu/{program}"
            self.assertEqual(expected, jobs[f"/System/Library/LaunchDaemons/{label}.plist"])
            self.assertTrue((self.stage / program).stat().st_mode & stat.S_IXUSR)

    def test_rejects_launchd_label_and_path_collisions(self):
        wifi = self.source_job("wifi-userspace")
        bluetooth = self.source_job("bluetooth-userspace")
        self.write_job("bluetooth-userspace", dict(bluetooth, Label=wifi["Label"]))
        with self.assertRaisesRegex(ValueError, "Duplicate launchd label"):
            self.build()
        self.write_job("bluetooth-userspace", dict(bluetooth, ProgramArguments=wifi["ProgramArguments"]))
        with self.assertRaisesRegex(ValueError, "Duplicate launchd executable path"):
            self.build()
        self.write_job("bluetooth-userspace", bluetooth)
        self.build()
        path = addon.JOBS_ROOT + wifi["Label"] + ".plist"
        with self.assertRaisesRegex(ValueError, "Duplicate launchd plist path"):
            addon.merge_launchd([(path, wifi), (path, bluetooth)], self.stage)

    def test_rejects_outside_program_and_inconsistent_source_cache(self):
        wifi = self.source_job("wifi-userspace")
        self.write_job("wifi-userspace", dict(wifi, ProgramArguments=["/usr/libexec/../bin/dodge-wifid"]))
        with self.assertRaisesRegex(ValueError, "must point to the staged executable"):
            self.build()
        self.write_job("wifi-userspace", wifi, cache_path=addon.JOBS_ROOT + "unrelated.plist")
        with self.assertRaisesRegex(ValueError, "Source launchd cache disagrees"):
            self.build()

    def test_optional_firmware_stages_all_eight_families(self):
        staging = addon.firmware
        fixture = firmware_tests.FirmwareStagingTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.populate()
        manifest = fixture.root / "synthetic-manifest.json"
        manifest.write_bytes(staging.json_bytes(fixture.fixture))
        # Only the provenance comparison needs fixture pins. The real stager
        # validates the manifest, payload formats and fixture SHA-256 pins.
        with mock.patch.object(staging, "MANIFEST", manifest), mock.patch.object(staging, "check_manifest") as compare:
            report = self.build(firmware_source=fixture.source)
        compare.assert_called_once_with(fixture.fixture)
        self.assertTrue(report["firmware_included"])
        self.assertEqual(8, len(report["firmware_families"]))
        self.assertEqual(sorted(staging.FAMILIES), report["firmware_families"])
        archive = unpack_addon(self.image.read_bytes())
        inventory_name = "firmware/staged-manifest.json"
        inventory = json.loads((self.stage / inventory_name).read_bytes())
        self.assertIn(inventory_name, archive)
        self.assertEqual({}, inventory["missing_families"])
        self.assertEqual(set(staging.FAMILIES), inventory["staged_families"].keys())
        self.assertTrue(inventory["files"])
        for item in inventory["files"]:
            name = item["target_path"].removeprefix("/private/var/ngpu/")
            self.assertEqual(item["sha256"], archive[name]["sha256"])
            self.assertEqual(item["sha256"], sha((self.stage / name).read_bytes()))
        report = self.build()
        self.assertFalse(report["firmware_included"])
        self.assertFalse((self.stage / "firmware").exists())
        self.assertFalse(any(name.startswith("firmware/") for name in unpack_addon(self.image.read_bytes())))

    def test_rejects_tampered_signed_pages_in_every_binary(self):
        for component, binaries in addon.BINARIES.items():
            for name, kind in binaries.items():
                with self.subTest(name=name):
                    source = self.sources[component] / addon.binary_source(name, kind)
                    original = source.read_bytes()
                    damaged = bytearray(original)
                    damaged[4623] ^= 1  # Last byte of the partially signed 4 KiB page.
                    source.write_bytes(damaged)
                    try:
                        with self.assertRaisesRegex(ValueError, "4 KiB code signature page hash mismatch on page 1"):
                            self.build()
                    finally:
                        source.write_bytes(original)
        self.assertFalse(self.report.exists())
        self.assertFalse(self.output.exists())

    def test_rejects_non_pac00_and_tampered_info_plists(self):
        name = "bin/dodge-wifid"
        binary = self.sources["wifi-userspace"] / "dodge-wifid"
        changed = bytearray(self.originals[name])
        struct.pack_into("<I", changed, 8, 2)
        binary.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "PAC00"):
            self.build()
        binary.write_bytes(self.originals[name])
        for component, relative, error in (
            ("audio-hal", "DodgeAudioHAL.driver/Info.plist", "Info.plist special-slot hash mismatch"),
            ("bluetooth-userspace", "DodgeBTAudioHAL.driver/Info.plist", "Info.plist special-slot hash mismatch"),
            ("metal", "NativeAdrenoMetal.bundle/Info.plist", "Published Metal payload digest mismatch"),
        ):
            with self.subTest(component=component):
                path = self.sources[component] / relative
                original = path.read_bytes()
                job = plistlib.loads(original)
                job["CFBundleVersion"] = "99"
                path.write_bytes(plistlib.dumps(job))
                try:
                    with self.assertRaisesRegex(ValueError, error):
                        self.build()
                finally:
                    path.write_bytes(original)

    def test_readback_rejects_repacked_payload_and_preserves_old_snapshot(self):
        self.build()
        image_before = self.image.read_bytes()
        report_before = self.report.read_bytes()
        pack_addon = addon.pack_addon

        def corrupt(stage, image):
            expected = pack_addon(stage, image)
            image.unlink()
            path = stage / "DodgeAudioHAL.driver/Info.plist"
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            try:
                pack_addon(stage, image)
            finally:
                path.write_bytes(original)
            return expected

        with mock.patch.object(addon, "pack_addon", side_effect=corrupt):
            with self.assertRaisesRegex(ValueError, "NGPUADD2 payload SHA-256"):
                self.build()
        self.assertEqual(image_before, self.image.read_bytes())
        self.assertEqual(report_before, self.report.read_bytes())

    def test_no_rebuild_reuses_present_results_and_invokes_only_missing_builder(self):
        with mock.patch.object(addon, "build_missing") as rebuild:
            self.build()
        rebuild.assert_not_called()
        report_name = Path("reports/public/ipados27-dodge-audio-hal.json")
        report_data = (self.reference / report_name).read_bytes()
        (self.reference / report_name).unlink()

        def produce(scratch, reference, missing):
            self.assertEqual(self.reference, reference)
            self.assertEqual(["audio-hal"], missing)
            target = scratch / report_name
            target.parent.mkdir(parents=True)
            target.write_bytes(report_data)
            release = self.sources["audio-hal"].relative_to(self.reference)
            (scratch / release).parent.mkdir(parents=True)
            (scratch / release).symlink_to(self.sources["audio-hal"], target_is_directory=True)

        with mock.patch.object(addon, "ROOT", self.root / "workspace"), mock.patch.object(addon, "build_missing", side_effect=produce) as rebuild:
            self.assertEqual("PASS", self.build()["result"])
        rebuild.assert_called_once()

    def test_report_is_sanitized_and_counts_match(self):
        result = self.build()
        serialized = self.report.read_text()
        self.assertNotIn("/home/", serialized)
        self.assertNotIn(str(self.reference), serialized)
        self.assertNotIn(str(self.output), serialized)
        self.assertEqual(result, json.loads(serialized))
        self.assertEqual("PASS", result["result"])
        self.assertIs(False, result["hardware_tested"])
        self.assertIs(False, result["firmware_included"])
        self.assertEqual((6, 6, 2), tuple(result[name] for name in
                         ("signed_binaries_count", "trust_cache_entries", "launchd_daemons_count")))


if __name__ == "__main__":
    unittest.main()
