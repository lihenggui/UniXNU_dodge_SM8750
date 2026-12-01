#!/usr/bin/env python3
"""Extract the dodge T02 inventory from local captures using libfdt.

Requires Python 3 and libfdt (the libfdt1 package on Debian/Ubuntu).
Use --runtime-dtb if the runtime FDT is outside the existing analysis locator.
--check re-extracts from the source files and compares the parsed JSON read-only.
"""
import argparse
from collections import defaultdict
import ctypes as C
from ctypes.util import find_library
from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys
from tempfile import NamedTemporaryFile
import uuid
import zlib


ROOT = Path(__file__).resolve().parents[1]
BACKUP = ROOT / "backups/CPH2653-20261102T030230Z"
RUNTIME = "device-tree.dtb"
VENDOR = "vendor_boot_a.img"
DTBO = "dtbo_a.img"
CN_SPECS = "https://www.oneplus.com/cn/13/specs"
GLOBAL_SPECS = "https://www.oneplus.com/global/13/specs"
QUALCOMM_CPU = "https://www.qualcomm.com/snapdragon/news/qualcomm-oryon-cpu--discover-the-power-behind-snapdragon-8-elite"
IRIS_REFERENCE = "https://lkml.iu.edu/hypermail/linux/kernel/2507.2/00363.html"
GIB = 1 << 30


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def unique_object(items):
    result = {}
    for key, value in items:
        require(key not in result, f"Duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_json(data):
    return json.loads(data, object_pairs_hook=unique_object)


def cells(raw):
    require(len(raw) % 4 == 0, "Unaligned FDT cells")
    return [value for value, in struct.iter_unpack(">I", raw)]


def number(values):
    return int.from_bytes(struct.pack(f">{len(values)}I", *values), "big")


def strings(raw):
    if raw and raw.endswith(b"\0") and re.fullmatch(rb"[ -~]+(?:\0[ -~]+)*\0", raw):
        return raw[:-1].decode("ascii").split("\0")
    return []


@dataclass
class Node:
    path: str
    parent: "Node | None"
    properties: dict = field(default_factory=dict)
    children: list = field(default_factory=list)

    @property
    def name(self):
        return self.path.rsplit("/", 1)[-1]

    @property
    def status(self):
        return next(iter(self.strings("status")), "unspecified")

    @property
    def enabled(self):
        return (self.status in ("unspecified", "okay", "ok")
                and (self.parent is None or self.parent.enabled))

    def strings(self, key):
        return strings(self.properties.get(key, b""))

    def cells(self, key):
        return cells(self.properties.get(key, b""))

    def scalar(self, key, default=None):
        if key not in self.properties:
            return default
        value, = self.cells(key)
        return value


class FdtReader:
    """Use libfdt for bounds checking and node/property traversal."""

    def __init__(self):
        name = find_library("fdt")
        require(name, "libfdt is required (install libfdt1)")
        self.lib = C.CDLL(name)
        signatures = {
            "fdt_check_full": (C.c_int, C.c_void_p, C.c_size_t),
            "fdt_next_node": (C.c_int, C.c_void_p, C.c_int, C.POINTER(C.c_int)),
            "fdt_get_name": (C.c_void_p, C.c_void_p, C.c_int, C.POINTER(C.c_int)),
            "fdt_first_property_offset": (C.c_int, C.c_void_p, C.c_int),
            "fdt_next_property_offset": (C.c_int, C.c_void_p, C.c_int),
            "fdt_getprop_by_offset": (
                C.c_void_p, C.c_void_p, C.c_int, C.POINTER(C.c_char_p), C.POINTER(C.c_int)
            ),
            "fdt_strerror": (C.c_char_p, C.c_int),
        }
        for name, (result, *args) in signatures.items():
            func = getattr(self.lib, name)
            func.restype, func.argtypes = result, args

    def read(self, blob, source, index=0, offset=0):
        buf = C.c_char_p(blob)
        err = self.lib.fdt_check_full(buf, len(blob))
        require(err == 0, f"{source}[{index}]: {self.lib.fdt_strerror(err).decode()}")
        require(struct.unpack_from(">I", blob, 4)[0] == len(blob),
                f"{source}[{index}]: FDT size differs from container")
        nodes, parents = {}, []
        depth, pos, length = C.c_int(-1), -1, C.c_int()
        while True:
            pos = self.lib.fdt_next_node(buf, pos, C.byref(depth))
            if pos < 0 or depth.value < 0:
                require(pos >= -1, f"{source}[{index}]: bad FDT traversal")
                break
            del parents[depth.value:]
            parent = parents[-1] if parents else None
            ptr = self.lib.fdt_get_name(buf, pos, C.byref(length))
            name = C.string_at(ptr, length.value).decode("ascii")
            path = parent.path.rstrip("/") + "/" + name if parent else "/"
            require(path not in nodes, f"{source}[{index}]: duplicate node {path}")
            node = nodes[path] = Node(path, parent)
            parents.append(node)
            if parent:
                parent.children.append(node)
            prop = self.lib.fdt_first_property_offset(buf, pos)
            while prop >= 0:
                key_ptr = C.c_char_p()
                ptr = self.lib.fdt_getprop_by_offset(buf, prop, C.byref(key_ptr), C.byref(length))
                key = key_ptr.value.decode("ascii")
                require(ptr and key not in node.properties, f"{path}: invalid or duplicate {key}")
                node.properties[key] = C.string_at(ptr, length.value)
                prop = self.lib.fdt_next_property_offset(buf, prop)
            require(prop == -1, f"{path}: bad FDT property traversal")
        return Tree(source, index, offset, len(blob), digest(blob), nodes)


@dataclass
class Tree:
    source: str
    index: int
    offset: int
    size: int
    sha256: str
    nodes: dict
    table_entry: dict | None = None

    def descriptor(self):
        root = self.nodes["/"]
        row = {
            "index": self.index, "offset_bytes": self.offset, "bytes": self.size,
            "sha256": self.sha256, "node_count": len(self.nodes),
            "model": root.strings("model"), "compatible": root.strings("compatible"),
            "qcom,board-id": [hex(v) for v in root.cells("qcom,board-id")],
            "qcom,msm-id": [hex(v) for v in root.cells("qcom,msm-id")],
        }
        if self.table_entry is not None:
            row["dt_table_entry"] = self.table_entry
        return row

    def searchable(self):
        for node in self.nodes.values():
            parts = node.path.split("/")
            if len(parts) > 1 and parts[1] in ("__symbols__", "__fixups__", "__local_fixups__"):
                continue
            if self.source == DTBO and (len(parts) < 3 or parts[2] != "__overlay__"):
                continue
            yield node


def vendor_trees(reader, data):
    require(data[:8] == b"VNDRBOOT", "Invalid vendor_boot magic")
    version, page = struct.unpack_from("<2I", data, 8)
    ramdisk, = struct.unpack_from("<I", data, 24)
    header, size, address = struct.unpack_from("<IIQ", data, 2096)
    require(version == 4 and header == 2128 and page >= header and not page & (page - 1),
            "Unsupported vendor_boot header")
    offset = page + (ramdisk + page - 1) // page * page
    end = offset + size
    require(size > 0 and end <= len(data), "Invalid vendor_boot DTB section")
    trees = []
    while offset < end:
        magic, length = struct.unpack_from(">II", data, offset)
        require(magic == 0xD00DFEED and 40 <= length <= end - offset,
                "Invalid appended vendor_boot FDT")
        trees.append(reader.read(data[offset:offset + length], VENDOR, len(trees), offset))
        offset += length
    return trees, {"header_version": version, "page_bytes": page,
                   "header_bytes": header, "vendor_ramdisk_bytes": ramdisk,
                   "dtb_section_bytes": size, "dtb_load_address": hex(address)}


def overlay_trees(reader, data):
    magic, total, header, width, count, entry_start, page, version = struct.unpack_from(">8I", data)
    entries_end = entry_start + width * count
    require(magic == 0xD7B7AB1E and version == 0 and header == width == 32
            and 0 < count and header <= entry_start <= entries_end <= total <= len(data),
            "Invalid Android DTBO table")
    trees, spans = [], []
    for index in range(count):
        length, offset, dt_id, rev, *custom = struct.unpack_from(">8I", data, entry_start + index * width)
        require(entries_end <= offset and 40 <= length <= total - offset,
                f"Invalid DTBO entry {index}")
        spans.append((offset, offset + length))
        tree = reader.read(data[offset:offset + length], DTBO, index, offset)
        tree.table_entry = {"id": dt_id, "revision": rev, "custom": custom}
        trees.append(tree)
    spans.sort()
    require(all(a[1] <= b[0] for a, b in zip(spans, spans[1:])), "Overlapping DTBO entries")
    return trees, {"table_version": version, "table_bytes": total, "page_bytes": page}


def parse_gpt(name, data, record):
    block = record["sector_size"]
    require(block in (512, 1024, 2048, 4096) and record["kind"] == "primary"
            and record["start_lba"] == 0 and len(data) == record["sector_count"] * block
            and len(data) >= block * 2 and data[510:512] == b"\x55\xaa",
            f"{name}: invalid primary GPT capture")
    magic, version, size, header_crc, reserved, current, alternate, first, last = struct.unpack_from(
        "<8sIIIIQQQQ", data, block
    )
    require(magic == b"EFI PART" and version == 0x10000 and 92 <= size <= block and reserved == 0,
            f"{name}: invalid GPT header")
    header = bytearray(data[block:block + size])
    struct.pack_into("<I", header, 16, 0)
    require(zlib.crc32(header) == header_crc, f"{name}: GPT header CRC mismatch")
    entry_lba, count, width, entries_crc = struct.unpack_from("<QIII", data, block + 72)
    start, end = entry_lba * block, entry_lba * block + count * width
    require(0 < count and width >= 128 and width % 128 == 0 and current == 1
            and current < entry_lba and end <= min(first * block, len(data))
            and first <= last < alternate and (alternate + 1) * block == record["disk_bytes"],
            f"{name}: inconsistent GPT geometry")
    expected = {"current_lba": current, "other_lba": alternate, "first_usable_lba": first,
                "last_usable_lba": last, "entry_lba": entry_lba, "entry_count": count,
                "entry_size": width, "entry_crc32": entries_crc, "header_crc32": header_crc}
    require(all(record["header"][k] == v for k, v in expected.items()),
            f"{name}: GPT header differs from backup manifest")
    require(zlib.crc32(data[start:end]) == entries_crc, f"{name}: GPT entries CRC mismatch")
    partitions = []
    for index in range(count):
        at = start + index * width
        type_guid = data[at:at + 16]
        if not any(type_guid):
            continue
        begin, finish, flags = struct.unpack_from("<QQQ", data, at + 32)
        require(first <= begin <= finish <= last, f"{name}: partition {index + 1} out of range")
        label = data[at + 56:at + 128].decode("utf-16le").split("\0", 1)[0]
        partitions.append({"entry_index": index + 1, "label": label,
                           "type_guid": str(uuid.UUID(bytes_le=type_guid)),
                           "first_lba": begin, "last_lba": finish,
                           "bytes": (finish - begin + 1) * block, "attributes": hex(flags)})
    ordered = sorted(partitions, key=lambda p: p["first_lba"])
    require(all(a["last_lba"] < b["first_lba"] for a, b in zip(ordered, ordered[1:])),
            f"{name}: overlapping GPT partitions")
    return {
        "capture_disk": name[:3], "source": name, "logical_block_bytes": block,
        "logical_blocks": alternate + 1, "capacity_bytes": (alternate + 1) * block,
        "first_usable_lba": first, "last_usable_lba": last, "alternate_header_lba": alternate,
        "partition_entry_lba": entry_lba, "partition_entry_count": count,
        "partition_entry_bytes": width, "partitions": partitions,
    }


# Export explicit binding fields and constrained families. Large tuning tables,
# register programming sequences and identity/boot properties stay in the input.
PROPERTIES = re.compile(
    r"(?:device_type|label|[\w,-]*-names?|[\w,-]*firmware(?:_name|-names?)?|[\w,-]*fw-name"
    r"|[\w,-]*(?:-microvolts?|-microamps?|-frequency|-hz|-clk-rate|-clk-rate-hs|-clk-rate-disconnected)"
    r"|[\w,-]*-supply|#(?:address|size|interrupt|iommu|gpio|clock|phy|power-domain|reset|mbox|thermal-sensor)-cells"
    r"|ranges|alloc-ranges|size|alignment|no-map|reusable|linux,cma-default|dma-(?:non)?coherent"
    r"|redistributor-stride|#redistributor-regions|mboxes|interrupts(?:-extended)?|interrups|interrupt-parent"
    r"|iommus|iommu-addresses|iommu-map(?:-mask)?|qcom,(?:iommu[^/]*|iova-[^/]*|secure-context-bank|smmu-[^/]*|sid-range|num-tbu)"
    r"|clocks|assigned-clocks|assigned-clock-parents|assigned-clock-rates|power-domains|resets|phys|extcon"
    r"|memory-regions?|msi-parent|shmem|qcom,qmp|transport|qcom,glink-(?:channels|label)|qcom,remote-pid|qcom,child-id"
    r"|qcom,(?:pas-id|dtb-pas-id|smem-states|edge|ipcc-[^/]*|tcs-config|drv-id|drv-offset|tcs-offset)"
    r"|pinctrl-[0-9]+|[\w,-]*(?:gpios?|gpio_[a-z0-9_]+)|qcom,sn-(?:irq|ven|clkreq|szone)|nxp,sn-vbat"
    r"|remote-endpoint|operating-points(?:-v2)?|opp-(?:hz|microvolt|level)|required-opps|qcom,thermal[^/]*"
    r"|linux,(?:code|input-type|can-disable)|gpio-key,wakeup|debounce-interval|enable-method|next-level-cache"
    r"|capacity-dmips-mhz|dynamic-power-coefficient|cache-level|clock-rates|clock-cntl-level|freq-table-hz"
    r"|lanes-per-direction|dev-ref-clk-freq|vote|perf|shared-ice-cfg|qcom,(?:mcq[^/]*|esi[^/]*|cluster-mask|prime-mask|silver-mask|max-cpus)"
    r"|usb-role-switch|usb-phy|usb-repeater|dr_mode|maximum-speed|[\w,-]*eusb2[^/]*|qcom,(?:dp|gsi)-[\w-]+"
    r"|[\w,-]*-src|sensor-position-(?:yaw|pitch|roll)|csiphy-sd-index|cci-master|cell-index|probe_intent"
    r"|rgltr-(?:load-current|max-voltage|min-voltage|cntrl-support)|ftm_setting_compatible"
    r"|qcom,led[^/]*|qcom,(?:flash|torch|current|duration|switch)[\w,-]*"
    r"|qcom,mdss-dsi-bl-[\w-]+|qcom,mdss-dsi-panel-(?:type|name)|bl-[\w-]+"
    r"|chipset-\d+|chip-name|sensor-type|is-virtual-sensor|master-id|smem-id|Hw,sim_det|oplus,uim-reset-pin"
    r"|sup-hbm-mode|need_lb_algo|threeaxis_hall_support|new_posupdate_support|position_judge_tolen"
    r"|sound-channel|qcom,model|asoc-codec(?:-names)?|qcom,audio-routing|qcom,cdc-dmic\d+-gpios"
    r"|qcom,(?:ports|port-mapping|num-ports|master-id|swr-[\w-]+|wcn-bt(?:-ext)?|codec-[\w-]+)"
    r"|qcom,bt-[\w-]+-config|qcom,wakeup-byte|supported-ids|qcom,wlan-rc-num"
    r"|power-mode|power-num|poweron-level|delay-time|ldo-config|ir-spi-mode|vdd-(?:type|min-vol|max-vol)"
    r"|oplus,ic_(?:type|index)|oplus,vooc-version|thermal-sensors|polling-delay(?:-passive)?|temperature|hysteresis|type"
    r"|qcom,(?:speed-bin|initial-pwrlevel|gpu-freq|bus-freq|bus-min|bus-max|acd-level))"
)

REFS = {
    "clocks": "#clock-cells", "assigned-clocks": "#clock-cells",
    "assigned-clock-parents": "#clock-cells", "power-domains": "#power-domain-cells",
    "iommus": "#iommu-cells", "phys": "#phy-cells", "resets": "#reset-cells",
    "interrupts-extended": "#interrupt-cells", "mboxes": "#mbox-cells",
    "thermal-sensors": "#thermal-sensor-cells", "msi-parent": "#msi-cells",
    "qcom,smem-states": "#qcom,smem-state-cells",
    "memory-region": None, "memory-regions": None, "operating-points-v2": None, "required-opps": None,
    "remote-endpoint": None, "next-level-cache": None, "interrupt-parent": None,
    "qcom,qmp": None, "shmem": None, "shared-ice-cfg": None, "asoc-codec": None,
    "usb-phy": None, "usb-repeater": None, "led-sources": None,
    "flash-source": None, "torch-source": None, "switch-source": None,
}
GPIO_REFERENCE_NAMES = re.compile(
    r"gpio|,sn-(?:ven|clkreq|irq)$|nxp,sn-vbat$|oplus-(?:esim|sim2)-(?:det|en)$", re.I
)


def raw_value(raw):
    if not raw:
        return True
    values = strings(raw)
    if values:
        return values[0] if len(values) == 1 else values
    if len(raw) % 4:
        return {"hex_bytes": raw.hex()}
    values = cells(raw)
    return values[0] if len(values) == 1 else values


def registers(node):
    if "reg" not in node.properties:
        return []
    parent = node.parent
    ac = parent.scalar("#address-cells", 2)
    sc = parent.scalar("#size-cells", 1)
    raw = node.cells("reg")
    if not 1 <= ac <= 3 or not 0 <= sc <= 2 or len(raw) % (ac + sc):
        return []
    names = node.strings("reg-names")
    result = []
    for index, offset in enumerate(range(0, len(raw), ac + sc)):
        address = raw[offset:offset + ac]
        row = {"address": hex(number(address))} if ac <= 2 else {
            "address_cells": [hex(value) for value in address]
        }
        if sc:
            row["bytes"] = number(raw[offset + ac:offset + ac + sc])
        if index < len(names):
            row["name"] = names[index]
        result.append(row)
    return result


def translation(node, address, size):
    bus = node.parent
    while bus.parent is not None:
        if "ranges" not in bus.properties:
            return None
        ac, sc = bus.scalar("#address-cells", 2), bus.scalar("#size-cells", 1)
        pc = bus.parent.scalar("#address-cells", 2)
        values = bus.cells("ranges")
        stride = ac + pc + sc
        if not stride or len(values) % stride:
            return None
        if values:
            translated = []
            for i in range(0, len(values), stride):
                start = number(values[i:i + ac])
                target = number(values[i + ac:i + ac + pc])
                span = number(values[i + ac + pc:i + stride])
                if start <= address and address + size <= start + span:
                    translated.append(target + address - start)
            if len(translated) != 1:
                return None
            address = translated[0]
        bus = bus.parent
    return hex(address)


class Inventory:
    def __init__(self, runtime, trees, sources, containers):
        self.search_index = [
            (tree, node, node.name, tuple(node.strings("compatible")))
            for tree in trees for node in tree.searchable()
        ]
        self.sources = sources
        self.containers = containers
        self.nodes = runtime.nodes
        self.handles = {}
        for node in self.nodes.values():
            key = node.scalar("phandle")
            if key is not None:
                require(key not in self.handles, f"Duplicate runtime phandle {key:#x}")
                self.handles[key] = node

    def references(self, array, width):
        result, i = [], 0
        while i < len(array):
            if array[i] == 0:
                result.append(None)
                i += 1
                continue
            target = self.handles.get(array[i])
            if target is None:
                return None
            nargs = target.scalar(width, 0 if width == "#msi-cells" else None) if width else 0
            if nargs is None or i + 1 + nargs > len(array):
                return None
            args = array[i + 1:i + 1 + nargs]
            row = {"provider": target.path, "args": args}
            if width == "#iommu-cells" and args:
                row["stream_id"] = hex(args[0])
                if len(args) == 2:
                    row["stream_match_mask"] = hex(args[1])
            if width == "#gpio-cells" and len(args) == 2:
                row.update(pin=args[0], flags=hex(args[1]))
            if target.strings("regulator-name"):
                row["regulator"] = target.strings("regulator-name")[0]
                for unit in ("min-microvolt", "max-microvolt"):
                    if f"regulator-{unit}" in target.properties:
                        row[unit.replace("-", "_")] = target.scalar(f"regulator-{unit}")
            result.append(row)
            i += 1 + nargs
        return result

    def iommu_addresses(self, array):
        windows, index = [], 0
        while index < len(array):
            node = self.handles.get(array[index])
            if node is None or node.parent is None:
                return None
            ac = node.parent.scalar("#address-cells", 2)
            sc = node.parent.scalar("#size-cells", 1)
            addr, next_index = index + 1 + ac, index + 1 + ac + sc
            if next_index > len(array) or ac not in (1, 2) or sc not in (1, 2):
                return None
            start = number(array[index + 1:addr])
            size = number(array[addr:next_index])
            windows.append({"device": node.path, "iova": hex(start), "bytes": size})
            index = next_index
        return windows

    def interrupt_parent(self, node):
        while node is not None:
            if "interrupt-parent" in node.properties:
                node = self.handles.get(node.scalar("interrupt-parent"))
            else:
                node = node.parent
            if node and "#interrupt-cells" in node.properties:
                return node.path
        return None

    def describe(self, node, extra=()):
        row = {"path": node.path, "compatible": node.strings("compatible"),
               "status": node.status, "enabled_in_runtime_tree": node.enabled}
        regs = registers(node)
        for reg in regs:
            if "address" in reg and "bytes" in reg:
                phys = translation(node, int(reg["address"], 16), reg["bytes"])
                if phys is not None:
                    reg["physical"] = phys
        if regs:
            row["reg"] = regs
        elif "reg" in node.properties:
            row["reg_cells"] = node.cells("reg")
        properties, links = {}, {}
        for key, raw in sorted(node.properties.items()):
            if key in ("compatible", "status", "reg") or not (key in extra or PROPERTIES.fullmatch(key)):
                continue
            properties[key] = raw_value(raw)
            if not raw or len(raw) % 4:
                continue
            if key in REFS:
                resolved = self.references(cells(raw), REFS[key])
            elif key == "iommu-addresses":
                resolved = self.iommu_addresses(cells(raw))
            elif (key.endswith(("-supply", "-src", "-handle")) or re.fullmatch(r"pinctrl-\d+", key)):
                resolved = self.references(cells(raw), None)
            elif (len(raw) >= 12 and GPIO_REFERENCE_NAMES.search(key)
                  and key not in ("gpio-req-tbl-num", "gpio-req-tbl-flags")):
                resolved = self.references(cells(raw), "#gpio-cells")
            else:
                continue
            if resolved is not None:
                links[key] = resolved
        if "interrupts" in node.properties and (controller := self.interrupt_parent(node)):
            row["interrupt_controller"] = controller
        if properties:
            row["properties"] = properties
        if links:
            row["references"] = links
        return row

    def group(self, names, *, properties=None, values=None, extra=(), scope=None):
        """Search node names/compatibles and optional explicit property selectors."""
        node_re = re.compile(names, re.I)
        key_re = re.compile(properties, re.I) if properties else None
        value_re = re.compile(values, re.I) if values else None
        path_re = re.compile(scope, re.I) if scope else None
        evidence = {source: defaultdict(list) for source in (RUNTIME, VENDOR, DTBO)}
        runtime_nodes = []
        for tree, node, node_name, compatible in self.search_index:
            if path_re and not path_re.search(node.path):
                continue
            fields = ()
            if key_re:
                fields = tuple(sorted(
                    k for k, v in node.properties.items()
                    if key_re.fullmatch(k)
                    and (not value_re or any(value_re.search(s) for s in strings(v)))
                ))
            if not fields and not any(node_re.fullmatch(s) for s in (node_name, *compatible)):
                continue
            if tree.source == RUNTIME:
                runtime_nodes.append(self.describe(node, (*extra, *fields)))
            else:
                evidence[tree.source][(node.path, compatible, node.status, fields)].append(tree.index)

        return {
            "observed_in_captured_dtb": bool(runtime_nodes),
            "search_criteria": {"node_name_or_compatible_fullmatch_regex": names,
                                "property_name_fullmatch_regex": properties,
                                "property_text_search_regex": values, "path_search_regex": scope},
            "runtime_nodes": runtime_nodes,
            "firmware_matches": {
                source: [
                    {"path": path, "compatible": list(compatible), "status": status,
                     "matching_properties": list(fields), "tree_indices": indices}
                    for (path, compatible, status, fields), indices in sorted(evidence[source].items())
                ] for source in (VENDOR, DTBO)
            },
        }

    def document(self, name, groups, *, inputs=(), **fields):
        return {
            "schema_version": 1,
            "subsystem": name,
            "device": {"hardware": "OnePlus 13 PJZ110 (CN)", "codename": "dodge", "soc": "SM8750",
                       "firmware_model": "CPH2653", "firmware_build": "CPH2653_16.0.1.304(EX01)"},
            "scope": {
                "runtime": "Previously captured Android FDT from this handset.",
                "vendor_boot": "All base DTBs in the captured DTB section, including other Qualcomm families.",
                "dtbo": "All raw overlay entries. Fragment paths refer to unmerged trees and status is local.",
                "register_addresses": "The address field is bus-local. Physical addresses are emitted only "
                                      "when the FDT supplies a complete translation to the root.",
                "hardware_tested": False,
            },
            "provenance": {
                "sources": {key: self.sources[key] for key in
                            ("manifest.json", RUNTIME, VENDOR, DTBO, "hardware/cph2653.json", *inputs)},
                "fdt_inputs": self.containers,
            },
            **fields, "components": groups,
        }


def spans(node):
    return [(int(r["address"], 16), r["bytes"]) for r in registers(node)]


def span_row(start, end):
    return {"start": hex(start), "end_exclusive": hex(end), "bytes": end - start}


def boot_fdt_observations(reader, boot):
    require(boot[:8] == b"ANDROID!" and struct.unpack_from("<I", boot, 40)[0] == 4,
            "Unexpected boot_a.img header")
    # Boot v4 has no DTB section. Check for standalone, valid FDTs
    # embedded elsewhere in the partition, such as the empty kernel FDT.
    trees = []
    offset = boot.find(b"\xd0\x0d\xfe\xed")
    while 0 <= offset <= len(boot) - 40:
        _, length, _, _, _, version, _, _, _, _ = struct.unpack_from(">10I", boot, offset)
        if 40 <= length <= len(boot) - offset and version == 17:
            blob = boot[offset:offset + length]
            if reader.lib.fdt_check_full(C.c_char_p(blob), length) == 0:
                tree = reader.read(blob, "boot_a.img", len(trees), offset)
                trees.append(tree)
        offset = boot.find(b"\xd0\x0d\xfe\xed", offset + 4)
    require(all(len(t.nodes) == 1 and not t.nodes["/"].properties for t in trees),
            "Unexpected hardware-bearing embedded FDT in boot_a.img")
    return {"android_boot_header_version": 4,
            "embedded_empty_fdts": [tree.descriptor() for tree in trees]}


def memory_inventory(inv, board, cdt, ocdt, runtime_blob, boot_fdt):
    group = inv.group
    mem = inv.nodes["/memory"]
    memory = spans(mem)
    expected = board["observations"]
    require(memory == [(int(r["start"], 16), int(r["size"], 16)) for r in expected["memory_ranges"]],
            "Runtime memory intervals differ from hardware/cph2653.json")
    total = sum(size for _, size in memory)
    require(total == expected["memory_ranges_total_bytes"], "Runtime memory total differs from capture")

    ddr = inv.nodes["/ddr-regions"]
    banks = []
    for key in sorted(ddr.properties):
        if not re.fullmatch(r"region\d+", key):
            continue
        raw = ddr.cells(key)
        require(len(raw) == 10, f"{ddr.path}/{key}: unexpected DDR record")
        start, size = number(raw[:2]), number(raw[2:4])
        require(size > 0, f"{ddr.path}/{key}: empty DDR region")
        banks.append({"property": key, **span_row(start, start + size),
                      "remaining_vendor_cells": [hex(v) for v in raw[4:]]})
    bootargs = inv.nodes["/chosen"].strings("bootargs")[0]
    # Keep only the DDR capacity field. Bootargs include device identifiers.
    ddr_info = re.search(r"(?:^| )device_info\.ddr_info=(\d+\|){4}(\d+)(?= |$)", bootargs)
    installed = sum(bank["bytes"] for bank in banks)
    require(ddr_info and int(ddr_info.group(2)) * GIB == installed and installed in (12*GIB, 16*GIB, 24*GIB),
            "DDR region total differs from bootloader-reported capacity")

    reserve = inv.nodes["/reserved-memory"]
    reservations = [inv.describe(n) for n in reserve.children]
    static_reservations = [(n.path, start, start + size) for n in reserve.children
                           for start, size in spans(n) if size and n.enabled]
    for node, existing in zip(reserve.children, expected["reserved_memory"], strict=True):
        require(node.path == existing["path"] and node.enabled == existing["enabled_in_tree"]
                and spans(node) == [(int(r["start"], 16), int(r["size"], 16)) for r in existing["ranges"]],
                f"{node.path}: runtime reservation differs from hardware/cph2653.json")

    header_reservations = []
    offset = struct.unpack_from(">I", runtime_blob, 16)[0]
    while True:
        start, size = struct.unpack_from(">QQ", runtime_blob, offset)
        if start == size == 0:
            break
        header_reservations.append(span_row(start, start + size))
        offset += 16

    mapped = sorted((start, start + size) for start, size in memory if size)
    require(all(a[1] <= b[0] for a, b in zip(mapped, mapped[1:])), "Overlapping /memory ranges")
    bounds = [(int(b["start"], 16), int(b["end_exclusive"], 16)) for b in banks]
    require(all(a[1] <= b[0] for a, b in zip(bounds, bounds[1:])), "Overlapping DDR banks")
    require(all(any(lo <= a < b <= hi for lo, hi in bounds) for a, b in mapped),
            "A nonempty /memory interval is outside installed DDR banks")
    holes = []
    for lo, hi in bounds:
        cursor = lo
        for start, end in [(a, b) for a, b in mapped if lo <= a < hi] + [(hi, hi)]:
            if cursor < start:
                holes.append({**span_row(cursor, start), "overlapping_enabled_static_reservations": [
                    path for path, rstart, rend in static_reservations if cursor < rend and rstart < start
                ]})
            cursor = end
    require(sum(hole["bytes"] for hole in holes) + total == installed, "DDR hole totals disagree")

    cpus, clusters = [], []
    for cluster in inv.nodes["/cpus/cpu-map"].children:
        nodes = [inv.handles[core.scalar("cpu")] for core in cluster.children]
        cpus.extend({"mpidr": hex(number(node.cells("reg"))), **inv.describe(node)} for node in nodes)
        clusters.append({"path": cluster.path, "core_count": len(nodes),
                         "cpu_paths": [node.path for node in nodes],
                         "core_class_inferred_from_topology": {6: "Oryon-M (performance)",
                                                              2: "Oryon-L (prime)"}[len(nodes)]})
    require([c["core_count"] for c in clusters] == [6, 2]
            and [c["mpidr"] for c in cpus] == [c["affinity"] for c in expected["cpu"]]
            and all(c["enabled_in_runtime_tree"] for c in cpus), "CPU topology differs from capture")

    return inv.document("platform-memory", {
        "memory_map": group(r"memory(?:@\w+)?|ddr-regions"),
        "gic": group(r"arm,gic-v3(?:-its)?", extra=("interrupt-controller", "msi-controller")),
        "psci_timer": group(r"psci|arm,psci(?:-[0-9.]+)?|arm,armv8-timer", extra=("method",)),
        "smem_glink_ipcc": group(
            r"(?:qcom,)?(?:smem|smem[-_]mailbox|glink|glinkpkt|glink-edge|smp2p-(?:modem|adsp|cdsp)|sun-ipcc|ipcc@\w+)",
            extra=("qcom,smem", "qcom,ipc", "hwlocks", "qcom,remote", "qcom,glink-channels")),
        "rpmh_cmd_db": group(
            r"qcom,(?:rpmh-rsc|cmd-db)|drv@\d+",
            extra=("qcom,drv-config", "qcom,hw-channel", "qcom,tcs-config", "qcom,cz-id")),
        "spmi": group(r"qcom,spmi-pmic-arb(?:-debug)?"),
        "tlmm": group(r"qcom,(?:sunp?|sm8750)-tlmm", extra=("gpio-controller", "interrupt-controller")),
        "rtc": group(r"qcom,pm\w+-rtc|rtc@\w+", extra=("allow-set-time", "nvmem-cells")),
        "smmu": group(r"(?:qcom,qsmmu-v500|qcom,qsmmuv500-tbu|qcom,qtb500|arm,smmu-v[23])",
                      extra=("qcom,stream-id-range", "qcom,num-qtb-ports", "qcom,handoff-smrs",
                             "qcom,use-3-lvl-tables", "#global-interrupts")),
    }, inputs=("boot_a.img", "cdt.img", "ocdt.img"),
        dram={
            "installed_bytes": installed, "installed_gib": installed // GIB,
            "bootargs_ddr_info_capacity_gib": int(ddr_info.group(2)), "bootloader_ddr_banks": banks,
            "memory_node_ddr_device_type": mem.scalar("ddr_device_type"),
            "runtime_memory_reg_entries": [span_row(start, start + size) for start, size in memory],
            "runtime_memory_reg_total_bytes": total,
            "runtime_memory_reg_total_gib": total / GIB,
            "installed_bytes_outside_memory_reg": installed - total, "holes_inside_ddr_banks": holes,
            "reserved_memory_nodes": reservations, "fdt_header_reservations": header_reservations,
            "capacity_skus_from_oneplus_cn": {"gib": [12, 16, 24], "url": CN_SPECS},
            "notes": "The first four cells in each bootloader /ddr-regions record encode base and size. "
                     "The map sum agrees with the DDR capacity field in /chosen/bootargs. "
                     "Some static reservations overlap /memory entries, so this sum is a DT map total "
                     "and may differ from OS-usable memory.",
        },
        cpu_topology={"clusters": clusters, "cpus": cpus, "vendor_context_url": QUALCOMM_CPU,
                      "core_class_basis": "Cluster sizes and capacity-dmips-mhz. Runtime CPU compatible is arm,armv8."},
        source_observations={
            "boot_a.img": boot_fdt,
            "cdt.img": {"all_zero": not any(cdt), "validated_capacity_gib": None},
            "ocdt.img": {"fourcc": ocdt[:4].decode("ascii"), "contains_standard_cdt_magic": b"CDT\0" in ocdt,
                         "validated_capacity_gib": None,
                         "note": "OEM payload with no validated DDR-bank or capacity record."},
        })


def ufs_inventory(inv, luns):
    group = inv.group
    return inv.document("ufs", {
        "host": group(r"qcom,ufshc|ufshc@\w+|qos[01]", scope=r"/(?:ufshc@\w+)(?:/|$)",
                      extra=("qcom,ice-use-hwkm", "qcom,enforce-high-irq-cpus")),
        "phy": group(r"qcom,ufs-phy-[\w-]+|ufsphy_mem@\w+"),
        "dma_reservation": group(r"ufshc_dma_resv_region"),
        "mcq": group(r"qcom,ufs[-_,]mcq[\w,-]*|(?:ufs[-_])?mcq(?:@\w+)?",
                     properties=r"reg-names", values=r"^mcq_(?:sqd|vs)$", scope=r"/ufshc@\w+$"),
    }, inputs=tuple(lun["source"] for lun in luns),
        ufs_generation={"value": "UFS 4.0", "source": CN_SPECS},
        gpt={
            "luns": luns,
            "total_captured_capacity_bytes": sum(lun["capacity_bytes"] for lun in luns),
            "lun_identification": "Capture labels sda through sdf. Hardware LUN IDs were unavailable.",
            "guid_policy": "Partition type GUIDs are retained. Unique disk GUIDs and unique partition GUIDs are omitted.",
            "mcq_scope": "mcq_sqd and mcq_vs windows, MSI parent and ESI affinity are DT declarations. "
                         "Queue count and enable state require controller readback.",
        })


def usb_inventory(inv):
    group = inv.group
    return inv.document("usb", {
        "dwc3": group(r"qcom,dwc-usb3-msm|snps,dwc3|ssusb@\w+|dwc3@\w+|dwc3_mem_region"
                      r"|qcom,usb-audio-qmi-dev", extra=("num-hc-interrupters", "qcom,usb-audio-stream-id",
                                                        "qcom,usb-audio-intr-num")),
        "phys": group(r"(?:hsphy|ssphy)@\w+|qcom,usb-[\w-]*phy|qcom,pmic-eusb2-repeater",
                      extra=("qcom,phy-reg-offset", "qcom,qmp-phy-reg-offset",
                             "qcom,vdd-voltage-level", "qcom,vdd-max-load-uA")),
        "type_c_ucsi_pd": group(
            r"qcom,(?:ucsi(?:-glink)?|pmic_glink|qti-pmic-glink|pdphy)|connector|usb-c-connector|oplus,adsp_pps",
            scope=r"pmic_glink|ucsi|typec|type-c|/[^/]*pdphy|/__overlay__/oplus,adsp_pps"),
        "dedicated_tcpc_or_pd_ic": group(
            r"(?:[\w,-]+,)?(?:tcpc|tcpci|fusb30[0-9]|rt17[0-9]{2}|tusb32[0-9]|tps6598[0-9]|ptn51[0-9]{2})(?:@\w+)?"),
        "dp_alt_mode": group(
            r"qcom,(?:altmode(?:-glink)?|dp-display|dp_display@\w+)|(?:ps88\d+|nb7vp\w+|redriver|retimer)(?:@\w+)?"),
        "type_c_connector_graph": group(r"port|endpoint", scope=r"ucsi|ssusb|/connector/"),
    }, connector_control="UCSI and DP Alt Mode are exposed through PMIC GLINK. "
                         "The Type-C connector graph links to the Qualcomm DWC3 wrapper.")


def bluetooth_inventory(inv, wifi):
    group = inv.group
    bt = inv.nodes["/soc/bt_peach"]
    wlan = inv.nodes[wifi["wlan_node"]]
    shared = []
    for bkey in sorted(bt.properties):
        if not bkey.endswith("-supply"):
            continue
        for wkey in sorted(wlan.properties):
            if wkey.endswith("-supply") and bt.properties[bkey] == wlan.properties[wkey]:
                node = inv.handles[bt.scalar(bkey)]
                shared.append({"bluetooth": bkey, "wlan": wkey, "provider": node.path,
                               "regulator": node.strings("regulator-name")[0]})
    uart_path, = inv.nodes["/aliases"].strings("hsuart0")
    uart = inv.nodes[uart_path]
    pin_roots = dict.fromkeys(inv.handles[h].path for key in uart.properties
                             if re.fullmatch(r"pinctrl-\d+", key) for h in uart.cells(key))
    uart_pins = [inv.describe(node, ("pins", "function", "drive-strength"))
                 for path in pin_roots for node in inv.nodes.values()
                 if node.path.startswith(path + "/") and "pins" in node.properties]
    actual_id, = wlan.cells("supported-ids")
    pci_id = "17cb:" + f"{actual_id:04x}"
    require(pci_id == wifi["supported_pci_device"] and wlan.strings("compatible") == [wifi["compatible"]]
            and bt.enabled and inv.nodes[uart_path].enabled and shared, "Peach radio topology mismatch")
    return inv.document("bluetooth", {
        "bluetooth_power": group(r"bt_peach|qcom,peach-bt|qcom,qbt-handler"),
        "uart": group(r"(?:qcom,)?qup_uart@\w+|qcom,msm-geni-serial-hs"),
        "chip_part_number": group(r"(?:[\w,-]+,)?wcn78[56][016](?:[-_](?:bt|wifi))?(?:@\w+)?",
                                  properties=r"(?:qcom,)?(?:chip-name|chipset|model|bt-chip-id|wlan-chip-id)",
                                  values=r"\bwcn78[56][016]\b"),
        "bluetooth_soundwire": group(r"qcom,lpass-bt-swr|qcom,btfmswr_slave"),
        "wlan": group(r"qcom,cnss-peach(?:@\w+)?"),
        "uart_pin_mux": group(r"[^/]*qup[^/]*uart[^/]*|[^/]*uart[^/]*(?:cts|rts|tx|rx)[^/]*",
                              extra=("pins", "function", "drive-strength")),
    }, inputs=("hardware/dodge-wifi.json",),
        transport={
            "family": "Qualcomm Peach", "uart_alias": "hsuart0", "uart_candidate": uart_path,
            "uart_basis": "Enabled GENI HS UART with wake byte 0xfd. The Peach node has no direct UART phandle.",
            "wlan_supported_pci_id": pci_id, "wlan_pci_id_live_observed": False,
            "shared_supply_phandles": shared, "uart_candidate_pin_mux": uart_pins,
        })


def audio_inventory(inv):
    group = inv.group
    sound = inv.nodes["/soc/spf_core_platform/sound"]
    routes = sound.strings("qcom,audio-routing")
    dmics = sorted({route for route in routes if re.fullmatch(r"Digital Mic\d+", route)})
    return inv.document("audio", {
        "adsp_lpass": group(
            r"remoteproc-adsp@\w+|qcom,sun-adsp-pas|qcom,adsp-(?:loader|notify)|spf_core_platform"
            r"|qcom,lpass-cdc(?:-[\w-]+)?|qcom,audio-(?:ref-clk|prm|pkt)|qcom,gpr|qcom,spf_core"
            r"|qcom,adsp_qrtr|qcom,glinkpkt-[\w-]+-lpass|glink-edge",
            scope=r"adsp|lpass|spf_core_platform"),
        "soundwire": group(r"qcom,(?:swr-mstr|lpass-bt-swr|btfmswr_slave|wcd939x[\w_-]*|wsa88\w+|pmih010x-swr-haptics)"
                           r"|[\w-]+_swr_m(?:aster|str)", extra=("reg-slave", "qcom,swr-port-params")),
        "speaker_smart_pas": group(r"awinic,aw882xx_smartpa|aw882xx_smartpa@\w+",
                                   extra=("f0-enable", "sync-load", "monitor-mode")),
        "speaker_top_bottom_assignment": group(r"(?:top|bottom)[_-]?(?:speaker|spk|smartpa)(?:@\w+)?",
                                                properties=r"(?:label|sound-name-prefix|speaker-position)",
                                                values=r"(?:top|bottom)"),
        "sound_card": group(r"sound|qcom,sun-asoc-snd"),
        "mic_mux": group(r"cdc_dmic\d\d_pinctrl|dmic\d\d_(?:clk|data)_(?:active|sleep)"
                         r"|qcom,wcd-mb[1-4]-reg", extra=("pins", "function", "drive-strength")),
    }, microphone_routing={"digital_mic_inputs": dmics,
                           "digital_mic_count_in_routing": len(dmics),
                           "source": sound.path + "/qcom,audio-routing",
                           "product_audio_spec": CN_SPECS,
                           "scope": "Logical routes. Physical microphone placement is unspecified."},
        speaker_notes="I2C SmartPA addresses 0x34 and 0x35 use sound-channel 0 and 1 respectively. "
                      "The captured routing gives no top/bottom assignment.")


def video_inventory(inv):
    group = inv.group
    return inv.document("video", {
        "codec": group(r"(?:qcom,)?(?:vidc@\w+|msm-vidc|(?:sm8750|kera|tuna)-vidc(?:-v2)?|iris(?:@\w+)?)"),
        "clock_power_controller": group(r"qcom,(?:sun|sunp|kera|tuna|sm8750)-videocc(?:-v2)?"),
        "codec_context_banks": group(r"qcom,vidc,cb-[\w-]+|iommu_region_partition",
                                     scope=r"/(?:qcom,)?(?:vidc|iris)@\w+/"),
        "reserved_firmware_memory": group(r"video_region(?:@\w+)?"),
        "firmware_name_property": group(r"(?!)", properties=r"(?:(?:qcom,)?firmware(?:-names?|_name)|[\w,-]*fw-name)",
                                        scope=r"/(?:(?:qcom,)?(?:vidc|iris)(?:@\w+)?|video_region(?:@\w+)?)(?:/|$)"),
    }, upstream_platform_reference={"ip": "Iris VPU v3.5", "firmware": "qcom/vpu/vpu35_4v.mbn",
                                    "source": IRIS_REFERENCE,
                                    "scope": "Linux patch for the SM8750 platform. The stock filename is unspecified."},
        scope_note="The stock video codec compatible is qcom,sm8750-vidc-v2. "
                  "Its power-domain labels include iris-ctl. A loadable codec firmware filename "
                  "is unspecified in the captured codec nodes.")


def power_inventory(inv, board):
    group = inv.group
    panel = board["observations"]["selected_panel_from_bootargs"]["name"]
    zones = [n for n in inv.nodes.values() if n.name == "thermal-zones"]
    thermal = []
    for container in zones:
        for zone in container.children:
            row = inv.describe(zone)
            row["trips"] = [inv.describe(trip) for child in zone.children if child.name == "trips"
                            for trip in child.children]
            thermal.append(row)
    gpu = inv.nodes["/soc/qcom,kgsl-3d0@3d00000/qcom,gpu-pwrlevel-bins"]
    bins = []
    for node in gpu.children:
        bins.append({"table": inv.describe(node),
                     "levels": [inv.describe(level) for level in node.children]})
    return inv.document("power", {
        "spmi_pmics": group(r"qcom,spmi-pmic|(?:qcom,)?pm[a-z]*\d\w*@\w+"),
        "pm8550b_named_binding": group(r"(?:qcom,)?pm8550b(?:@\w+|-[\w-]+)?",
                                      properties=r"(?:regulator-name|qcom,pmic-name)", values=r"\bpm8550b\b"),
        "fuel_gauge": group(r"(?:oplus,)?(?:mms_gauge|virtual_gauge|adsp_gauge|qbg)(?:@\w+)?"
                            r"|(?:qcom,)?qpnp-fg[\w-]*|(?:ti,)?bq27\w+(?:@\w+)?"),
        "wired_charging_pd_pps_supervooc": group(
            r"(?:qcom,)?(?:battery_charger|ucsi|ucsi-glink|smb1501@\w+)"
            r"|(?:oplus,)?(?:adsp[-_](?:pps|voocphy|ufcs)|pm8550_charger|pps_charge|vooc|hal_sm8350|oplus_chg_core)"
            r"|oplus,(?:chg_wired|wired|chg_wired_phy)",
            extra=("oplus,ic_type", "oplus,ic_index")),
        "wireless_charging": group(
            r"(?:qcom,)?idt9418@\w+|(?:oplus,)?(?:rx-nu1669|nu1669@\w+|chg_wls|rx_nu1669|cp_nu1669)",
            extra=("oplus,rx_ic", "oplus,cp_ic", "oplus,ic_type", "oplus,ic_index")),
        "wireless_firmware_name": group(r"(?!)", properties=r"qcom,wireless-fw-name"),
        "thermal_controllers": group(r"qcom,(?:tsens-v\d+|spmi-temp-alarm|qmi-sensors)|thermal-zones"),
        "cpu_dvfs": group(r"arm,scmi|qcom,cpufreq-(?:cdev|thermal)|qcom,cpucp@\w+|cpu-cluster[01]"
                          r"|protocol@13", extra=("qcom,cpus", "freq-table", "qcom,freq-table", "qcom,cpufreq-table")),
        "cpu_static_opp_tables": group(r"(?!)", properties=r"operating-points(?:-v2)?",
                                       scope=r"(?:^|/)cpus?/cpu(?:@\w+|[_-]\w+)(?:/|$)"),
        "gpu_power_level_tables": group(r"qcom,gpu-pwrlevels-bins|qcom,gpu-pwrlevel-bins|qcom,gpu-pwrlevels-\d+"),
        "selected_panel_backlight": group(re.escape(panel)),
        "discrete_backlight": group(r"(?:[\w,-]+,)?(?:pwm-backlight|gpio-backlight|led-backlight|"
                                    r"backlight(?:@\w+)?|lm36\d{2}(?:@\w+)?)"),
    }, thermal_zones=thermal, gpu_power_bins=bins,
        cpu_dvfs_note="CPU clock selectors in /cpus point to SCMI protocol 0x13. "
                      "The stock tree supplies cooling-policy and frequency-domain data. "
                      "It supplies no static operating-points property on the runtime CPU nodes.",
        wireless_note="NU1669 is an enabled I2C receiver/charge-pump declaration. "
                      "IDT9418 appears separately under the PMIC GLINK debug I2C bus and as a firmware filename. "
                      "The debug path alone does not establish which chip is populated.",
        selected_panel=board["observations"]["selected_panel_from_bootargs"])


def modem_inventory(inv):
    group = inv.group
    return inv.document("modem-gnss", {
        "modem_pas_pil_mss": group(r"remoteproc-mss@\w+|qcom,sun-modem-pas|(?:qcom,)?pil[-_][\w-]*mss[\w-]*"
                                   r"|(?:q6_)?mpss[\w_]*_region@\w+|qcom,msm-imem-mss-dsm"
                                   r"|dsm_partition_\d+_region@\w+",
                                   extra=("pas-ids",)),
        "smem_glink": group(r"qcom,smem|qcom,smem_mailbox|qcom,smem-mailbox|qcom,modem_qrtr|qcom,modem_ds"
                            r"|qcom,glinkpkt-[\w-]*mpss|qcom,smp2p-modem|qcom,glink|glink-edge",
                            scope=r"modem|mpss|remoteproc-mss|smem|/qcom,glink$"),
        "ipa": group(r"qcom,ipa|qcom,ipa@\w+|(?:qcom,)?ipa_smmu_\w+|qcom,ipa-smmu-[\w-]+-cb"
                     r"|ipa_(?:fw|gsi)_region@\w+|(?:qcom,)?ipa[-_](?:firmware|fw|pil)(?:@\w+)?",
                     extra=("qcom,ipa-hw-ver", "qcom,ipa-cfg-offset", "memory-regions", "pas-ids")),
        "physical_sim_detection": group(r"oplus_sim_detect|oplus, sim_detect|sim[-_]?slot[12]?(?:@\w+)?",
                                        properties=r"(?:oplus,oplus-sim[12]-det|Hw,sim_det)"),
        "esim_control_signals": group(r"esim[-_](?:det|en)[-_]gpio",
                                      properties=r"oplus,oplus-esim-(?:det|en)"),
        "dedicated_euicc": group(r"(?:[\w-]+,)?(?:e[-_]?sim|e[-_]?uicc|st4sim|st33g\w*)(?:@\w+)?"),
        "gnss_loc": group(r"(?:[\w-]+,)?(?:gnss|gps|loc|location|qmi[-_]loc|loc[-_]service)(?:[-_][\w-]+)?(?:@\w+)?",
                          properties=r"(?:qcom,glink-channels|label|service-name)",
                          values=r"\b(?:GNSS|GPS|LOC|QMI_LOC)\b"),
    }, sim_summary={
        "cn_product": {"physical_nano_sim_slots": 2, "source": CN_SPECS,
                       "esim_advertised": False},
        "global_product_esim_context": GLOBAL_SPECS,
        "capture_interpretation": "The globally flashed tree includes modem-controlled tray detection, "
                                  "SIM2 detect and eSIM enable/detect GPIO declarations. These declarations "
                                  "do not establish eUICC population or eSIM provisioning on this PJZ110.",
    }, gnss_note="Positioning is a product feature. No standalone LOC binding was identified. "
                 "The capture exposes modem GLINK/QRTR transport and leaves service enumeration to runtime.",
        positioning_product_spec=GLOBAL_SPECS)


def sensors_inventory(inv):
    group = inv.group
    return inv.document("sensors", {
        "ssc_slpi_qmi": group(
            r"ssc_interactive|oplus_sensor|sensor_fb|(?:oplus,)?sensor-(?:devinfo|feedback)"
            r"|(?:qcom,)?(?:remoteproc-slpi|slpi|ssc)(?:@\w+)?|qcom,qmi-sensors|adspslpi_region@\w+"
            r"|(?:qcom,)?(?:sns[-_]registry|sns[-_]qmi|sensor[-_]subsystem)(?:@\w+)?"),
        "hall": group(r"oplus,(?:dhall-ak09970|magcvr_mxm1120)|(?:magnachip|magneticcover|ist8801)@\w+",
                      extra=("magnachip,init-interval", "interf_mid_tolen")),
        "ambient_light_color_temperature_flicker": group(
            r"(?:[\w-]+,)?(?:als|ambient[-_]light(?:[-_]sensor)?|color[-_](?:temp(?:erature)?|sensor)"
            r"|flicker(?:[-_]sensor)?|spectral[-_]sensor|tcs34\w+|as73\w+|ltr\d{3}\w*|stk3\w+)(?:@\w+)?",
            properties=r"(?:label|sensor-name|sensor_type_name)", values=r"ambient.light|flicker|color.temperature"),
        "proximity": group(
            r"(?:[\w-]+,)?(?:proximity(?:[-_]sensor)?|prox[-_]sensor|prox|tmd\d{4}\w*|stk3\w+)(?:@\w+)?",
            properties=r"(?:label|sensor-name|sensor_type_name)", values=r"\bproximity\b"),
        "barometer": group(
            r"(?:[\w-]+,)?(?:barometer|pressure[-_]sensor|bmp[23]\d{2}\w*|lps\d{2}\w*|dps3\d\w*|spl06\w*)(?:@\w+)?",
            properties=r"(?:label|sensor-name|sensor_type_name)", values=r"\bbaromet(?:er|ric)\b"),
        "infrared_transmitter": group(r"oplus,kookong_ir_(?:core|spi)|consumer[_-]?ir(?:_core|@\w+)?"
                                      r"|(?:infrared|ir[-_](?:tx|blaster))(?:@\w+)?|spi@a94000"),
    }, sensor_visibility="The capture includes SSC/SLPI-related transport, shared memory and feedback. "
                         "QMI thermal sensor declarations describe thermal monitoring. "
                         "The inventory reports application-processor DT bindings and has no SSC service enumeration.",
        product_sensor_spec=GLOBAL_SPECS)


def camera_inventory(inv):
    group = inv.group
    sensors = [n for n in inv.nodes.values()
               if any(c in ("qcom,cam-sensor", "qcom,cam-i2c-sensor") for c in n.strings("compatible"))]
    ports = []
    for node in sorted(sensors, key=lambda n: n.scalar("cell-index")):
        ports.append({"sensor": node.path, "cell_index": node.scalar("cell-index"),
                      "csiphy_index": node.scalar("csiphy-sd-index"),
                      "position_inferred": "front" if node.parent.name.startswith("i2c@") else "rear"})
    return inv.document("camera-flash", {
        "camera_pipeline": group(
            r"qcom,(?:cam-(?:isp|cpas|req-mgr|sync|icp[01]|icp_v2_1|smmu|cdm-intf|ipe680|ofe|res-mgr)"
            r"|msm-cam-smmu|msm-cam-smmu-cb|(?:sun|sunp)-camcc|mc_tfe980|vfe-lite980"
            r"|csid(?:-lite)?980|csiphy(?:-[\w.]+)?|cci)|camss(?:@\w+)?"),
        "camera_sensor_slots": group(r"qcom,cam-(?:i2c-)?sensor\d*|camera[-_]sensor(?:@\w+)?",
                                     extra=("aon-camera-id",)),
        "named_sensor_silicon": group(
            r"(?:[\w-]+,)?(?:imx\d+\w*|lyt\d+\w*|ov\d{4}\w*|s5k[\w]+|hi\d{3,4}\w*)(?:@\w+)?",
            properties=r"(?:qcom,)?(?:sensor-name|module-name|cam-module-name|chip-name)",
            values=r"\b(?:imx\d+|lyt\d+|ov\d{4}|s5k\w+)"),
        "actuator_ois_eeprom": group(r"qcom,(?:actuator|ois|eeprom)\d*(?:@\w+)?|qcom,cam-i3c-id-table"),
        "flash_torch": group(
            r"qcom,(?:qti-pm8350c-flash-led|camera-flash\d*|flash_led@\w+|(?:flash|torch|led_switch)_\d+)",
            extra=("led-sources", "flash-source", "torch-source", "switch-source",
                   "led-max-microamp", "flash-max-microamp", "flash-max-timeout-us")),
    }, camera_ports=ports,
        camera_position_basis="The three CCI sensor slots have actuator links. The fourth is on a GENI I2C "
                              "bus with the AON camera ID and without an actuator link. Front/rear assignments "
                              "are inferred from these declarations and the product's camera layout.",
        camera_product_spec=CN_SPECS)


def input_inventory(inv):
    group = inv.group
    return inv.document("haptics-nfc-fp", {
        "haptics": group(r"qcom,(?:hv-haptics|pmih010x-swr-haptics)|oplus,haptic-feedback|swr_haptics@\w+"
                         r"|(?:[\w-]+,)?(?:aw86\d{3}\w*|richtap|aac[-_]haptics)(?:@\w+)?",
                         extra=("qcom,play-rate-us", "qcom,lra-period-us", "qcom,lra-period",
                                "qcom,brake-mode", "qcom,hap-swr-slave-reg",
                                "qcom,external-power-supply", "vdd-haptics-supply")),
        "external_i2c_haptic_driver": group(
            r"(?:[\w-]+,)?(?:aw86\d{3}\w*|richtap(?:[-_]haptics)?|aac[-_]haptics|drv26\d{2})(?:@\w+)?"),
        "nfc": group(r"qcom,sn-nci|oplus-nfc-chipset|nq@\w+|(?:nxp,)?sn220t(?:@\w+)?"
                     r"|(?:[\w-]+,)?(?:pn[567]\d{2}|st21\w+)(?:@\w+)?",
                     extra=("qcom,sn-irq", "qcom,sn-ven", "qcom,sn-clkreq", "nxp,sn-vbat", "qcom,sn-szone")),
        "fingerprint": group(r"oplus,fp_spi|fingerprint[_-]dev|(?:[\w-]+,)?(?:goodix[-_,]fp|"
                             r"qbt[-_]fingerprint|qbt[-_]handler)(?:@\w+)?",
                             extra=("notify_tpinfo_flag", "uff,gpio_irq", "uff,gpio_reset")),
        "fingerprint_chip_identity": group(
            r"(?:[\w-]+,)?(?:goodix[-_,]fingerprint|gf\d{4}\w*|qbt\d{3}\w*|ultrasonic[-_]fingerprint)(?:@\w+)?",
            properties=r"(?:chip-name|qcom,chipset|fingerprint-part-number)",
            values=r"\b(?:gf\d{4}\w*|qbt\d{3}\w*)\b"),
        "fingerprint_power_sources": group(r"power_source_\d+", scope=r"/fingerprint[_-]dev/"),
        "alert_slider_hall": group(r"oplus,dhall-ak09970|magnachip@10",
                                   extra=("interf_up_tolen", "interf_mid_tolen", "interf_down_tolen",
                                          "default_position_xtolen")),
        "discrete_tristate_gpio_switch": group(
            r"(?:[\w-]+,)?(?:tri[-_]?state(?:[-_](?:key|switch|slider))?|tri[-_]?key|three[-_]key"
            r"|alert[-_]slider|gpio[-_]switch)(?:@\w+)?",
            properties=r"(?:[\w-]+,)?(?:alert[-_]slider|tri[-_]key|tristate[-_]key|hall[-_](?:up|down))[-_]gpios?"),
        "buttons": group(r"gpio[-_]keys|vol(?:ume)?[-_](?:up|down)|pwrkey|resin|pon_hlos@\w+"
                         r"|qcom,pm\w+-(?:pwrkey|resin)"),
    }, alert_slider_note="The enabled AK09970 Hall binding has an IRQ and separate up, mid and down "
                        "thresholds. The evidence supports magnetic three-position detection.",
        fingerprint_note="The enabled oplus,fp_spi glue describes GPIO and power. The product "
                         "spec identifies ultrasonic sensing. The capture supplies no exact sensor part number "
                         "or SPI bus address for this glue.",
        product_controls_spec=GLOBAL_SPECS)


def runtime_path(override):
    if override:
        return override
    local = ROOT / "analysis" / RUNTIME
    if local.is_file():
        return local
    locator = ROOT / "analysis/oneplus13-hardware-info.json"
    if locator.is_file():
        path = Path(load_json(locator.read_bytes())["source_directory"]) / RUNTIME
        if path.is_file():
            return path
    raise ValueError(f"Supply the captured runtime FDT with --runtime-dtb ({RUNTIME})")


def write_json(path, value):
    require(not path.is_symlink(), f"{path}: refusing to replace a symbolic link")
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            json.dump(value, out, indent=2, allow_nan=False)
            out.write("\n")
            out.close()
            temporary.chmod(0o644)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def extract(backup, capture):
    sources = {}

    def record(name, data, kind):
        sources[name] = {"bytes": len(data), "sha256": digest(data), "kind": kind}
        return data

    def existing(f):
        return load_json(record(f, (ROOT / f).read_bytes(), "existing_inventory"))

    manifest = load_json(record("manifest.json", (backup / "manifest.json").read_bytes(), "backup_manifest"))
    require(manifest["status"] == "verified" and manifest["identity"]["model"] == "CPH2653"
            and manifest["identity"]["build"] == "CPH2653_16.0.1.304(EX01)", "Unexpected backup identity")
    contents = {}
    for entry in manifest["partitions"] + manifest["gpt"]:
        require(entry["file"] not in contents, "Duplicate backup manifest file")
        contents[entry["file"]] = entry

    def read_backup(name, kind):
        entry = contents[name]
        data = record(name, (backup / name).read_bytes(), kind)
        require(sources[name]["sha256"] == entry["sha256"] and len(data) == entry["bytes"],
                f"{name}: SHA-256 or size differs from backup manifest")
        return data

    board, wifi = existing("hardware/cph2653.json"), existing("hardware/dodge-wifi.json")
    runtime_blob = record(RUNTIME, capture.read_bytes(), "captured_android_runtime_fdt")
    expected = board["source"]
    require(sources[RUNTIME]["sha256"] == expected["dtb_sha256"] == wifi["captured_dtb_sha256"]
            and len(runtime_blob) == expected["dtb_bytes"], "Runtime FDT differs from the existing inventories")
    reader = FdtReader()
    runtime = reader.read(runtime_blob, RUNTIME)
    vendor, vendor_header = vendor_trees(reader, read_backup(VENDOR, "android_vendor_boot_partition"))
    overlays, overlay_header = overlay_trees(reader, read_backup(DTBO, "android_dtbo_partition"))
    require(len(vendor) == 13 and len(overlays) == 6, "Unexpected counts in the fixed backup capture")
    containers = {
        RUNTIME: {"trees": [runtime.descriptor()]},
        VENDOR: {**vendor_header, "trees": [tree.descriptor() for tree in vendor]},
        DTBO: {**overlay_header, "trees": [tree.descriptor() for tree in overlays]},
    }

    luns = []
    for disk in "abcdef":
        name = f"sd{disk}-gpt-primary.bin"
        data = read_backup(name, "primary_gpt_capture")
        lun = parse_gpt(name, data, contents[name])
        luns.append(lun)
        # Check that serialized output cannot accidentally carry a unique GUID.
        block = lun["logical_block_bytes"]
        entry_offset = block * lun["partition_entry_lba"]
        unique = [data[block + 56:block + 72]]
        for part in lun["partitions"]:
            offset = entry_offset + (part["entry_index"] - 1) * lun["partition_entry_bytes"]
            unique.append(data[offset + 16:offset + 32])
        serialized = json.dumps(lun).lower()
        require(all(str(uuid.UUID(bytes_le=guid)) not in serialized for guid in unique),
                f"{name}: unique GUID leaked into exported geometry")

    boot_fdt = boot_fdt_observations(reader, read_backup("boot_a.img", "android_boot_partition"))
    cdt = read_backup("cdt.img", "cdt_partition")
    ocdt = read_backup("ocdt.img", "ocdt_partition")
    inv = Inventory(runtime, [runtime, *vendor, *overlays], sources, containers)
    documents = [
        memory_inventory(inv, board, cdt, ocdt, runtime_blob, boot_fdt),
        ufs_inventory(inv, luns), usb_inventory(inv), bluetooth_inventory(inv, wifi),
        audio_inventory(inv), video_inventory(inv), power_inventory(inv, board), modem_inventory(inv),
        sensors_inventory(inv), camera_inventory(inv), input_inventory(inv),
    ]
    verify_inventory(documents)
    return documents


def verify_inventory(documents):
    by_name = {doc["subsystem"]: doc for doc in documents}
    require(len(by_name) == len(documents) == 11, "Expected eleven subsystem inventories")
    anchors = {
        "platform-memory": ("memory_map", "gic", "smem_glink_ipcc", "rpmh_cmd_db", "spmi", "tlmm", "rtc", "smmu"),
        "ufs": ("host", "phy", "mcq"), "usb": ("dwc3", "phys", "type_c_ucsi_pd", "dp_alt_mode"),
        "bluetooth": ("bluetooth_power", "uart", "wlan"), "audio": ("adsp_lpass", "soundwire", "speaker_smart_pas"),
        "video": ("codec", "codec_context_banks"), "power": ("spmi_pmics", "selected_panel_backlight", "wireless_charging"),
        "modem-gnss": ("modem_pas_pil_mss", "ipa", "physical_sim_detection", "esim_control_signals"),
        "sensors": ("ssc_slpi_qmi", "hall", "infrared_transmitter"),
        "camera-flash": ("camera_pipeline", "camera_sensor_slots", "actuator_ois_eeprom", "flash_torch"),
        "haptics-nfc-fp": ("haptics", "nfc", "fingerprint", "alert_slider_hall", "buttons"),
    }
    for name, required in anchors.items():
        doc = by_name[name]
        provenance = doc["provenance"]
        for source in provenance["sources"].values():
            require(re.fullmatch(r"[0-9a-f]{64}", source["sha256"]) and source["bytes"] > 0,
                    f"{name}: invalid source provenance")
        inputs = provenance["fdt_inputs"]
        for source, container in inputs.items():
            for i, tree in enumerate(container["trees"]):
                require(tree["index"] == i and tree["node_count"] > 0
                        and re.fullmatch(r"[0-9a-f]{64}", tree["sha256"])
                        and 0 <= tree["offset_bytes"] <= provenance["sources"][source]["bytes"] - tree["bytes"],
                        f"{name}: invalid FDT provenance")
        for key, component in doc["components"].items():
            require(component["observed_in_captured_dtb"] is bool(component["runtime_nodes"]),
                    f"{name}/{key}: inconsistent runtime evidence")
            for source, matches in component["firmware_matches"].items():
                for match in matches:
                    require(match["path"].startswith("/") and match["tree_indices"]
                            and all(0 <= i < len(inputs[source]["trees"]) for i in match["tree_indices"]),
                            f"{name}/{key}: invalid firmware tree reference")
        for key in required:
            require(doc["components"][key]["observed_in_captured_dtb"], f"{name}/{key}: missing capture anchor")

    ufs = by_name["ufs"]
    host = next(node for node in ufs["components"]["host"]["runtime_nodes"] if node["path"] == "/soc/ufshc@1d84000")
    require([r["name"] for r in host["reg"]] == ["ufs_mem", "ice", "mcq_sqd", "mcq_vs"]
            and host["reg"][0]["physical"] == "0x1d84000"
            and host["references"]["iommus"][0]["stream_id"] == "0x60",
            "UFS register or stream inventory mismatch")
    require([lun["capture_disk"] for lun in ufs["gpt"]["luns"]] == [f"sd{d}" for d in "abcdef"]
            and all(lun["logical_block_bytes"] == 4096 for lun in ufs["gpt"]["luns"]),
            "UFS capture disk order or sector size changed")
    require(by_name["audio"]["microphone_routing"]["digital_mic_count_in_routing"] == 4,
            "Unexpected number of digital mic routes")
    require([port["cell_index"] for port in by_name["camera-flash"]["camera_ports"]] == [0, 1, 2, 3],
            "Unexpected camera sensor indices")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup-dir", type=Path, default=BACKUP)
    parser.add_argument("--runtime-dtb", type=Path, help="Original Android runtime FDT")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "hardware")
    parser.add_argument("--check", action="store_true", help="Verify source provenance and existing JSON without writing")
    args = parser.parse_args()
    try:
        output = args.output_dir.resolve()
        backup = args.backup_dir.resolve()
        require(not output.is_relative_to(backup) and not output.is_relative_to((ROOT / "backups").resolve()),
                "Output must be outside the phone backups")
        docs = extract(backup, runtime_path(args.runtime_dtb))
        mismatches = []
        for doc in docs:
            path = output / ("dodge-" + doc["subsystem"] + ".json")
            if args.check:
                try:
                    actual = load_json(path.read_bytes())
                    canonical = lambda value: json.dumps(value, sort_keys=True, allow_nan=False)
                    if canonical(actual) != canonical(doc):
                        mismatches.append(f"{path.name}: differs from capture extraction")
                except (OSError, ValueError) as err:
                    mismatches.append(f"{path.name}: {err}")
            else:
                output.mkdir(parents=True, exist_ok=True)
                write_json(path, doc)
        require(not mismatches, "\n".join(mismatches))
    except (OSError, ValueError, KeyError, IndexError, struct.error) as err:
        print(f"T02 inventory failed: {err}", file=sys.stderr)
        return 1

    result = "verified" if args.check else "generated"
    print(f"PASS: {result} {len(docs)} subsystem inventories against 1 runtime DTB, "
          "13 vendor_boot DTBs, 6 DTBO entries and 6 primary GPT captures")
    return 0


if __name__ == "__main__":
    sys.exit(main())
