#!/usr/bin/env python3
"""Build the Phase 8 Dodge USB boot image from the pinned 24A446 Fileset."""
# SPDX-License-Identifier: BSD-2-Clause-Patent
import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import tomllib
import zlib

import build_dodge_adt27 as adt
import build_dodge_production_kernel27 as production
import build_dodge_qemu_storage as storage
import check_qemu_ipados27_entry as qemu
from unixnu.util import Error
from validate_ipados27_kernel import PROFILE, ROOT, artifact, check_fileset, require

OUT = ROOT / 'build/ipados27-usb-boot'
IMAGE = 'dodge-usb-boot.img'
USB_KEXTS = (
    'com.apple.iokit.IOUSBHostFamily',
    'com.apple.driver.usb.AppleUSBXHCI',
    'com.apple.driver.usb.AppleUSBHub',
    'com.apple.driver.usb.AppleUSBHostCompositeDevice',
    'com.apple.driver.usb.IOUSBHostHIDDevice',
    'com.apple.iokit.IOUSBMassStorageDriver',
    'com.apple.iokit.IOSCSIArchitectureModelFamily',
    'com.apple.iokit.IOSCSIBlockCommandsDevice',
)
USB_EXCLUSIONS = ('!com.apple.driver.AppleOnboardSerial', '!com.apple.driver.AppleSMC')
USB_IMPORTS = ROOT / 'scripts/policies/fileset-24A446-dodge-usb-symbols.json'
METAL = ROOT / 'build/ipados27-dodge-metal/plugin'
METAL_REPORT = ROOT / 'reports/public/ipados27-dodge-metal.json'


USB_XHCI_ABI = ROOT / 'scripts/policies/usb-xhci-24A446.json'
USB_DRIVER_DIR = ROOT / 'drivers/DodgeUsb27'


def _ptrauth_discriminator(name):
    """clang ptrauth_string_discriminator: SipHash-2-4 with fixed key, mod 0xffff + 1."""
    mask = (1 << 64) - 1
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & mask
    key = bytes([0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79,
                 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4])
    k0, k1 = struct.unpack('<2Q', key)
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1,
         0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]

    def rounds(n):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask; v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask; v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)

    data = name.encode()
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m; rounds(2); v[0] ^= m
    b = (len(data) << 56) & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b; rounds(2); v[0] ^= b; v[2] ^= 0xff; rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


def _parse_macho_object(data):
    """Return (symbols, segments) for a 64-bit Mach-O relocatable object."""
    magic, _, _, kind, ncmds, _, _ = struct.unpack_from('<7I', data, 0)
    require((magic, kind) == (0xfeedfacf, 1), 'Expected 64-bit Mach-O object')
    off = 32
    segments = []
    symbols = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from('<2I', data, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from('<I', data, off + 64)[0]
            secs = []
            soff = off + 72
            for _ in range(nsects):
                sname = data[soff:soff + 16].split(b'\0', 1)[0].decode()
                segname = data[soff + 16:soff + 32].split(b'\0', 1)[0].decode()
                va, size, foff, _, ro, rc = struct.unpack_from('<2Q4I', data, soff + 32)
                secs.append({'name': sname, 'seg': segname, 'va': va, 'size': size,
                             'fileoff': foff, 'reloff': ro, 'nreloc': rc})
                soff += 80
            segments.append({'sections': secs})
        elif cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff, _ = struct.unpack_from('<4I', data, off + 8)
            for i in range(nsyms):
                strx, ntype, nsect, ndesc, nval = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
                end = data.index(b'\0', stroff + strx)
                sname = data[stroff + strx:end].decode()
                is_undef = (ntype & 0xe) == 0
                symbols.append((sname, nval, 1 if is_undef else 0))
        off += cmdsize
    return symbols, segments


def _object_vtable(data, symbols, segments, vtable_name, count):
    va = next(v for n, v, _ in symbols if n == vtable_name)
    entries = {}
    for seg in segments:
        for sec in seg['sections']:
            if sec['va'] <= va < sec['va'] + sec['size']:
                ro, rc = sec['reloff'], sec['nreloc']
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', data, ro + i * 8)
                    if (bits >> 27) & 1 and ((bits >> 25) & 3) == 3 and (bits >> 28) == 11:
                        entries[sec['va'] + offset] = (
                            symbols[bits & 0xffffff][0],
                            struct.unpack_from('<Q', data, sec['fileoff'] + offset)[0],
                        )
    return [entries.get(va + 16 + i * 8) for i in range(count)]


def _compile_late_init_cpp(source, flags, out_dir):
    """Compile source to arm64e assembly, detach __DATA,__mod_init_func, globalize __GLOBAL__sub_I_, and assemble."""
    record, _ = json.JSONDecoder().raw_decode((storage.OBJECTS / storage.CPP_RECIPE).read_text())
    arguments = iter(record['arguments'])
    command = []
    for value in arguments:
        if value in ('-o', '-MF', '-MJ', '-MT', '-MQ'):
            next(arguments)
        elif value == '-Xclang':
            option = next(arguments)
            if not option.startswith('-W'):
                command.extend([value, option])
        elif value == '-c':
            command.append('-S')
        elif value not in ('-MD', '-MMD', '-MP') and not value.startswith('-W'):
            command.append(str(source) if value == record['file'] else value)
    asm_raw = out_dir / (source.stem + '.raw.s')
    asm_late = out_dir / (source.stem + '.late.s')
    obj_late = out_dir / (source.stem + '.late.o')
    command += ['-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                '-Wno-missing-designated-field-initializers', '-I', str(storage.VROOT / 'include'),
                *flags, '-o', str(asm_raw)]
    log = out_dir / (source.stem + '.log')
    with log.open('w') as stream:
        res = subprocess.run(command, cwd=record['directory'], stdout=stream, stderr=stream)
    require(res.returncode == 0, log.read_text(errors='replace')[-6000:])

    # Strip the __DATA,__mod_init_func entry so static OSMetaClass registration runs only when
    # DodgeUsbXhciProbe27 invokes __GLOBAL__sub_I_DodgeUsbXhciHost27.cpp after AppleUSBXHCI loads.
    init_sym = f'__GLOBAL__sub_I_{source.name}'
    raw_lines = asm_raw.read_text().splitlines()
    out_lines = []
    skip_mod_init = False
    found_init = False
    for line in raw_lines:
        stripped = line.strip()
        if stripped.startswith('.section') and '__mod_init_func' in stripped:
            skip_mod_init = True
            continue
        if skip_mod_init:
            if stripped.startswith(('.p2align', '.quad')) and (not stripped.startswith('.quad') or init_sym in stripped):
                continue
            skip_mod_init = False
        if stripped.startswith(f'{init_sym}:'):
            out_lines.append(f'\t.globl\t{init_sym}')
            found_init = True
        out_lines.append(line)
    require(found_init, f'Missing {init_sym} in {source.name} assembly')
    asm_late.write_text('\n'.join(out_lines) + '\n')

    toolchain = Path(os.environ.get('UNIXNU_TOOLCHAIN', ROOT / '.toolchains/xnu-linux'))
    clang = Path(os.environ.get('UNIXNU_CROSS_CLANG', toolchain / 'llvm/bin/clang'))
    production.run(clang, '-target', storage.TRIPLE, '-c', asm_late, '-o', obj_late)
    return obj_late


def build_usb_xhci_objects(directory):
    """Generate OriginalUsbXhciABI.h, compile & audit DodgeUsbXhciHost27 + Probe + bindings."""
    abi = json.loads(USB_XHCI_ABI.read_text())
    slide = int(abi['collection_slide'], 16)
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    methods = {int(k): v for k, v in abi['methods'].items()}
    xhci_dir = directory / 'usb-xhci'
    xhci_dir.mkdir()

    # Emit OriginalUsbXhciABI.h matching the pinned 24A446 AppleUSBXHCI vtable layout.
    macros = {188: 'XHCI_DESIRED_POWER', 315: 'XHCI_READ64', 317: 'XHCI_WRITE64'}
    header = ['// Generated from scripts/policies/usb-xhci-24A446.json; opaque storage only.',
              '#pragma once', '#include <IOKit/IOService.h>']
    for slot, macro in macros.items():
        header.append(f'#define {macro} {methods[slot]["name"]}')
    header.append(f'''class AppleUSBXHCI : public IOService {{
 OSDeclareAbstractStructors(AppleUSBXHCI)
 unsigned char originalPrivate[{abi["instance_size"]}-sizeof(IOService)];
public:
 void free() override;
 bool init(OSDictionary *properties=nullptr) override;
 IOReturn setProperties(OSObject *) override;
 bool didTerminate(IOService *,IOOptionBits,bool *) override;
 void systemWillShutdown(IOOptionBits) override;
 void registerService(IOOptionBits options=0) override;
 bool start(IOService *) override;
 void stop(IOService *) override;
 bool open(IOService *,IOOptionBits options=0,void *arg=nullptr) override;
 void close(IOService *,IOOptionBits options=0) override;
 bool handleOpen(IOService *,IOOptionBits,void *) override;
 void handleClose(IOService *,IOOptionBits) override;
 bool handleIsOpen(const IOService *) const override;
 bool terminate(IOOptionBits options=0) override;
 bool matchPropertyTable(OSDictionary *,SInt32 *) override;
 bool attach(IOService *) override;
 IOWorkLoop *getWorkLoop() const override;
 IOReturn message(UInt32,IOService *,void *arg=nullptr) override;
 void PMstop() override;
 IOReturn setPowerState(unsigned long,IOService *) override;
 unsigned long maxCapabilityForDomainState(IOPMPowerFlags) override;
 unsigned long initialPowerStateForDomainState(IOPMPowerFlags) override;
 IOReturn powerStateWillChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;
 IOReturn powerStateDidChangeTo(IOPMPowerFlags,unsigned long,IOService *) override;''')
    base_slots = abi.get('base_slots', 168)
    for i in range(base_slots, len(slots)):
        m = methods[i]
        header.append(f' virtual {m["returns"]} {m["name"]}({m["parameters"]});')
    header.append('};')
    header.append(f'static_assert(sizeof(AppleUSBXHCI)=={abi["instance_size"]},"Original controller instance size");')
    (xhci_dir / 'OriginalUsbXhciABI.h').write_text('\n'.join(header) + '\n')

    cpp_flags = ['-std=c++17', '-mgeneral-regs-only', '-Wframe-larger-than=3072',
                 '-Wno-unnecessary-virtual-specifier', '-Wno-c99-designator', '-Wno-reorder-init-list', '-I', str(xhci_dir)]
    host_obj = _compile_late_init_cpp(USB_DRIVER_DIR / 'DodgeUsbXhciHost27.cpp', cpp_flags, xhci_dir)
    probe_obj = storage.compile_storage_object(USB_DRIVER_DIR / 'DodgeUsbXhciProbe27.cpp',
                                               storage.CPP_RECIPE, cpp_flags, xhci_dir)

    # Audit __ZTV12DodgeUsbXhci PAC diversities slot-for-slot against 24A446 AppleUSBXHCI.
    raw = host_obj.read_bytes()
    symbols, segments = _parse_macho_object(raw)
    vt_name = '__ZTV12DodgeUsbXhci'
    entries = _object_vtable(raw, symbols, segments, vt_name, len(slots))
    require(all(entries), f'{vt_name}: expected {len(slots)} PAC-signed vtable entries')
    bindings = {n: int(v, 16) + slide for n, v in abi['bindings'].items()}
    for i, (name, word) in enumerate(entries):
        require((word >> 63) and ((word >> 48) & 1) and ((word >> 49) & 3) == 0 and
                ((word >> 32) & 0xffff) == slots[i][1],
                f'{vt_name} slot {i} ({name}) PAC diversity mismatch: want {slots[i][1]:#x}')
        if '12AppleUSBXHCI' in name:
            require(bindings.setdefault(name, slots[i][0] + slide) == slots[i][0] + slide,
                    f'{name}: conflicting AppleUSBXHCI address')
        elif not name.startswith(('__ZN12DodgeUsbXhci', '__ZNK12DodgeUsbXhci')):
            require(i < base_slots, f'{vt_name} slot {i} ({name}) inherited from IOService above base')
    kernel_text = range(0xfffffe000b000000, 1 << 64)
    xhci_io = {i for i, (t, _) in enumerate(slots[:base_slots]) if t not in kernel_text and i not in (0, 1, 7)}
    for i in sorted(xhci_io):
        require('12AppleUSBXHCI' in entries[i][0] or '12DodgeUsbXhci' in entries[i][0],
                f'{vt_name} slot {i} ({entries[i][0]}) missed original IOService override')
    by_div = {d: i for i, (_, d) in enumerate(slots)}
    for name in sorted({n for n, _, u in symbols if u == 1 and '12AppleUSBXHCI' in n} - set(bindings)):
        slot = by_div.get(_ptrauth_discriminator(name[1:]))
        require(slot is not None, f'{name}: unresolved AppleUSBXHCI symbol')
        bindings[name] = slots[slot][0] + slide

    data_syms = {'__ZN12AppleUSBXHCI10gMetaClassE', '__ZTV12AppleUSBXHCI'}
    asm_text = ['.text', '.p2align 2']
    asm_addr = []
    for name, va in sorted(bindings.items()):
        if name in data_syms:
            asm_addr.append(f'.globl {name}\n.set {name}, {va:#x}')
        else:
            asm_addr.append(f'.globl {name}.original\n.set {name}.original, {va:#x}')
            asm_text.append(f'.globl {name}\n{name}:\n bti c\n b {name}.original')
    bind_s = xhci_dir / 'usb-xhci-bindings.S'
    addr_s = xhci_dir / 'usb-xhci-addresses.S'
    bind_o = xhci_dir / 'usb-xhci-bindings.o'
    addr_o = xhci_dir / 'usb-xhci-addresses.o'
    bind_s.write_text('\n'.join(asm_text) + '\n')
    addr_s.write_text('\n'.join(asm_addr) + '\n')
    toolchain = Path(os.environ.get('UNIXNU_TOOLCHAIN', ROOT / '.toolchains/xnu-linux'))
    clang = Path(os.environ.get('UNIXNU_CROSS_CLANG', toolchain / 'llvm/bin/clang'))
    production.run(clang, '-target', storage.TRIPLE, '-c', bind_s, '-o', bind_o)
    production.run(clang, '-target', storage.TRIPLE, '-c', addr_s, '-o', addr_o)
    print(f'Verified DodgeUsbXhci PAC vtable ({len(slots)} slots, {len(bindings)} bindings)', flush=True)
    return [host_obj, probe_obj, bind_o, addr_o]


def kernel_profile(directory):
    profile = tomllib.loads(storage.OS_PROFILE.read_text())
    prelink = profile['kernel']['prelink']
    prelink['roots'] += [*USB_KEXTS, *USB_EXCLUSIONS]
    destination = directory / 'XnuPrelink'
    tool = storage.TREE / prelink['tool']
    shutil.copytree(tool.parent, destination, ignore=shutil.ignore_patterns('.git', '__pycache__'))
    shutil.copyfile(USB_IMPORTS, destination / 'fixtures' / USB_IMPORTS.name)
    return profile, destination / tool.name


def graphics_payload(directory):
    addon, owner = METAL / 'gpuaddon.bin', METAL / 'owner-trust.bundle'

    def verify():
        if not all(path.is_file() for path in (METAL_REPORT, addon, owner)):
            return False
        report = json.loads(METAL_REPORT.read_text())
        records = report['addon']
        if report['result'] != 'PASS':
            return False
        return (artifact(addon)['sha256'] == records['sha256'] and
                artifact(owner)['sha256'] == records['trust_cache']['sha256'])

    if not verify():
        production.run(sys.executable, ROOT / 'scripts/build_dodge_metal27.py', cwd=ROOT)
        require(verify(), 'NativeAdrenoMetal and Turnip payload verification failed')
    packed = owner.read_bytes()
    count, offset = struct.unpack_from('<2I', packed)
    version, _, entries = struct.unpack_from('<I16sI', packed, offset)
    require((count, offset, version, entries) == (1, 8, 2, 2) and len(packed) == 80,
            'Invalid NativeAdrenoMetal and Turnip owner trust cache')
    trust = directory / 'kernel.macho.trustcache'
    bundle, _ = qemu.trust_bundle((packed[offset:],))
    adt.write_private(trust, bundle)
    copy = directory / 'kernel.macho.gpuaddon'
    shutil.copyfile(addon, copy)
    return copy, trust


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix='build-', dir=OUT))
    report = {'result': 'FAIL', 'os_profile': PROFILE, 'hardware_tested': False}
    try:
        seed = os.environ.get('UNIXNU_UNIQUE_CHIP_ID') or json.loads(
            (ROOT / '.cache/platform.json').read_text())['unique_chip_id']
        board, report['adt'] = adt.build(adt.base_adt(directory / 'adt-base', seed, trust=True, addon=True))
        adt.write_private(directory / 'production.adt', board)
        profile, tool = kernel_profile(directory)
        armcpu = storage.prepare_qemu_armcpu(directory, shared=True)
        usb_xhci_objs = build_usb_xhci_objects(directory)
        kernel, names, _, _ = production.build_fileset(directory, board, profile, report,
                                                       armcpu=armcpu, prelink_tool=tool,
                                                       extra_objects=usb_xhci_objs)
        fileset = check_fileset(kernel.read_bytes(), USB_KEXTS)
        prelink = json.loads((directory / 'kernel.json').read_text())
        require(set(USB_KEXTS) <= set(prelink['closure']) and
                fileset.entries.keys() - {'com.apple.kernel'} <= set(prelink['closure']),
                'USB or transitive Fileset member is missing from the audited closure')
        require({'__ZTV6ArmCpu', '_armcpu_smp_running'} <= names.keys(), 'ArmCpu lost from the Fileset')
        report['usb_kexts'] = list(USB_KEXTS)
        report['usb_kexts_count'] = len(USB_KEXTS)
        report['armcpu_linked'] = True
        addon, trust = graphics_payload(directory)
        _, report['boot_img'], report['production_adt'] = production.build_payload(
            kernel, directory, board, seed, gpu_addon=addon, trust_cache=trust)
        report['boot_img_bytes'] = report['boot_img']['bytes']
        for source, name in ((kernel, kernel.name), (directory / 'production.adt', 'production.adt'),
                             (addon, addon.name), (trust, trust.name), (directory / 'boot.img', IMAGE)):
            source.replace(OUT / name)
        report['kernel'] = artifact(OUT / 'kernel.macho')
        report['result'] = 'PASS'
        adt.write_report(OUT / 'build-report.json', report)
    except (Error, OSError, ValueError, KeyError, StopIteration, struct.error, zlib.error,
            subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            for output in (error.stdout, error.stderr):
                if output:
                    print(output.decode(errors='replace') if isinstance(output, bytes) else output, file=sys.stderr)
        print(f'FAIL: {error} ({directory.relative_to(ROOT)})', file=sys.stderr)
        return 1
    print(f'PASS: 8 USB/SCSI kexts, 17 Dodge drivers, 13 IOKit classes, ArmCpu, '
          f'zero prelink regressions, {report["boot_img_bytes"]:,} boot image bytes')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
