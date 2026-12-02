#!/usr/bin/env python3
"""Validate the 24A446 donor, source kernels and emitted XnuPrelink Fileset."""

import hmac
import json
from pathlib import Path
import struct
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / 'sources/UniXNU'
PROFILE = 'ipados-27.0.1-24A446'
WORK = ROOT / f'build/unixnu/dodge/{PROFILE}/dodge_ipados27'
REPORT = ROOT / 'reports/ipados27-kernel-prelink.json'
IMPORT_REVIEW = CORE / 'kits/XnuPrelink/fixtures/fileset-24A446-linux-symbols.json'
PAGE = 4096
sys.path[:0] = [str(CORE / 'scripts'), str(CORE / 'kits/XnuPrelink')]
from kc_image import Image, LC_DYLD_CHAINED_FIXUPS
from fileset_emit import reviewed_sites
from fileset_match import matcher_signature
from unixnu.kernel import check_prelink_regressions
from unixnu.util import Error, sha256_file

KEXTS = {
    'com.apple.driver.AppleMobileFileIntegrity', 'com.apple.filesystems.apfs',
    'com.apple.iokit.IOHIDFamily', 'com.apple.iokit.IOMobileGraphicsFamily',
    'com.apple.iokit.IOSurface', 'com.apple.kec.corecrypto',
    'com.apple.security.AppleImage4', 'com.apple.security.Image4',
    'com.apple.security.sandbox',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def artifact(path):
    return {'bytes': path.stat().st_size, 'sha256': sha256_file(path)}


def read_image(data, kind, name, at=0, page_aligned=False):
    magic, cpu, subtype, filetype, count, size = struct.unpack_from('<6I', data, at)
    require((magic, cpu, subtype & 0xffffff, filetype) == (0xfeedfacf, 0x100000c, 2, kind),
            f'{name} has the wrong Mach-O type or CPU subtype')
    start, end = at + 32, at + 32 + size
    require(end <= len(data) and 0 < count <= size // 8, f'{name} has invalid load commands')
    for _ in range(count):
        require(start + 8 <= end, f'{name} has truncated load commands')
        _, length = struct.unpack_from('<II', data, start)
        require(length >= 8 and length % 8 == 0 and start + length <= end,
                f'{name} has an invalid load command size')
        start += length
    require(start == end, f'{name} has inconsistent load command bounds')
    image = Image(data, at)
    for segment in image.segments:
        va, offset, length = (segment[key] for key in ('va', 'fileoff', 'filesize'))
        require(not length or offset + length <= len(data), f'{name}/{segment["name"]} runs past EOF')
        if page_aligned and segment['size']:
            require(va % PAGE == 0 and (not length or offset % PAGE == 0),
                    f'{name}/{segment["name"]} is not 4 KiB aligned')
    return image


def check_fileset(data, extra_kexts=()):
    image = read_image(data, 12, 'Fileset', page_aligned=True)
    require(image.command(LC_DYLD_CHAINED_FIXUPS), 'Fileset has no chained fixups')
    required = KEXTS | {'com.apple.kernel'} | set(extra_kexts)
    require(required <= image.entries.keys(), f'Missing Fileset entries {sorted(required - image.entries.keys())}')
    for name in sorted(required):
        va, offset = image.entries[name]
        require(image.offset(va, 32) == offset, f'{name} does not map to its Fileset header')
        native = name == 'com.apple.kernel'
        entry = read_image(data, 2 if native else 11, name, offset, page_aligned=native)
        require(any(seg['name'] == '__TEXT_EXEC' and seg['filesize'] for seg in entry.segments),
                f'{name} has no executable text')
    return image


def check_corecrypto_hmac(image, expected):
    code, = [section for section in image.sections
             if (section['segment'], section['name']) == ('__TEXT_EXEC', '__text')]
    seal, = [section for section in image.sections if section['name'] == '__fips_hmacs']
    require(seal['size'] == 32, 'Unexpected corecrypto POST HMAC size')
    digest = hmac.digest(b'\0', image.read(code['va'], code['size']), 'sha256')
    require(digest == image.read(seal['va'], seal['size']) and digest.hex() == expected,
            'Source corecrypto POST HMAC does not match the executable text')


def site_counts(record, policy):
    slide = int(record['collection_slide'], 16)
    counts = {}
    for kind in ('missing', 'stubbed'):
        total = excess = 0
        distinct, regressed = set(), set()
        for owner, targets in record[kind].items():
            for target, count in targets.items():
                original = hex((int(target, 16) - slide) & ((1 << 64) - 1))
                total += count
                distinct.add(original)
                above = count - policy[kind].get(owner, {}).get(original, 0)
                if above > 0:
                    excess += above
                    regressed.add(original)
        counts[f'{kind}_sites'] = total
        counts[f'{kind}_targets'] = len(distinct)
        counts[f'{kind}_sites_above_policy'] = excess
        counts[f'{kind}_targets_above_policy'] = len(regressed)
    counts['prelink_regressions'] = counts['missing_sites_above_policy'] + counts['stubbed_sites_above_policy']
    counts['closure_bundles'] = len(record['closure'])
    counts['native_original_branches'] = len(record.get('native_original_branches', []))
    return counts


def check_reviewed_imports(source, native, output, kernel, mapping, slide, fixups):
    review = json.loads(IMPORT_REVIEW.read_text())
    require(all(mapping['inputs'].get(key) == value for key, value in review['inputs'].items()),
            'Reviewed imports are from a different donor')
    symbols = native.symbols()
    placed = {segment['name']: segment['va'] for segment in kernel.segments}
    expected = {}
    for kind in ('functions', 'data'):
        for row in review[kind]:
            original = row['original']
            symbol = row['native_symbol']
            binding = mapping[kind][original]
            address = int(binding['native'], 16)
            require(binding['how'] == 'reviewed' and
                    symbol in symbols.get(address - row.get('addend', 0), ()),
                    f'Reviewed import {original} did not resolve to {symbol}')
            segment = next(s for s in native.segments if s['va'] <= address < s['va'] + s['size'])
            expected[int(original, 16)] = placed[segment['name']] + address - segment['va']
    retained = [bounds for name in output.entries if name != 'com.apple.kernel'
                for bounds in Image(source.data, source.entries[name][1]).mapped()]
    seen = set()
    sites = 0
    for site, (target, *pac) in source.fixups().items():
        if target in expected and any(start <= site < end for start, end in retained):
            require(fixups.get(site + slide) == (expected[target], *pac),
                    f'Reviewed chained import at {site:#x} changed target or PAC metadata')
            seen.add(target)
            sites += 1
    require(seen == expected.keys(), 'A reviewed import has no retained chained consumer')
    return {'function_targets': len(review['functions']), 'data_targets': len(review['data']),
            'chained_pointer_sites_verified': sites, 'fixture_sha256': sha256_file(IMPORT_REVIEW)}


def validate(report):
    profile = tomllib.loads((CORE / f'profiles/os/{PROFILE}/profile.toml').read_text())
    spec = profile['kernel']['prelink']
    policy_path = CORE / spec['regression_policy']
    policy = json.loads(policy_path.read_text())
    board = tomllib.loads((ROOT / 'board.toml').read_text())
    board_prelink = board['kernel'].get('prelink', {})
    inactive = board_prelink.get('inactive_original_branches', [])
    cache = ROOT / 'build/unixnu/ipsw/24A446'
    member = artifact(cache / 'kernelcache.release.ipad17')
    donor_path = cache / 'kernelcache.decompressed'
    donor = artifact(donor_path)
    recorded = json.loads((cache / 'verification.json').read_text())['members']['KernelCache']
    require(recorded['whole_member_matches'] and member['sha256'] == recorded['sha256'] and
            member['bytes'] == recorded['size'], 'Original IMG4 does not match its verified IPSW member')
    require(donor['sha256'] == spec['kernelcache_sha256'] == policy['kernelcache_sha256'],
            'Donor does not match the OS profile and XnuPrelink policy')
    source = check_fileset(donor_path.read_bytes())
    report.update(xnu_version=profile['os']['xnu_version'], xnu_revision=profile['os']['xnu_revision'],
                  donor_img4=member, donor_fileset=donor, donor_fileset_entries=len(source.entries),
                  regression_policy_sha256=sha256_file(policy_path),
                  policy_required_original_branches=sorted(set(policy['required_original_branches']) - set(inactive)),
                  inactive_original_branches=inactive)

    native = WORK / 'tree' / board_prelink.get('kernel', spec['kernel'])
    reference = WORK / 'tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf'
    candidate = WORK / 'kernel/kernel.macho'
    outputs = {'native': native, 'release_reference': reference, 'prelinked': candidate,
               'release_reference_record': reference.with_suffix('.json'),
               'prelink_record': candidate.with_suffix('.json')}
    built = {name: artifact(outputs[name]) for name in ('native', 'release_reference', 'prelinked')
             if outputs[name].is_file()}
    report['artifacts'] = built
    if 'native' in built:
        native_image = read_image(native.read_bytes(), 2, 'native', page_aligned=True)
        native_seal = json.loads(native.with_suffix(native.suffix + '.crypto-hmac.json').read_text())
        require(native_seal['kernel_sha256'] == built['native']['sha256'], 'Native crypto seal is from another build')
        check_corecrypto_hmac(native_image, native_seal['hmac_sha256'])
        report.update(architecture='arm64e', cpu_subtype=2, native_corecrypto_post_hmac_verified=True,
                      native_static_if_sites_prepatched=native_seal['static_if_sites_prepatched'])
    if 'release_reference' in built:
        read_image(reference.read_bytes(), 2, 'release_reference', page_aligned=True)
        if outputs['release_reference_record'].is_file():
            reference_record = json.loads(outputs['release_reference_record'].read_text())
            require(reference_record['inputs']['mode'] == 'lto' and
                    reference_record['sha256'] == built['release_reference']['sha256'],
                    'The comparison kernel does not match its RELEASE LTO build record')
    missing = [name for name, path in outputs.items() if not path.is_file()]
    failed = candidate.with_suffix('.failed.json')
    failed_attempt = bool(missing) and failed.is_file() and {'native', 'release_reference'} <= built.keys()
    if missing and not failed_attempt:
        report.update(result='INCOMPLETE', missing_outputs=missing)
        return
    record = json.loads((failed if failed_attempt else outputs['prelink_record']).read_text())
    require(record['format'] == 'MH_FILESET' and
            record['inputs']['kernelcache_sha256'] == donor['sha256'] and
            record['inputs']['native_sha256'] == built['native']['sha256'] and
            record['reference_sha256'] == built['release_reference']['sha256'],
            'XnuPrelink record does not match the production files')
    report.update(site_counts(record, policy))
    if failed_attempt:
        report.update(missing_outputs=missing, rejected_candidate={
            'bytes': record['candidate_bytes'], 'sha256': record['candidate_sha256']})
    check_prelink_regressions(record, policy, inactive)
    require(not failed_attempt, 'XnuPrelink did not publish the candidate')
    require(record['candidate_sha256'] == built['prelinked']['sha256'] and
            record['candidate_bytes'] == built['prelinked']['bytes'],
            'XnuPrelink record does not match the prelinked bytes')
    mapping = json.loads(candidate.with_suffix('.map.json').read_text())
    require(mapping['inputs'] == record['inputs'] and mapping['reference_sha256'] == record['reference_sha256'] and
            mapping['matcher_signature'] == record['matcher_signature'] == matcher_signature(),
            'XnuPrelink map does not match the recorded build and reviewed identities')
    prelinked = check_fileset(candidate.read_bytes())
    kernel = Image(prelinked.data, prelinked.entries['com.apple.kernel'][1])
    check_corecrypto_hmac(kernel, record['statistics']['corecrypto_hmac_sha256'])
    slide = int(record['collection_slide'], 16)
    bindings = reviewed_sites(record['inputs'], kernel, slide)
    fixups = prelinked.fixups()
    require(bindings and all(site in fixups and fixups[site][0] == target for site, target in bindings.items()),
            'The emitted Fileset does not preserve the reviewed site bindings')
    require(KEXTS <= set(record['closure']) and set(prelinked.entries) - {'com.apple.kernel'} <= set(record['closure']),
            'Fileset entries do not match the recorded prelink closure')
    import_review = check_reviewed_imports(source, native_image, prelinked, kernel, mapping, slide, fixups)
    report.update(result='PASS', page_alignment_bytes=PAGE,
                  fileset_entries=len(prelinked.entries), required_kexts=sorted(KEXTS),
                  kext_targets_named=mapping['stats']['kext_targets_named'],
                  kext_targets_in_donor=mapping['stats']['kext_targets'],
                  matcher_signature=record['matcher_signature'],
                  reviewed_site_bindings=len(bindings),
                  reviewed_import_bindings=import_review,
                  source_corecrypto_post_hmac_verified=True)


def main():
    report = {'result': 'FAIL', 'os_profile': PROFILE, 'evidence': 'host', 'hardware_tested': False}
    try:
        validate(report)
    except (Error, OSError, KeyError, ValueError, struct.error, StopIteration) as error:
        report['error'] = str(error)
    public = {**report}
    if 'error' in public:
        public['error'] = public['error'].replace(str(ROOT) + '/', '')
    for path, content in ((REPORT, report), (REPORT.parent / 'public' / REPORT.name, public)):
        path.write_text(json.dumps(content, indent=2) + '\n')
    print(json.dumps(public, indent=2))
    raise SystemExit(report['result'] != 'PASS')


if __name__ == '__main__':
    main()
