#!/usr/bin/env python3
"""Canonical build provenance, board staging and detached release verification."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / 'Scripts/deps.lock'
SAFE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_+.-]{0,230}')
OUTPUT = (
    'img.gz',
    'img',
    'qcow2',
    'vmdk',
    'bin',
    'ubi',
    'itb',
    'fip',
    'trx',
    'tar',
    'manifest',
)
META = {'release.json', 'release.sig'}


def require(condition: object, reason: str) -> None:
    """Reject invalid input before changing the release inventory."""
    if not condition:
        raise SystemExit(reason)


def digest(path: Path) -> str:
    """Return the SHA-256 digest of a regular input file."""
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def encode(value: object) -> bytes:
    """Serialize the canonical bytes covered by a detached signature."""
    return (
        json.dumps(
            value, allow_nan=False, sort_keys=True, separators=(',', ':')
        )
        + '\n'
    ).encode()


def git(path: Path, *args: str) -> str:
    """Read Git metadata from the requested checkout."""
    return subprocess.check_output(
        ['git', '-C', path, *args], text=True
    ).strip()


def clean(path: Path) -> str:
    """Return the revision only for a clean checkout."""
    require(not git(path, 'status', '--porcelain'), 'dirty input ' + path.name)
    return git(path, 'rev-parse', 'HEAD')


def pins() -> dict[str, str]:
    """Read unique, full-length dependency revisions."""
    rows = [
        s.split()
        for s in LOCK.read_text().splitlines()
        if s and not s.startswith('#')
    ]
    require(
        all(len(r) == 3 and re.fullmatch('[a-f0-9]{40}', r[2]) for r in rows),
        'invalid dependency lock',
    )
    result = {r[0]: r[2] for r in rows}
    require(len(rows) == len(result), 'duplicate dependency')
    return result


def prepare(root: Path) -> None:
    """Record reviewed inputs before applying local firmware changes."""
    if os.environ.get('WRT_PRODUCTION') == '1':
        require(
            not git(ROOT, 'status', '--porcelain', '--untracked-files=no'),
            'dirty CI sources',
        )
    feeds = {
        p.name: clean(p)
        for p in sorted((root / 'feeds').iterdir())
        if (p / '.git').exists()
    }
    require({'luci', 'packages'} <= feeds.keys(), 'missing feeds')
    source = git(root, 'rev-parse', 'HEAD')
    require(
        not git(root, 'status', '--porcelain', '--untracked-files=no'),
        'dirty upstream',
    )
    tools = {
        tool: {
            'sha256': digest(Path(shutil.which(tool))),
            'version': subprocess.check_output(
                [tool, '--version'], text=True
            ).splitlines()[0],
        }
        for tool in ('gcc', 'clang', 'make', 'python3', 'git')
    }
    files = {
        str(p.relative_to(ROOT)): digest(p)
        for folder in ['Patches', 'Scripts', 'Packages', '.github/scripts']
        for p in sorted((ROOT / folder).rglob('*'))
        if p.is_file()
        and not p.is_symlink()
        and p.name != 'PRIVATE.sh'
        and '__pycache__' not in p.parts
    }
    data = {
        'schema_version': 1,
        'ci': git(ROOT, 'rev-parse', 'HEAD'),
        'upstream': source,
        'feeds': feeds,
        'tools': tools,
        'inputs': files,
        'pins': pins(),
        'profile': os.environ['WRT_CONFIG'],
        'deps_lock_sha256': digest(LOCK),
    }
    (root / '.cwrt-inputs.json').write_bytes(encode(data))


def lock(root: Path) -> None:
    """Bind the resolved checkouts and target to the build record."""
    data = json.loads((root / '.cwrt-inputs.json').read_bytes())
    rows = [
        s.split() for s in (root / '.cwrt-resolved').read_text().splitlines()
    ]
    require(all(len(row) == 3 for row in rows), 'invalid resolution row')
    require(
        len(rows) == len(pins()) and {r[0] for r in rows} == set(pins()),
        'incomplete resolution',
    )
    data['resolved'] = {}
    for repo, sha, origin in sorted(rows):
        path = root / 'package' / repo.split('/')[-1]
        require(git(path, 'rev-parse', 'HEAD') == sha, 'checkout drift')
        if os.getenv('WRT_PRODUCTION') == '1':
            require(sha == pins()[repo], 'unlocked checkout')
        data['resolved'][repo] = {
            'commit': sha,
            'origin': origin,
            'delta': hashlib.sha256(
                git(path, 'diff', '--binary', 'HEAD').encode()
            ).hexdigest(),
        }
    config = (root / '.config').read_text()
    for field, key in [
        ('board', 'TARGET_BOARD'),
        ('subtarget', 'TARGET_SUBTARGET'),
        ('arch', 'TARGET_ARCH_PACKAGES'),
    ]:
        result = re.search(
            r'^CONFIG_' + key + r'="([A-Za-z0-9_.+-]+)"$', config, re.MULTILINE
        )
        require(result, 'missing ' + key)
        data[field] = result[1]
    data['config_sha256'] = digest(root / '.config')
    data['upstream_branch'] = os.getenv('WRT_BRANCH', 'local')
    data['builder'] = os.getenv('ImageVersion', 'local')
    data['upstream_repo'] = os.getenv('WRT_SOURCE', 'local')
    data['delta_sha256'] = hashlib.sha256(
        git(root, 'diff', '--binary', 'HEAD').encode()
    ).hexdigest()
    (root / 'build-lock.json').write_bytes(encode(data))


def stage(root: Path) -> None:
    """Copy only outputs for the resolved board and subtarget."""
    data = json.loads((root / 'build-lock.json').read_bytes())
    for field in ('board', 'subtarget'):
        require(
            isinstance(data.get(field), str) and SAFE.fullmatch(data[field]),
            'invalid target component',
        )
    src = root / 'bin/targets' / data['board'] / data['subtarget']
    dest = root / 'upload'
    require(
        src.is_dir()
        and not src.is_symlink()
        and src.resolve().is_relative_to(root.resolve()),
        'missing board',
    )
    require(
        dest.is_dir() and not dest.is_symlink() and not any(dest.iterdir()),
        'unsafe or nonempty output directory',
    )
    shutil.copyfile(root / 'build-lock.json', dest / 'build-lock.json')
    for p in sorted(src.iterdir()):
        require(not p.is_symlink(), 'symlink in board outputs')
        # Package indexes (including packages/Packages.manifest) have no kernel ABI.
        if p.name == 'Packages.manifest':
            continue
        if p.is_file() and p.name.endswith(tuple('.' + ext for ext in OUTPUT)):
            q = dest / p.name
            require(
                SAFE.fullmatch(p.name) and not q.exists(),
                'ambiguous output name',
            )
            shutil.copyfile(p, q)
    require(any(dest.glob('*.manifest')), 'missing package manifest')
    require(
        any(
            p.suffix in ('.img', '.gz', '.bin', '.ubi', '.itb', '.trx', '.tar')
            for p in dest.iterdir()
        ),
        'missing firmware',
    )


def members(p: Path) -> dict[str, str]:
    """Hash each unique, regular member of a boot archive."""
    result = {}
    with tarfile.open(p, 'r:*') as ar:
        for item in ar:
            require(
                item.isfile()
                and SAFE.fullmatch(item.name)
                and item.name not in result,
                'unsafe boot member',
            )
            with ar.extractfile(item) as source:
                result[item.name] = hashlib.file_digest(
                    source, 'sha256'
                ).hexdigest()
    require(0 < len(result) <= 128, 'invalid boot archive count')
    return result


def inventory(root: Path, tested: set[str]) -> list[dict]:
    """Record exact staged assets, modes and test coverage."""
    files = []
    for p in sorted(root.iterdir()):
        require(
            p.is_file() and not p.is_symlink() and SAFE.fullmatch(p.name),
            'unsafe asset',
        )
        if p.name in META:
            continue
        require(
            p.name in ('build-lock.json', 'sha256sums.txt', 'tests.json', 'boot-tests.json', 'rootfs.json')
            or p.name.endswith(tuple('.' + ext for ext in OUTPUT))
            or (
                p.name.startswith('bootloaders-') and p.name.endswith('.tar.gz')
            ),
            'undeclared asset',
        )
        sha = digest(p)
        require(
            p.stat().st_size
            and p.stat().st_nlink == 1
            and p.stat().st_mode & 0o7777 == 0o644,
            'empty or unsafe mode',
        )
        entry = {
            'path': p.name,
            'bytes': p.stat().st_size,
            'sha256': sha,
            'mode': '0644',
            'kind': p.suffix[1:],
            'qualification': 'tested' if sha in tested else 'untested',
        }
        if p.name.endswith('.tar.gz'):
            entry['members'] = members(p)
        if p.suffix in ('.vmdk', '.qcow2'):
            entry['qualification'] = 'derived'
        files.append(entry)
    return files


VM_CASES = {
    'boot': ['ssh'],
    'single': ['runtime', 'luci', 'rpc', 'dhcp_wire', 'ua', 'ttl', 'traceroute', 'ipid',
               'syn', 'dscp', 'dns_udp', 'dns_external', 'dns_local', 'quic_block',
               'quic_allow', 'quic_restore', 'ntp', 'dns_proxy'],
    'dual': ['wan2', 'pc_route', 'mb_route', 'pc_ua', 'mb_ua', 'mb_ttl', 'denial'],
    'acl': ['mac_class', 'ban', 'caps', 'uncapped', 'weblogin_dual', 'rpc_acl'],
    'auth': ['macvlan', 'binaries', 'plugins', 'pin', 'pppd', 'elf', 'teardown',
             'esurfing', 'weblogin', 'srun', 'portal'],
    'policy': ['arp', 'qos', 'watchdog', 'pppoe', 'diag', 'offload',
               'failover', 'desync', 'fingerprint', 'wire'],
    'wizard': ['wizard_rollback'],
    'transit': ['leg_1', 'leg_2'],
    'pressure': ['reserve'],
    'reboot': ['migration_boot_leg', 'migration_boot', 'migration', 'overlay_leg', 'overlay'],
}
GROUPS = set(VM_CASES)
RESERVE_KIB = {128: 16384, 256: 32768, 512: 65536, 1024: 65536}


def validate_coverage(groups, cases, auxiliary=False):
    required = {'boot': VM_CASES['boot']} if auxiliary else VM_CASES
    expected = {f'{group}.{case}' for group, names in required.items() for case in names}
    require(isinstance(groups, dict) and all(type(n) is int for n in groups.values())
            and groups == {key: len(value) for key, value in required.items()}
            and isinstance(cases, list) and len(cases) == len(expected)
            and all(isinstance(case, str) for case in cases) and set(cases) == expected,
            'missing or duplicate VM cases')


def validate_trial(t):
    validate_coverage(t.get('groups'), t.get('cases'))
    ram = t.get('ram_mib')
    require(t['id'] == 'kvm' and t['result'] == 'passed' and t['cleanup'] == 'passed'
            and t['acceleration'] is True and type(ram) is int and ram in RESERVE_KIB
            and type(t['assertions']) is int and t['assertions'] == len(t['cases'])
            and type(t['minimum_available_kib']) is int
            and RESERVE_KIB[ram] <= t['minimum_available_kib'] <= ram * 1024
            and type(t['maximum_management_ms']) is int
            and 0 <= t['maximum_management_ms'] <= 3000, 'invalid VM trial')


def checksums(root: Path) -> str:
    return ''.join(f'{digest(p)}  {p.name}\n' for p in sorted(root.iterdir())
                   if p.name not in META | {'sha256sums.txt'})


def validate_trials(root, data, tests, files):
    require(isinstance(tests, list), 'invalid trials')
    if data['board'] != 'x86':
        require(not tests, 'unexpected KVM evidence')
        return
    images = {r['sha256'] for r in files if r['path'].endswith(
        ('squashfs-combined.img.gz', 'squashfs-combined-efi.img.gz'))}
    tested = {r['sha256'] for r in tests}
    require(len(tests) == 4 and len(tested) == 1 and tested <= images
            and {r['ram_mib'] for r in tests} == {128, 256, 512, 1024}, 'incomplete KVM trials')
    for t in tests:
        validate_trial(t)
    auxiliary = json.loads((root / 'boot-tests.json').read_bytes())
    expected = {r['path']: r['sha256'] for r in files if r['path'].endswith(
        ('squashfs-combined.img.gz', 'squashfs-combined-efi.img.gz', '.vmdk', '.qcow2'))}
    require(auxiliary['version'] == 1 and len(auxiliary['boots']) == len(expected), 'missing boot modes')
    for b in auxiliary['boots']:
        validate_coverage(b.get('groups'), b.get('cases'), auxiliary=True)
        name = b['path']
        require(expected.pop(name, None) == b['sha256'] and b['result'] == 'passed'
                and b['firmware'] == ('uefi' if 'efi' in name else 'bios')
                and b['format'] == (Path(name).suffix[1:] if not name.endswith('.gz') else 'raw')
                and b['cleanup'] == 'passed', 'invalid boot evidence')


def crosscheck(root, data, tests, files):
    require(1 <= len(files) <= 512, 'invalid inventory count')
    require((root / 'sha256sums.txt').read_bytes() == checksums(root).encode(), 'checksum universe mismatch')
    kernels = []
    for path in root.glob('*.manifest'):
        rows = re.findall(r'^kernel - (\S+)\s*$', path.read_text(), re.MULTILINE)
        require(len(rows) == 1, 'missing or duplicate kernel')
        kernels.extend(rows)
    require(len(set(kernels)) == 1, 'ambiguous kernel ABI')
    validate_trials(root, data, tests, files)
    return kernels[0]


def manifest(root: Path) -> None:
    """Bind the release metadata to firmware and test results."""
    data = json.loads((root / 'build-lock.json').read_bytes())
    tests = json.loads((root / 'tests.json').read_bytes())
    tested = {t['sha256'] for t in tests if t['result'] == 'passed'}
    files = inventory(root, tested)
    kernel = crosscheck(root, data, tests, files)
    require(data['deps_lock_sha256'] == digest(LOCK), 'dependency lock mismatch')
    issued = int(time.time())
    result = {
        'schema_version': 1,
        'role': 'image',
        'key_id': os.environ['SIGNER_ID'],
        'channel': 'stable',
        'release_counter': int(os.environ['GITHUB_RUN_NUMBER']),
        'issued_at': issued,
        'expires_at': issued + 90 * 86400,
        'board': data['board'],
        'subtarget': data['subtarget'],
        'arch': data['arch'],
        'kernel': kernel,
        'abi': data['arch'] + '-' + kernel,
        'build_lock_sha256': digest(root / 'build-lock.json'),
        'deps_lock_sha256': digest(LOCK),
        'catalog_sha256': data['config_sha256'],
        'tests': tests,
        'storage': {'verified': False},
        'recovery': {'predecessor_required': True},
        'files': files,
    }
    require(len(encode(result)) <= 131072, 'oversize manifest')
    (root / 'release.json').write_bytes(encode(result))


def ed25519(
    key: Path, payload: Path, signature: Path, sign: bool = False
) -> None:
    """Check the algorithm too. pkeyutl -rawin alone also accepts other keys."""
    if sign:
        require(
            not signature.is_symlink()
            and signature.resolve() not in (key.resolve(), payload.resolve()),
            'unsafe signature output',
        )
    for path in [key, payload] + ([] if sign else [signature]):
        require(
            path.is_file() and not path.is_symlink(), 'unsafe signature input'
        )
    options = [] if sign else ['-pubin']
    spki = subprocess.check_output(
        ['openssl', 'pkey', *options, '-in', key, '-pubout', '-outform', 'DER']
    )
    require(
        len(spki) == 44
        and spki[:12] == bytes.fromhex('302a300506032b6570032100'),
        'Ed25519 required',
    )
    subprocess.run(
        [
            'openssl',
            'pkeyutl',
            '-sign' if sign else '-verify',
            '-rawin',
            *options,
            '-inkey',
            key,
            '-in',
            payload,
            '-out' if sign else '-sigfile',
            signature,
        ],
        check=True,
    )


def preflight(root: Path, trust: Path) -> None:
    """Offline check against independently provisioned device state. Never advance the floor."""
    require(not root.is_symlink() and root.is_dir(), 'unsafe bundle')
    policy = json.loads((trust / 'device.json').read_bytes())
    require((root / 'release.sig').stat().st_size == 64, 'invalid signature length')
    clock = json.loads(Path(os.environ.get('CAMPUSWRT_CLOCK', '/var/run/campuswrt-clock.json')).read_bytes())
    require(clock['boot_id'] == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            and clock['synchronized'] is True and type(clock['unix_s']) is int
            and 0 < clock['unix_s'] <= time.time(), 'untrusted clock')
    ed25519(trust / 'image.pem', root / 'release.json', root / 'release.sig')
    raw = (root / 'release.json').read_bytes()
    result = json.loads(raw)
    require(
        raw == encode(result)
        and len(raw) <= 131072
        and result['schema_version'] == 1,
        'invalid manifest',
    )
    require(
        policy['clock_trusted'] is True and result['role'] == 'image',
        'no trusted clock or role',
    )
    for key in (
        'role',
        'channel',
        'key_id',
        'board',
        'subtarget',
        'arch',
        'kernel',
        'abi',
    ):
        require(
            isinstance(policy.get(key), str)
            and policy[key]
            and result[key] == policy[key],
            'incompatible ' + key,
        )
    floor = policy['release_floor']
    require(
        type(floor) is int
        and floor >= 0
        and type(result['release_counter']) is int
        and result['release_counter'] > floor,
        'rollback',
    )
    require(
        policy['recovery_verified'] is True
        and result['recovery']['predecessor_required'] is True,
        'unverified recovery',
    )
    verify(root)
    require(
        result['build_lock_sha256'] == digest(root / 'build-lock.json'),
        'build lock mismatch',
    )
    destination = Path(os.environ.get('CAMPUSWRT_STAGE', root.parent))
    stat = os.statvfs(destination)
    unit = max(stat.f_frsize, stat.f_bsize)
    required = sum(((p.stat().st_size + unit - 1) // unit) * unit for p in root.iterdir()) + 3 * unit
    require(stat.f_favail >= len(result['files']) + 5, 'insufficient inodes')
    usage = shutil.disk_usage(destination)
    erase = policy.get('erase_block_bytes', 1)
    require(
        type(erase) is int and 0 < erase <= usage.total, 'invalid erase size'
    )
    reserve = max(1048576, (usage.total + 9) // 10)
    reserve = ((reserve + erase - 1) // erase) * erase
    require(usage.free - required >= reserve, 'insufficient reserve')
    kind = subprocess.check_output(['stat', '-f', '-c', '%T', destination], text=True).strip()
    if kind in ('tmpfs', 'ramfs'):
        memory = Path('/proc/meminfo').read_text()
        total = int(re.search(r'MemTotal:\s+(\d+)', memory)[1])
        available = int(re.search(r'MemAvailable:\s+(\d+)', memory)[1])
        headroom = 64 if total >= 458752 else 32 if total >= 229376 else 16
        require(total >= 98304 and available * 1024 >= required + (headroom << 20), 'memory reserve')


def verify(root: Path) -> None:
    """Check the signed inventory lifetime and every current asset."""
    result = json.loads((root / 'release.json').read_bytes())
    require(
        type(result['issued_at']) is int and type(result['expires_at']) is int and
        result['issued_at'] <= time.time() < result['expires_at'],
        'expired inventory',
    )
    tested = {t['sha256'] for t in result['tests'] if t['result'] == 'passed'}
    files = inventory(root, tested)
    require(files == result['files'], 'inventory mismatch')
    data = json.loads((root / 'build-lock.json').read_bytes())
    tests = json.loads((root / 'tests.json').read_bytes())
    kernel = crosscheck(root, data, tests, files)
    require(encode(tests) == encode(result['tests']) and result['kernel'] == kernel and
            result['abi'] == data['arch'] + '-' + kernel and
            all(data[k] == result[k] for k in ['board', 'subtarget', 'arch', 'deps_lock_sha256'])
            and data['config_sha256'] == result['catalog_sha256']
            and digest(root / 'build-lock.json') == result['build_lock_sha256'], 'inconsistent release')


def main() -> None:
    """Validate command arguments before starting a build or a preflight."""
    modes = {
        'prepare': prepare,
        'lock': lock,
        'stage': stage,
        'manifest': manifest,
        'verify': verify,
    }
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=[*modes, 'preflight'])
    parser.add_argument('root', type=Path)
    parser.add_argument('trust', type=Path, nargs='?')
    args = parser.parse_args()
    if (args.action == 'preflight') != (args.trust is not None):
        parser.error('only preflight requires a trust directory')
    if args.action == 'preflight':
        preflight(args.root, args.trust)
    else:
        modes[args.action](args.root.resolve(strict=True))


if __name__ == '__main__':
    main()
