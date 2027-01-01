#!/usr/bin/env python3
"""Resolve target ELF dependencies without executing target binaries."""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

from release import require


def resolve(root, name):
    pending = list(PurePosixPath(name).parts)
    parts = []
    depth = 0
    while pending:
        part = pending.pop(0)
        if part == '/':
            parts = []
        elif part == '..':
            require(parts, 'path leaves target')
            parts.pop()
        elif part not in ('', '.'):
            path = root.joinpath(*parts, part)
            if path.is_symlink():
                depth += 1
                require(depth <= 32, 'symlink cycle')
                pending[:0] = PurePosixPath(os.readlink(path)).parts
            else:
                parts.append(part)
    return root.joinpath(*parts)


def closure(root, late, expected=None):
    root = root.resolve(strict=True)
    require(root != Path('/'), 'unsafe target')
    files = {}
    digest = hashlib.sha256()
    for file in sorted(root.rglob('*')):
        name = '/' + file.relative_to(root).as_posix()
        if file.is_symlink():
            digest.update((name + '\0' + os.readlink(file) + '\0').encode())
            continue
        if not file.is_file():
            continue
        with file.open('rb') as stream:
            head = stream.read(20)
            stream.seek(0)
            digest.update(name.encode() + b'\0' + hashlib.file_digest(stream, 'sha256').digest())
        if not head.startswith(b'\x7fELF') or head[16:18] in (b'\x01\0', b'\0\x01'):
            continue  # Relocatable .ko objects are not dynamic loader inputs.
        info = subprocess.check_output(['readelf', '-W', '-hldV', file],
                                       env={**os.environ, 'LC_ALL': 'C'}, text=True)
        arch = tuple(re.search(r'^\s*' + key + r':\s*(.+)$', info, re.MULTILINE)[1]
                     for key in ('Class', 'Data', 'Machine'))
        files[file] = (arch, info)
    require(files, 'empty target')
    reference = files[resolve(root, '/bin/busybox')][0]
    if expected:
        require(re.search(expected, reference[2], re.IGNORECASE), 'wrong target architecture')
    for module in late:
        require(resolve(root, module) in files, 'missing late module ' + module)
    edges = 0
    for file, (arch, info) in files.items():
        require(arch == reference, 'ELF mismatch ' + file.name)
        interpreter = re.search(r'Requesting program interpreter: ([^\]]+)', info)
        if interpreter:
            require(resolve(root, interpreter[1]) in files, 'missing interpreter')
        paths = ['/lib', '/usr/local/lib', '/usr/lib']
        run = re.search(r'\((?:RUNPATH|RPATH)\).*?\[(.*?)\]', info)
        if run:
            origin = '/' + file.parent.relative_to(root).as_posix()
            paths[:0] = run[1].replace('$ORIGIN', origin).split(':')
        for dep in re.findall(r'\(NEEDED\).*?\[(.*?)\]', info):
            providers = [resolve(root, p + '/' + dep) for p in paths if p.startswith('/')]
            provider = next((p for p in providers if p.is_file()), None)
            require(provider in files, file.name + ' missing ' + dep)
            edges += 1
            needs = info.split('Version needs section')[-1]
            for section in needs.split('File: ')[1:]:
                if section.split()[0] == dep:
                    for version in re.findall(r'Name: (\S+)', section):
                        definitions = files[provider][1].split('Version needs section')[0]
                        require(version in re.findall(r'Name: (\S+)', definitions), 'missing ' + version)
    return {'sha256': digest.hexdigest(), 'elfs': len(files), 'edges': edges, 'arch': reference, 'late': late}


if __name__ == '__main__':
    modules = ['/usr/lib/ucode/' + name + '.so' for name in ('uci', 'ubus', 'fs', 'resolv')]
    machines = {
        'x86': 'x86-64', 'mediatek': 'aarch64', 'ipq806x': 'ARM',
        'qualcommax': 'aarch64', 'qualcommbe': 'aarch64', 'rockchip': 'aarch64',
    }
    require(len(sys.argv) > 1, 'missing target')
    require(sys.argv[1] in machines, 'unknown target ' + sys.argv[1])
    roots = [Path(path) for path in sys.argv[2:] if Path(path).is_dir()]
    require(roots, 'missing post-prune rootfs')
    results = []
    for root in roots:
        plugins = list(root.glob('usr/lib/pppd/*/campus_netkeeper.so'))
        require(len(plugins) == 1, 'missing or ambiguous PPP plugin')
        results.append(closure(root, [*modules, '/' + plugins[0].relative_to(root).as_posix()],
                               machines[sys.argv[1]]))
    print(json.dumps(results, sort_keys=True))
