#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fast, offline checks for the firmware workflows. Requires Python 3.12+ and Bash."""

import ast
import inspect
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import release

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / 'Scripts'
WORKFLOWS = ROOT / '.github/workflows'
CONFLICT = r'^CONFIG_PACKAGE_tc-(tiny|bpf)=[ym]$'


def require(ok, message):
    if not ok:
        raise SystemExit(f'::error::{message}')


def check_tc(core, configs):
    general = configs['GENERAL'].splitlines()
    require('CONFIG_PACKAGE_tc-full=y' in general and '# CONFIG_PACKAGE_tc-tiny is not set' in general,
            'GENERAL.txt must select tc-full and disable tc-tiny')
    for name, config in configs.items():
        require(not re.search(CONFLICT, config, re.MULTILINE), f'{name}: conflicting tc provider')
        require(not re.search(r'^(?:CONFIG_PACKAGE_tc-full=[mn]|# CONFIG_PACKAGE_tc-full is not set)$',
                              config, re.MULTILINE), f'{name}: tc-full disabled')
    required = core.partition('required=(')[2].partition(')')[0].split()
    for pkg in ('tc-full', 'uarf', 'campus-mwan', 'campus-qos'):
        require(f'CONFIG_PACKAGE_{pkg}=y' in required, f'WRT-CORE: missing required {pkg}')
    require(f"grep -Eq '{CONFLICT}' ./wrt/.config" in core and '::error::Conflicting tc package selected:' in core,
            'WRT-CORE: missing tc-tiny/tc-bpf check for y and m')
    for pkg in ('campus-mwan', 'campus-qos'):
        path = ROOT.parent / pkg / 'openwrt' / pkg / 'Makefile'
        if path.is_file():
            tokens = {word for line in path.read_text().splitlines() for word in line.partition('#')[0].split()}
            require('+tc-full' in tokens and not tokens.intersection({'+tc-tiny', '+tc-bpf'}),
                    f'{path}: require +tc-full only')
            print(f'{pkg}: +tc-full')

    # Exercise the strict path, including word boundaries and reruns, without a buildroot.
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, GITHUB_WORKSPACE=str(ROOT), WRT_CONFIG='X86',
                   WRT_TARGET='x86', WRT_WIFI='none', WRT_SUBTARGET='64')
        paths = [Path(tmp) / 'target/linux' / name / 'Makefile' for name in ('qualcommax', 'qualcommbe')]
        other = 'OTHER_VAR += tc-tiny\n# DEFAULT_PACKAGES = tc-tiny\n'
        original = ('DEFAULT_PACKAGES ?= qca-ppe-qos\n'
                    'DEFAULT_PACKAGES += \\\n\ttc-tiny test-tc-tiny tc-tiny-extra # keep tc-tiny\n')
        for path in paths:
            path.parent.mkdir(parents=True)
            path.write_text(other + original)
        for _ in range(2):
            subprocess.run(['bash', SCRIPTS / 'Handles.sh'], cwd=tmp, env=env, timeout=10, check=True)
            for path in paths:
                require(path.read_text().startswith(other), 'Handles.sh: changed unrelated variable or comment')
                require(path.read_text() == other + original.replace('tc-tiny', 'tc-full', 1),
                        f'Handles.sh: incorrect {path.parent.name} tc defaults')
        invalid = {
            'missing provider': 'DEFAULT_PACKAGES += qca-ppe-qos\n',
            'overridden =': 'DEFAULT_PACKAGES := tc-tiny qca-ppe-qos\nDEFAULT_PACKAGES = qca-ppe-qos\n',
            'overridden :=': 'DEFAULT_PACKAGES = tc-full qca-ppe-qos\nDEFAULT_PACKAGES := tc-full\n',
            'ignored ?=': 'DEFAULT_PACKAGES := qca-ppe-qos\nDEFAULT_PACKAGES ?= tc-full\n',
            'conflicting provider': 'DEFAULT_PACKAGES += qca-ppe-qos tc-tiny tc-bpf\n',
            'conditional': 'ifdef TEST\nDEFAULT_PACKAGES += qca-ppe-qos tc-tiny\nendif\n',
            'dynamic': 'DEFAULT_PACKAGES += qca-ppe-qos tc-full $(EXTRA)\n',
        }
        for case, source in invalid.items():
            paths[0].write_text(source)
            p = subprocess.run(['bash', SCRIPTS / 'Handles.sh'], cwd=tmp, env=env, timeout=10,
                               check=False, capture_output=True, text=True)
            require(p.returncode == 1 and 'DEFAULT_PACKAGES' in p.stderr and paths[0].read_text() == source,
                    f'Handles.sh: {case} accepted or modified')
        print('DEFAULT_PACKAGES: unrelated variables/comments preserved, idempotent, rejected ' + ', '.join(invalid))


def check_targets(workflows, configs):
    # Match the three caller forms used here: literal, flow-style matrix and dispatch choice.
    profiles = set(configs) - {'GENERAL', 'PRIVATE'}
    selected = set()
    for path, text in workflows.items():
        for name in re.findall(r'\bConfig/([\w-]+)\.txt\b', text):
            require(name in configs, f'{path.name}: missing Config/{name}.txt')
        selected.update(re.findall(r'^\s*WRT_CONFIG:\s*([\w-]+)\s*(?:#.*)?$', text, re.MULTILINE))
        for matrix in re.findall(r'^\s*CONFIG:\s*\[([^\]]+)\]', text, re.MULTILINE):
            selected.update(item.strip(" '\"") for item in matrix.split(','))
        if 'TARGET_CONFIG:' in text:
            choice = text.partition('TARGET_CONFIG:')[2].partition('\n      PACKAGE:')[0]
            options = set(re.findall(r'^\s*(?:- |default:\s*)([\w-]+)', choice, re.MULTILINE))
            options.update(re.findall(r"inputs\.TARGET_CONFIG\s*\|\|\s*'([^']+)'", text))
            require(options and options <= profiles, f'{path.name}: bad TARGET_CONFIG {options - profiles}')
    require(profiles and selected == profiles, f'workflow/profile mismatch: {selected ^ profiles}')

    rootfs = SCRIPTS / 'rootfs.py'
    machines = {}
    for node in ast.walk(ast.parse(rootfs.read_text())):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'machines'
                                                for t in node.targets):
            machines = ast.literal_eval(node.value)
    p = subprocess.run([sys.executable, rootfs, 'unknown'], text=True, capture_output=True,
                       check=False, timeout=10)
    require(p.returncode == 1 and p.stderr.strip() == 'unknown target unknown',
            'rootfs.py must reject unknown targets')
    for name in sorted(profiles):
        boards = re.findall(r'^CONFIG_TARGET_([a-z0-9]+)=y$', configs[name], re.MULTILINE)
        require(len(boards) == 1 and machines.get(boards[0]), f'rootfs.py: unmapped target in {name}')
        wifi = re.search(r'WIFI-(YES|NO)$', name)
        env = dict(os.environ, WRT_CONFIG=name, WRT_TARGET=boards[0], WRT_SUBTARGET='',
                   WRT_WIFI=wifi[0] if wifi else 'none')
        p = subprocess.run(['bash', '-ec', '. Scripts/target.sh; resolve_target "Config/$WRT_CONFIG.txt"'],
                           cwd=ROOT, env=env, timeout=10, check=False)
        require(p.returncode == 0, f'target.sh cannot resolve {name}')
    print(f'{len(profiles)} profiles resolved via target.sh, all board families covered by rootfs.py')


def check_scripts():
    dynamic = re.compile(rb'[|&^]\s*\(?\s*(?:ct|meta)\s+mark\b')
    for folder in (ROOT / 'Packages', SCRIPTS):
        for path in folder.rglob('*'):
            if path.is_file() and '__pycache__' not in path.parts:
                require(not dynamic.search(path.read_bytes()), f'{path}: dynamic nft mark operand')
    settings = (SCRIPTS / 'Settings.sh').read_text()
    require('files/arch/arm64/boot/dts/qcom' in settings and 'ipq6018' in settings and 'ipq8074' in settings,
            'Settings.sh: check both WIFI-NO kernel overlays')
    stage = inspect.getsource(release.stage)
    require('sorted(src.iterdir())' in stage and 'rglob(' not in stage
            and "p.name == 'Packages.manifest'" in stage, 'release.stage must exclude package indexes')
    require(b'\r' not in release.LOCK.read_bytes() and len(release.pins()) == 10,
            'deps.lock: require 10 unique SHA pins and LF only')
    tools = (SCRIPTS / 'build-phase3-tools.sh').read_text()
    for module in ('uci', 'ubus', 'fs', 'resolv', 'uloop'):
        require(f'import * as {module} from "{module}";' in tools, f'ucode smoke check missing {module}')


def main():
    configs = {p.stem: p.read_text() for p in (ROOT / 'Config').glob('*.txt')}
    workflows = {p: p.read_text() for p in WORKFLOWS.glob('*.yml')}
    for path, text in workflows.items():
        require(not re.search(r'@(?:11d5960a|0057852b|ea165f8d|d3f86a10)', text),
                f'{path.name}: legacy Node 20 action')
    pr = workflows[WORKFLOWS / 'PR-Checks.yml']
    host, _, phase = pr.partition('\n  phase3:')
    require('python3 Scripts/check-ci-invariants.py' in host, 'PR-Checks: invariant gate missing')
    require(re.search(r'apt-get install -y .*\bpkg-config\b', phase), 'PR-Checks: missing pkg-config')
    before, sep, _ = phase.partition('python3 -u Scripts/test-phase3.py')
    acct = '/proc/sys/net/netfilter/nf_conntrack_acct'
    require(sep and f'if [[ ! -e {acct} ]]' in before and 'sudo modprobe nf_conntrack' in before
            and f'sudo unshare -n test -e {acct}' in before, 'PR-Checks: missing nf_conntrack preflight')
    core = workflows[WORKFLOWS / 'WRT-CORE.yml']
    check_scripts()
    check_targets(workflows, configs)
    check_tc(core, configs)
    print('CI invariants passed: tc-full, nft, WIFI-NO, staging, 10 pins, runner preflight and actions')


if __name__ == '__main__':
    main()
