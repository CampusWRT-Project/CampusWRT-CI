#!/usr/bin/env python3
"""Parse only sanitized VM records. The external runner must also succeed."""
import json
import re
import sys
from pathlib import Path

from release import GROUPS, digest, require, validate_coverage, validate_trial


def evidence(log, image, ram, auxiliary=False):
    lines = Path(log).read_text().splitlines()
    groups, metrics = {}, {}
    cases = []
    for line in lines:
        if line.startswith('KVM_CHECK'):
            match = re.fullmatch(r'KVM_CHECK PASS case=([a-z]+[.][a-z0-9_]+)', line)
            require(match, 'failed or malformed VM assertion')
            cases.append(match[1])
        if line.startswith('KVM_GROUP '):
            key, count = line[10:].split('=')
            require(key in GROUPS and key not in groups and int(count) > 0, 'bad group')
            groups[key] = int(count)
        if line.startswith('KVM_METRIC '):
            key, count = line[11:].split('=')
            require(key not in metrics and re.fullmatch('[0-9]+', count), 'bad metric')
            metrics[key] = int(count)
    name = image.name
    mode = 'uefi' if 'efi' in name else 'bios'
    for label, value in [('EXIT', 'test=0 cleanup=0 graceful=1'), ('ACCEL', 'enabled=1'), ('MODE', mode)]:
        prefix = f'KVM_{label} '
        require([line for line in lines if line.startswith(prefix)] == [prefix + value],
                'missing or contradictory ' + label)
    validate_coverage(groups, cases, auxiliary)
    result = {'result': 'passed', 'sha256': digest(image), 'cleanup': 'passed',
              'groups': groups, 'cases': sorted(cases)}
    if auxiliary:
        require(not metrics, 'unexpected boot metrics')
        return dict(result, path=name, firmware=mode,
                    format='raw' if name.endswith('.gz') else image.suffix[1:])
    require(set(metrics) == {'minimum_available_kib', 'maximum_management_ms'}, 'missing metric')
    trial = dict(result, id='kvm', ram_mib=int(ram), assertions=len(cases), acceleration=True, **metrics)
    validate_trial(trial)
    return trial


if __name__ == '__main__':
    print(json.dumps(evidence(sys.argv[1], Path(sys.argv[2]), sys.argv[3], len(sys.argv) > 4)))
