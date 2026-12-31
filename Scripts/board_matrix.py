#!/usr/bin/env python3
"""Sign board qualification rows or verify a matrix against one exact device tuple."""

import argparse
import json
import re
import time
from pathlib import Path

from release import ed25519, encode, require

TUPLE = (
    'board_revision',
    'image_sha256',
    'arch',
    'endian',
    'kernel',
    'driver',
    'topology',
    'family',
    'direction',
    'backend',
    'actuator',
    'feature',
    'policy_digest',
)
HARDWARE = ('qca_ppe', 'qca_ecm', 'mtk_hwnat')
EXCLUDED = ('class_44', 'pending', 'client_policy', 'strict_routing', 'ecn')


def validate(row: dict, now: int) -> tuple:
    """Validate the measurements and return the exact qualification tuple."""
    require(isinstance(row, dict), 'invalid row')
    for key in (*TUPLE, 'case_id', 'withdrawal_scope'):
        if key != 'family':
            require(
                isinstance(row.get(key), str)
                and re.fullmatch(r'[A-Za-z0-9_.:+,/-]{1,128}', row[key]),
                'invalid ' + key,
            )
    for key in ('image_sha256', 'policy_digest'):
        require(re.fullmatch('[a-f0-9]{64}', row[key]), 'invalid digest')
    require(
        type(row.get('family')) is int
        and row['family'] in (4, 6)
        and row['endian'] in ('little', 'big')
        and row['direction'] in ('up', 'down')
        and row['backend'] in ('cpu', 'flowtable_sw', *HARDWARE)
        and row['withdrawal_scope'] in ('flow', 'interface', 'client'),
        'invalid scope',
    )
    require(
        row.get('platform') in ('board', 'vm', 'software')
        and (
            row['backend'] not in HARDWARE
            or (
                row['platform'] == 'board'
                and not re.search(
                    r'(^|[_.:/-])(vm|kvm|qemu|virtual|software|virtio)([_.:/-]|$)',
                    row['board_revision']
                    + '/'
                    + row['topology']
                    + '/'
                    + row['driver'],
                    re.IGNORECASE,
                )
            )
        ),
        'hardware requires physical evidence',
    )
    for key in (
        'issued_at',
        'expires_at',
        'receiver_bytes',
        'management_latency_ms',
        'pairs',
        'byte_error_bps',
        'forbidden_admissions',
    ):
        require(type(row.get(key)) is int and row[key] >= 0, 'invalid ' + key)
    require(
        row['issued_at']
        <= now
        < row['expires_at']
        <= row['issued_at'] + 90 * 86400,
        'expired or invalid lifetime',
    )
    require(
        row['receiver_bytes'] > 0
        and row['pairs'] >= 5
        and row['byte_error_bps'] <= 500
        and row['forbidden_admissions'] == 0,
        'measurement failed',
    )
    for key in (
        'installed',
        'observed',
        'accounting',
        'enforcement',
        'positive_control',
        'recovery',
    ):
        require(row.get(key) is True, 'missing ' + key)
    require(
        isinstance(row.get('negative_controls'), dict)
        and all(row['negative_controls'].get(k) is True for k in EXCLUDED),
        'missing exclusion control',
    )
    return tuple(row[k] for k in TUPLE)


def matrix(rows: list[dict]) -> bytes:
    """Encode a bounded collection with one row per qualification tuple."""
    require(
        isinstance(rows, list) and 0 < len(rows) <= 128, 'invalid row count'
    )
    now = int(time.time())
    require(
        len({validate(row, now) for row in rows}) == len(rows),
        'duplicate tuple',
    )
    data = encode({'schema_version': 1, 'role': 'qualification', 'rows': rows})
    require(len(data) <= 131072, 'matrix too large')
    return data


def deployable(rows, profile):
    """Check a shared two-minute validity window and one sample per scope."""
    matrix(rows)
    scopes = {(f, d) for f in (4, 6) for d in ('up', 'down')}
    require(len(rows) == 4 and {(r['family'], r['direction']) for r in rows} == scopes,
            'incomplete scopes')
    cases = {r['case_id'] for r in rows}
    measurements = profile.get('measurements')
    tier = profile.get('tier_mib')
    require(len(cases) == 4 and isinstance(measurements, dict) and set(measurements) == cases,
            'missing or reused scope measurements')
    require(type(tier) is int and tier in (128, 256, 512)
            and profile.get('platform') in ('board', 'software'), 'invalid deployment profile')
    require(len({(r['issued_at'], r['expires_at']) for r in rows}) == 1
            and rows[0]['expires_at'] >= int(time.time()) + 120, 'short or split validity')
    for row in rows:
        require(all(row[k] == profile.get(k) for k in TUPLE if k not in ('family', 'direction'))
                and row['platform'] == profile['platform']
                and row['backend'] in ('flowtable_sw', 'qca_ppe', 'mtk_hwnat')
                and row['feature'] == 'accounting' and row['withdrawal_scope'] == 'interface',
                'ineligible profile')
        proof = measurements[row['case_id']]
        require(isinstance(proof, dict)
                and all(proof.get(k) == row[k] for k in (*TUPLE, 'case_id', 'platform', 'pairs',
                                                         'management_latency_ms')),
                'measurement identity mismatch')
        required = ('tier_mib', 'pairs', 'duration_s', 'capacity_Bps', 'peak_kib',
                    'management_latency_ms', 'cpu_count', 'queue_count', 'ct_entries', 'ct_limit',
                    'disk_free_kib', 'disk_required_kib', 'reserve_kib', 'minimum_available_kib')
        require(all(type(proof.get(k)) is int and proof[k] > 0 for k in required),
                'missing or invalid measurements')
        require(proof['tier_mib'] == tier and proof['duration_s'] >= 120
                and proof['management_latency_ms'] <= 3000
                and proof['peak_kib'] <= {128: 4096, 256: 8192, 512: 12288}[tier]
                and tier * 128 <= proof['reserve_kib'] <= proof['minimum_available_kib'] <= tier * 1024
                and proof['queue_count'] <= min(proof['cpu_count'], 2 if tier == 128 else 4)
                and proof['ct_entries'] < proof['ct_limit']
                and proof['disk_required_kib'] <= proof['disk_free_kib'], 'excessive measurements')


def main() -> None:
    """Sign measurements or check an independently supplied device tuple."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('sign', 'verify', 'deployable'))
    parser.add_argument('matrix', type=Path)
    parser.add_argument('key', type=Path)
    parser.add_argument(
        'input',
        type=Path,
        help='JSON row array for sign, device tuple for verify',
    )
    args = parser.parse_args()
    require(
        args.input.stat().st_size <= 131072, 'oversized qualification input'
    )
    document = json.loads(args.input.read_bytes())
    sig = args.matrix.with_suffix('.sig')
    if args.action == 'sign':
        require(
            not args.matrix.is_symlink()
            and not sig.is_symlink()
            and len(
                {p.resolve() for p in (args.matrix, sig, args.key, args.input)}
            )
            == 4,
            'overlapping or unsafe output',
        )
        args.matrix.write_bytes(matrix(document))
        ed25519(args.key, args.matrix, sig, sign=True)
    else:
        require(
            args.matrix.stat().st_size <= 131072
            and isinstance(document, dict)
            and (args.action == 'deployable' or type(document.get('family')) is int),
            'invalid qualification input',
        )
        ed25519(args.key, args.matrix, sig)
        raw = args.matrix.read_bytes()
        rows = json.loads(raw)['rows']
        require(raw == matrix(rows), 'invalid envelope')
        if args.action == 'deployable':
            deployable(rows, document)
            return
        require(
            any(all(row[k] == document.get(k) for k in TUPLE) for row in rows),
            'tuple mismatch',
        )


if __name__ == '__main__':
    main()
