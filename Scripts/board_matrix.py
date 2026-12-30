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
                    re.I,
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
    data = encode(dict(schema_version=1, role='qualification', rows=rows))
    require(len(data) <= 131072, 'matrix too large')
    return data


def main() -> None:
    """Sign measurements or check an independently supplied device tuple."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('sign', 'verify'))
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
            and type(document.get('family')) is int,
            'invalid qualification input',
        )
        ed25519(args.key, args.matrix, sig)
        raw = args.matrix.read_bytes()
        rows = json.loads(raw)['rows']
        require(raw == matrix(rows), 'invalid envelope')
        require(
            any(all(row[k] == document.get(k) for k in TUPLE) for row in rows),
            'tuple mismatch',
        )


if __name__ == '__main__':
    main()
