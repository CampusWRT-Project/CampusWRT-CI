#!/usr/bin/env python3
"""Disposable Linux integration tests. Run as root via unshare -mnpf --mount-proc, TMPDIR on disk."""
import json
import os
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import release

if not __debug__:
    raise RuntimeError('Phase 3 requires assertions')

ROOT = Path(__file__).resolve().parents[1]
G = ROOT/'Packages/campusguard/campusguard/files'
A = ROOT/'Packages/campusauth/campusauth/files'
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
op, instance, request = 'a'*32, 'b'*32, 'c'*32


def run(*argv, fail=False, data=None):
    p = subprocess.run(argv, input=data, text=True, capture_output=True, timeout=60, check=False)
    if (p.returncode == 0) == fail:
        raise RuntimeError(f'{argv} returned {p.returncode}\n{p.stdout}\n{p.stderr}')
    return p.stdout


def write(path, doc):
    path.write_bytes(release.encode(doc))
    path.chmod(0o600)


def get(path):
    return json.loads(path.read_bytes())


def now():
    return int(time.clock_gettime(time.CLOCK_BOOTTIME)*1000)


def setup():
    global guard, auth, trust, key, clock, stage
    if os.getpid() != 1 or run('ip', '-o', 'link').count('\n') != 1:
        raise RuntimeError('requires private mount and network namespaces')
    run('mount', '--make-rprivate', '/')
    run('mount', '-t', 'sysfs', 'sysfs', '/sys')
    root = base/'runtime'
    root.mkdir()
    run('mount', '--bind', root, '/tmp')
    for name in ['campuswrt', 'campusguard', 'campusauth', 'campus-mwan', 'campus-qos']:
        (root/name).mkdir(mode=0o700)
    guard, auth = base/'guard', base/'auth'
    trust, stage = base/'trust', base/'stage'
    clock, key = base/'clock.json', base/'key'
    trust.mkdir()
    stage.mkdir()
    os.environ.update(CAMPUSWRT_LOCK_DIR=str(base), CAMPUSWRT_TRUST_DIR=str(trust),
                      CAMPUSWRT_CLOCK=str(clock))
    for src, dst in [(G, guard), (A, auth)]:
        shutil.copytree(src, dst)
        for f in dst.rglob('*'):
            if f.is_file():
                f.write_bytes(f.read_bytes().replace(b'/lib/campusguard/', str(guard/'lib/campusguard/').encode()+b'/')
                              .replace(b'/lib/campusauth/', str(auth/'lib/campusauth/').encode()+b'/'))
    # Match the package INSTALL_BIN rule even on a native Git checkout.
    (guard/'lib/campusguard/owner.sh').chmod(0o755)
    run('ip', 'link', 'set', 'lo', 'up')
    run('openssl', 'genpkey', '-algorithm', 'ED25519', '-out', key)
    for role in ['image', 'qualification']:
        run('openssl', 'pkey', '-in', key, '-pubout', '-out', trust/(role+'.pem'))
    write(clock, {'boot_id': BOOT, 'synchronized': True, 'unix_s': int(time.time())-5})


def matrix_tests():
    global rows, tuple_data
    tool = ROOT/'Scripts/board_matrix.py'
    target = trust/'board-matrix.json'
    source = base/'rows.json'
    query = base/'tuple.json'
    tuple_data = {'board_revision': 'lab-v1', 'image_sha256': 'd'*64, 'arch': 'x86_64', 'endian': 'little',
                      'kernel': os.uname().release, 'driver': 'veth', 'topology': 'ethernet', 'family': 4,
                      'direction': 'up', 'backend': 'flowtable_sw', 'actuator': 'tc', 'feature': 'accounting',
                      'policy_digest': 'f'*64}
    write(query, tuple_data)
    row = dict(**tuple_data, platform='vm', installed=True, observed=True, accounting=True,
               enforcement=True, withdrawal_scope='interface', case_id='integration',
               issued_at=int(time.time())-2, expires_at=int(time.time())+3600,
               receiver_bytes=10000, management_latency_ms=10, pairs=5, byte_error_bps=10,
               forbidden_admissions=0, recovery=True, positive_control=True,
               negative_controls={'class_44': True, 'pending': True, 'client_policy': True,
                                      'strict_routing': True, 'ecn': True})
    rows = [dict(row, direction=d, family=f) for d in ('up', 'down') for f in (4, 6)]
    write(source, rows)
    run('python3', tool, 'sign', target, key, source)
    good = target.read_bytes()
    code = ("import { qualifications, certified } from './board_matrix.uc'; "
            "if (!certified(qualifications(),tuple)) exit(1);")
    probe = guard/'lib/campusguard/test.uc'
    probe.write_text(code)

    def verify(fail=False):
        run('python3', tool, 'verify', target, trust/'qualification.pem', query, fail=fail)
        run('ucode', '-F', 'tuple='+str(query), probe, fail=fail)

    verify()
    write(query, dict(tuple_data, image_sha256='0'*64))
    verify(True)
    write(query, tuple_data)
    target.write_bytes(good+b' ')
    verify(True)
    for fault in [{'expires_at': row['issued_at']+91*86400}, {'expires_at': int(time.time())-1},
                  {'negative_controls': {}}, {'positive_control': False},
                  *({'backend': k} for k in ('qca_ecm', 'qca_ppe', 'mtk_hwnat'))]:
        write(source, [dict(row, **fault)])
        run('python3', tool, 'sign', target, key, source, fail=True)
        write(target, {'schema_version': 1, 'role': 'qualification', 'rows': get(source)})
        release.ed25519(key, target, target.with_suffix('.sig'), True)
        verify(True)
    write(source, rows)
    run('python3', tool, 'sign', target, key, source)
    verify()
    print('CI-31 host/device exact tuple, signature, lifetime, controls and VM exclusions passed')


def staging_tests():
    build = base/'build'
    src = build/'bin/targets/lab/generic'
    (src/'packages').mkdir(parents=True)
    bundle = build/'upload'
    bundle.mkdir()
    write(build/'build-lock.json', {'board': 'lab', 'subtarget': 'generic', 'arch': 'x86_64',
                                   'config_sha256': '1'*64, 'deps_lock_sha256': release.digest(release.LOCK)})
    index = 'campusguard - 1\n'
    (src/'packages/Packages.manifest').write_text(index)
    (src/'Packages.manifest').write_text(index)
    (src/'packages/nested.bin').write_bytes(b'nested')
    (src/'lab.bin').write_bytes(b'x'*300000)
    reject(release.stage, build, reason='missing package manifest')
    (bundle/'lab.bin').unlink()
    (bundle/'build-lock.json').unlink()
    (src/'lab.manifest').write_text('kernel - 6.18\n')
    (src/'lab.bin').unlink()
    reject(release.stage, build, reason='missing firmware')
    shutil.rmtree(bundle)
    bundle.mkdir()
    (src/'lab.bin').symlink_to('packages/nested.bin')
    reject(release.stage, build, reason='symlink in board outputs')
    shutil.rmtree(bundle)
    bundle.mkdir()
    (src/'lab.bin').unlink()
    (src/'lab.bin').write_bytes(b'x'*300000)
    run('python3', ROOT/'Scripts/release.py', 'stage', build)
    assert {p.name for p in bundle.iterdir()} == {'build-lock.json', 'lab.bin', 'lab.manifest'}
    write(bundle/'tests.json', [])
    (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
    for f in bundle.iterdir():
        f.chmod(0o644)
    os.environ.update(SIGNER_ID='local', GITHUB_RUN_NUMBER='8')
    release.manifest(bundle)
    release.verify(bundle)
    manifest = bundle/'release.json'
    doc = get(manifest)
    # Keep the inventory and checksums consistent to reach the kernel validation in both paths.
    injected = bundle/'Packages.manifest'
    injected.write_text(index)
    injected.chmod(0o644)
    (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
    write(manifest, {**doc, 'files': release.inventory(bundle, set())})
    for check_bundle in (release.manifest, release.verify):
        reject(check_bundle, bundle, reason='missing or duplicate kernel')
    injected.unlink()
    (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
    write(manifest, doc)
    manifest.chmod(0o644)
    print('release: stage excludes indexes and nested files, manifest and verify reject injected index')
    return bundle.rename(base/'bundle')


def release_tests():
    bundle = staging_tests()
    image = bundle/'lab.bin'
    check = guard/'usr/bin/campuswrt-upgrade-check'
    manifest, signature = bundle/'release.json', bundle/'release.sig'
    doc = get(manifest)
    os.environ['CAMPUSWRT_STAGE'] = str(stage)
    policy = {k: doc[k] for k in ('board', 'subtarget', 'role', 'channel', 'key_id', 'arch', 'kernel', 'abi')}
    policy.update(clock_trusted=True, recovery_verified=True, release_floor=7)
    write(trust/'device.json', policy)
    release.ed25519(key, manifest, signature, True)
    run('python3', ROOT/'Scripts/release.py', 'preflight', bundle, trust)
    run('ucode', check, bundle, stage)
    assert get(stage/'verified/release.json') == doc
    assert all(release.digest(stage/'verified'/f.name) == release.digest(f) for f in bundle.iterdir())
    shutil.rmtree(stage/'verified')

    def reject():
        run('python3', ROOT/'Scripts/release.py', 'preflight', bundle, trust, fail=True)
        run('ucode', check, bundle, stage, fail=True)
        assert not list(stage.iterdir())

    for fault in [{'board': 'wrong'}, {'abi': 'other'}, {'kernel': 'old'}, {'arch': 'bad'},
                  {'release_counter': 6}, {'release_counter': 7}, {'channel': 'other'},
                  {'role': 'recovery'}, {'expires_at': 0}, {'key_id': 'other'}]:
        write(manifest, dict(doc, **fault))
        release.ed25519(key, manifest, signature, True)
        reject()
    write(manifest, doc)
    reject()
    release.ed25519(key, manifest, signature, True)
    clock.rename(base/'missing')
    reject()
    (base/'missing').rename(clock)
    image.write_bytes(b'y'*300000)
    reject()
    image.rename(base/'save')
    reject()
    image.symlink_to(base/'save')
    reject()
    image.unlink()
    image.write_bytes(b'x'*300000)
    (bundle/'extra').touch()
    reject()
    (bundle/'extra').unlink()
    run('mount', '-t', 'tmpfs', '-o', 'size=1200k,mode=0700', 'none', stage)
    try:
        reject()
    finally:
        run('umount', stage)
    run('ucode', check, bundle, stage)
    print('CI-32 signed staging and all negative cases passed, including real 1200 KiB filesystem')


def media_tests():
    mirror = guard/'lib/campusguard/media_mirror.uc'
    path = Path('/tmp/campusguard/media-v1.json')
    b = {'schema_version': 1, 'boot_id': BOOT, 'instance_id': instance, 'desired_generation': 1,
             'owner_generation': 1, 'ifindex': 1, 'qos': True}
    write(Path('/tmp/campuswrt/budget.json'), b)
    lease = Path('/tmp/campuswrt/owner-lease.json')
    write(lease, {'schema_version': 1, 'boot_id': BOOT, 'phase': 'active', 'owner': 'none', 'owner_generation': 1})
    run('nft', 'add table inet campusguard; add set inet campusguard live_cdn_ips '
        '{ type ipv4_addr; flags timeout; }; add element inet campusguard live_cdn_ips '
        '{ 192.0.2.1 timeout 20s, 192.0.2.2 timeout 60s, 192.0.2.3 timeout 1500ms }')
    run('ucode', mirror, 'refresh', 'lo')
    first = get(path)
    ttls = [(x['expires_ms']-first['monotonic_ms'])//1000 for x in first['entries']]
    assert len(ttls) == 3 and ttls[0] in (19, 20) and ttls[1] in (59, 60) and ttls[2] == 1, first
    assert path.stat().st_mode & 0o777 == 0o600 and path.stat().st_size <= 32768
    time.sleep(1.6)
    run('ucode', mirror, 'refresh', 'lo')
    second = get(path)
    assert len(second['entries']) == 2
    for left, right in zip(first['entries'], second['entries'], strict=False):
        assert left['address'] == right['address'] and left['expires_ms'] >= right['expires_ms']
    run('nft', 'flush set inet campusguard live_cdn_ips')
    run('ucode', mirror, 'refresh', 'lo')
    empty = get(path)
    assert empty['complete'] and not empty['entries']
    run('nft', 'add element inet campusguard live_cdn_ips { ' +
        ', '.join(f'10.0.{n//256}.{n%256} timeout 1m' for n in range(257))+' }')
    run('ucode', mirror, 'refresh', 'lo', fail=True)
    run('nft', 'delete table inet campusguard')
    run('ucode', mirror, 'refresh', 'lo', fail=True)
    assert get(path) == empty
    lease.unlink()
    print('CI-24 nft TTL seconds', ttls, 'non-extension, expiry, empty, overflow, read failure passed')



def line_tests():
    probe = auth/'lib/campusauth/test.uc'
    probe.write_text("import { allocate } from './lines.uc'; import { line_limit } from './mwan.uc'; "
                     "print(sprintf('%J',allocate(lines.items,prior,line_limit(),lines.bindings)));")
    state = base/'prior'
    items = base/'items'
    write(state, {'schema_version': 1, 'epoch': 0, 'lines': []})

    def apply(ids, fail=False, parent='wan@10', bindings=None):
        write(items, {'items': [{'line_id': n, 'role': 'wired', 'parent': parent} for n in ids], 'bindings': bindings})
        return run('ucode', '-F', 'lines='+str(items), '-F', 'prior='+str(state), probe, fail=fail)

    ids = [f'account-{i}' for i in range(24)]
    budget = Path('/tmp/campuswrt/budget.json')
    write(budget, {'schema_version': 1, 'boot_id': BOOT, 'limits': {'mwan_lines': 24}})
    before = json.loads(apply(ids))
    write(state, before)
    assert json.loads(apply(ids[::-1])) == before
    assert json.loads(apply(ids, parent='wan@11'))['epoch'] > before['epoch']
    apply(ids+['another'], True)
    apply(ids[1:]+['replacement'], True, bindings=before['lines'])
    apply(['dup', 'dup'], True)
    write(budget, {'schema_version': 1, 'boot_id': BOOT, 'limits': {'mwan_lines': 4}})
    apply(ids[:5], True)
    probe.write_text("""
import { allocate, line_weight } from './lines.uc';
let l={line_id:'account-0',role:'wired',parent:ARGV[0]};
allocate([l],prior,24,null);
l.same_parent=l.retained_parent;
let previous={line_id:l.line_id,device:l.dev,slot:'0',table_id:'1000',weight:'3'};
print(line_weight(previous,l),line_weight({...previous,weight:'1'},l),line_weight({...previous,weight:'101'},l));
""")
    for parent, weights in [('wan@10', '311'), ('wan@11', '111'), ('wan@pending', '111')]:
        assert run('ucode', '-F', 'prior='+str(state), probe, parent) == weights
    for lib in [auth/'lib/campusauth/mwan.uc', guard/'lib/campusguard/selectors.uc']:
        call = "import { witness } from '"+str(lib)+"'; print(witness(routes));"
        pool = ['192.0.2.253', '198.18.0.1', '198.51.100.253', '203.0.113.253',
                '198.19.255.253', '192.0.2.1', '198.51.100.1', '203.0.113.1']
        for n, address in enumerate(pool):
            data = json.dumps([{'dst': ip} for ip in pool[:n]])
            assert run('ucode', '-D', 'routes='+data, '-e', call) == address
        run('ucode', '-D', 'routes='+json.dumps([{'dst': ip} for ip in pool]), '-e', call, fail=True)
    print('AT-M-08 both eight-address pools and exhaustion')
    print('AT-M-14 weight 3:1 retained, changed and unknown parents reset')
    print('MWAN-11 persisted 24 slots, reorder, parent epoch, duplicate, 25th and budget gates passed')


def path_state(register=True):
    stamp = now()-50
    common = {'boot_id': BOOT, 'instance_id': instance, 'operation_id': op, 'owner_generation': 1,
                  'applied_generation': 1, 'topology_generation': 1, 'monotonic_ms': stamp, 'role': 'main'}
    p = {'slot': 3, 'table': 1003, 'ifindex': int(Path('/sys/class/net/wan1/ifindex').read_text()),
             'source': '192.0.2.1', 'gateway': '192.0.2.2', 'path_epoch': 1}
    w = dict(name='line3', line_id='line3', up=True, dev='wan1', route_ready=True, accept_new=True,
             table_id=p['table'], **p)
    stats = dict(schema_version=2, producer='campus-mwan', instance_start_ms=stamp-500, enabled=True,
                 validity={'links': True, 'topology': True}, wans=[w], seq=1, omitted=0, local_out=p,
                 published_ms=stamp, valid_for_ms=10000, degraded=False, **common)
    receipt = dict(schema_version=1, owner='campus-mwan', phase='applied', ready=True, accepted=True,
                   degraded=False, desired_generation=1, verified_ms=stamp, request_id=request,
                   effective_digest='d'*64, checks={k: True for k in
                   ('routes', 'rules', 'guard', 'schedule', 'maps', 'links', 'local_out')}, **common)
    if register:
        write(Path('/tmp/campuswrt/owner-lease.json'), {'schema_version': 1, 'boot_id': BOOT, 'phase': 'active',
              'operation_id': op, 'owner': 'mwan', 'owner_generation': 1, 'writer_instance_id': instance, 'slots': [w]})
    write(Path('/tmp/campus-mwan/receipt.json'), receipt)
    write(Path('/tmp/campus-mwan/mwan_stats.json'), stats)
    return stats, receipt


def witness_conflicts(sync):
    # The main table already covers 192.0.2.253. Force only the second
    # candidate off-path, first in local, then in a delegated table.
    probe = '198.18.0.1'
    stats = Path('/tmp/campus-mwan/mwan_stats.json')
    driver = guard/'lib/campusguard/witness-test.uc'
    driver.write_text("import { verify_mwan } from './selectors.uc'; verify_mwan(stats,1);")
    rule = ['pref', '850', 'to', probe + '/32', 'table', '2001']
    for table in ('local', '2001'):
        route = (['local', probe, 'dev', 'lo', 'table', 'local'] if table == 'local'
                 else [probe, 'dev', 'wan0', 'table', table])
        run('ip', 'route', 'add', *route)
        if table == '2001':
            run('ip', 'rule', 'add', *rule)
        try:
            wrong = json.loads(run('ip', '-j', 'route', 'get', probe, 'mark', '0x10000000'))
            assert wrong[0]['dev'] != 'wan1'
            path_state()
            run('ucode', '-F', 'stats='+str(stats), driver)
            run('busybox', 'ash', sync)
        finally:
            if table == '2001':
                run('ip', 'rule', 'del', *rule)
            run('ip', 'route', 'del', *route)
    print('AC10 local-only and delegated /32 conflicts, real verify_mwan and WireGuard lookup')


def wg_tests():
    for name, addr in [('wan0', '198.51.100.1'), ('wan1', '192.0.2.1'), ('wg_admin', '10.0.0.1')]:
        run('ip', 'link', 'add', name, 'type', 'dummy')
        run('ip', 'link', 'set', name, 'up')
        run('ip', 'addr', 'add', addr+'/24', 'dev', name)
    host = '8.8.8.8'
    run('ip', 'route', 'add', host, 'via', '198.51.100.2', 'dev', 'wan0', 'proto', '99')
    run('ip', 'route', 'add', 'default', 'via', '192.0.2.2', 'dev', 'wan1', 'table', '1003', 'proto', '242')
    run('ip', 'rule', 'add', 'pref', '1003', 'fwmark', '0x10000000/0xfc000000', 'table', '1003')
    run('ip', 'rule', 'add', 'pref', '900', 'lookup', 'main', 'suppress_prefixlength', '0')
    run('ip', 'rule', 'add', 'pref', '1150', 'iif', 'lo', 'table', '1003')
    scripts = base/'bin'
    scripts.mkdir()
    for name, body in {
            'uci': 'case "$3" in\n network.*) echo peer;; campusmwan.main.enabled) echo 1;; '
                   'wg_stun.main.route_device) echo wan0;; wg_stun.main.allow_mwan_local_out) echo "$ALLOW";; *) exit 1;; esac',
            'nslookup': 'echo \'"txt" text = "8.8.8.8:51820"\'',
            'wg': 'case "$1:$3" in show:persistent-keepalive) echo peer 25;; show:listen-port) echo 51821;; show:latest-handshakes) echo peer 0;; show:endpoints) echo peer '
                  '$(cat "$PEERFILE");; set:peer) echo "$6" > "$PEERFILE";; esac',
            'conntrack': 'echo "$@" >> "$PEERFILE.ct"',
            'logger': 'exit 0'}.items():
        (scripts/name).write_text('#!/bin/sh\n'+body+'\n')
        (scripts/name).chmod(0o755)
    # BusyBox's standalone shell can prefer internal nslookup over PATH.
    sync = auth/'usr/bin/wg-stun-sync'
    sync.write_text(sync.read_text().replace('nslookup -type=TXT', str(scripts/'nslookup')+' -type=TXT'))
    old_path = os.environ['PATH']
    os.environ.update(PATH=str(scripts)+':'+old_path, WG_STUN_ENABLED='1', WG_STUN_DOMAIN='example.test',
                      PEERFILE=str(base/'endpoint'), ALLOW='0')
    (base/'endpoint').write_text('9.9.9.9:53000')
    stats, receipt = path_state()
    statfile = Path('/tmp/campus-mwan/mwan_stats.json')
    receiptfile = Path('/tmp/campus-mwan/receipt.json')

    def call(fail=True):
        run('busybox', 'ash', auth/'usr/bin/wg-stun-sync', fail=fail)
        if fail:
            assert 'wan0' in run('ip', 'route', 'show', host)
            assert (base/'endpoint').read_text() == '9.9.9.9:53000'
            assert not (base/'endpoint.ct').exists()

    call()
    os.environ['ALLOW'] = '1'
    write(statfile, dict(stats, monotonic_ms=now()-12000, instance_start_ms=now()-13000))
    call()
    write(statfile, dict(stats, wans=[dict(stats['wans'][0], dev='wg_admin')]))
    call()
    write(statfile, dict(stats, wans=stats['wans']*2))
    call()
    write(statfile, stats)
    write(receiptfile, dict(receipt, verified_ms=now()-11000))
    call()
    write(receiptfile, receipt)
    bad = Path('/tmp/campusauth/wg-route.json.new')
    bad.mkdir()
    call()
    bad.rmdir()
    call(False)
    assert (base/'endpoint.ct').read_text().splitlines() == [
        '-D -p udp -d 9.9.9.9 --dport 53000 --sport 51821']
    assert 'wan1' in run('ip', 'route', 'show', host) and (base/'endpoint').read_text().strip() == host+':51820'
    witness_conflicts(sync)
    # Repair A, rotate to an already correct B, then prove A's original
    # protocol and path came back only after the new endpoint was read.
    (scripts/'nslookup').write_text("""#!/bin/sh
if [ "$3" = 1.1.1.1 ]; then echo 'text = "malformed"'; else echo 'text = "9.9.9.9:51821"'; fi
""")
    os.environ['WG_STUN_DNS'] = '1.1.1.1 1.0.0.1'
    run('ip', 'route', 'add', '198.18.0.1/32', 'dev', 'wan0')
    run('ip', 'route', 'add', '192.0.2.253/32', 'dev', 'wan0')
    run('busybox', 'ash', sync)
    assert json.loads(run('ip', '-N', '-j', 'route', 'show', host))[0]['protocol'] == '99'
    assert (base/'endpoint').read_text().strip() == '9.9.9.9:51821'
    before = (base/'endpoint.ct').read_bytes()
    run('busybox', 'ash', sync)
    assert before == (base/'endpoint.ct').read_bytes()
    for txt in ['text = "127.0.0.1:53"', 'text = "1.1.1.1:53"\ntext = "8.8.8.8:53"', 'z'*4097]:
        run('ucode', auth/'lib/campusauth/destination.uc', 'txt', data=txt, fail=True)
    run('ip', 'route', 'del', '198.18.0.1/32')
    run('ip', 'route', 'del', '192.0.2.253/32')
    # The real WireGuard driver must accept and report the endpoint before
    # the journal can retire A. No remote handshake is implied.
    (scripts/'wg').unlink()
    run('ip', 'link', 'del', 'wg_admin')
    run('ip', 'link', 'add', 'wg_admin', 'type', 'wireguard')
    run('ip', 'link', 'set', 'wg_admin', 'up')
    public = run('wg', 'pubkey', data=run('wg', 'genkey')).strip()
    run('wg', 'set', 'wg_admin', 'listen-port', '51821', 'peer', public, 'endpoint', '1.0.0.1:1234')
    uci = scripts/'uci'
    uci.write_text(uci.read_text().replace('echo peer', 'echo '+public))
    Path('/tmp/campusauth/wg-route.json').rename('/tmp/campusauth/previous-peer')
    path_state()
    for endpoint in ('8.8.8.8:51820', '9.9.9.9:51821', '9.9.9.9:51821'):
        (scripts/'nslookup').write_text("#!/bin/sh\necho 'text = \""+endpoint+"\"'\n")
        run('busybox', 'ash', sync)
        assert run('wg', 'show', 'wg_admin', 'endpoints').split()[1] == endpoint
        assert run('wg', 'show', 'wg_admin', 'listen-port').strip() == '51821'
        assert ('wan1' if endpoint.startswith('8.') else 'wan0') in run('ip', 'route', 'show', host)
    run('ip', 'link', 'del', 'wg_admin')
    print('IK2-03/06/12 real WireGuard A to B, idle repeat, unchanged listener and paired route recovery')
    os.environ['PATH'] = old_path
    run('ip', 'rule', 'del', 'pref', '900', 'lookup', 'main', 'suppress_prefixlength', '0')
    run('ip', 'rule', 'del', 'pref', '1150', 'iif', 'lo', 'table', '1003')
    run('ip', 'rule', 'del', 'pref', '1003', 'fwmark', '0x10000000/0xfc000000', 'table', '1003')
    run('ip', 'route', 'del', 'default', 'via', '192.0.2.2', 'dev', 'wan1', 'table', '1003', 'proto', '242')
    print('MWAN-13 busybox sync with real ip route, opt-in, stale pair, tunnel, ambiguity, rollback and scoped conntrack cleanup passed')




def install_route_owner(writer):
    # Run the real generator, including the jump and hook that owner_lease.uc reads back.
    script = (guard/'lib/campusguard/nft_rules.sh').read_text()
    fragment = script[script.index('# 1. Early PREROUTING'):script.index('# 2. NAT PREROUTING')]
    chains = run('sh', '-ec', '''
        eff_dual=1 writer=$1 lan_in_expr='"lo"' pc_ttl_thresh=64 ipv6_guard=0
        banned_ip_elems= banned_mac_elems= manual_pc_elems= manual_mb_elems=
        lan_net= lan_ip= dpi_split=0 dhcp_classify=0
    ''' + fragment, 'sh', writer)
    assert [line.strip() for line in chains.splitlines() if 'meta mark set' in line] == [
        'ct mark & 0xfc000000 == 0x10000000 meta mark set meta mark & 0x03ffffff | 0x10000000',
        'ct mark & 0xfc000000 == 0x20000000 meta mark set meta mark & 0x03ffffff | 0x20000000',
    ], chains
    rules = 'table inet campusguard {\n' + chains + '}\n'
    run('nft', '-c', '-f', '-', data=rules)
    run('nft', '-f', '-', data=rules)


def route_mark_tests():
    import socket

    # The local br-lan address is delivered over lo and passes the production 127/8 exclusion.
    # Seed unrelated low bits independently on the connection and the packet.
    cases = [
        # TTL, incoming CT, expected CT, expected packet
        (64, 0x10123456, 0x10123456, 0x11234567),
        (65, 0x20123456, 0x20123456, 0x21234567),
        (64, 0x30123456, 0x30123456, 0xa1234567),
        (64, 0x00123456, 0x20123456, 0x21234567),
        (65, 0x00123456, 0x10123456, 0x11234567),
    ]
    before, after = [], []
    for port, (_, old, ct, meta) in enumerate(cases, 42000):
        before.append(f'udp dport {port} ct mark set {old:#x} meta mark set 0xa1234567')
        after.append(f'udp dport {port} ct mark {ct:#x} meta mark {meta:#x} counter')
    rules = ('table inet mark_test {\nchain seed {\ntype filter hook prerouting priority -170;\n'
             + '\n'.join(before) + '\n}\nchain result {\ntype filter hook prerouting priority -150;\n'
             + '\n'.join(after) + '\n}\n}\n')
    run('nft', '-f', '-', data=rules)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for port, (ttl, *_) in enumerate(cases, 42000):
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                sock.sendto(b'route', ('10.20.30.1', port))
        raw = json.loads(run('nft', '-j', 'list', 'chain', 'inet', 'mark_test', 'result'))
        counts = [expr['counter']['packets'] for entry in raw['nftables'] if 'rule' in entry
                  for expr in entry['rule']['expr'] if 'counter' in expr]
        assert counts == [1] * len(cases), counts
    finally:
        run('nft', 'delete table inet mark_test')
        run('conntrack', '-D', '-p', 'udp', '--orig-dst', '10.20.30.1')
    print('route_owner: production nft check/install, owner confirmation and 5 UDP mark cases passed')


def owner_tests():
    import fcntl
    path = Path('/tmp/campuswrt/owner-lease.json')
    path.unlink(missing_ok=True)
    owner = guard/'lib/campusguard/owner_lease.uc'
    run('ip', 'link', 'add', 'br-lan', 'type', 'dummy')
    run('ip', 'link', 'set', 'br-lan', 'up')
    run('ip', 'addr', 'add', '10.20.30.1/24', 'dev', 'br-lan')
    for pref in (100, 101, 110, 111):
        run('ip', 'rule', 'add', 'pref', str(pref), 'fwmark', '0xfc000000/0xfc000000', 'table', '1000')
    run('ip', 'route', 'add', '203.0.113.0/24', 'dev', 'wan0', 'table', '1000', 'proto', '99')
    foreign = run('ip', '-j', 'route', 'show', 'table', '1000')
    rules = json.loads(run('ip', '-j', 'rule', 'show'))
    survival = 0

    def intact():
        nonlocal survival
        assert run('ip', '-j', 'route', 'show', 'table', '1000') == foreign
        live = json.loads(run('ip', '-j', 'rule', 'show'))
        assert all(row in live for row in rules)
        survival += 1

    def step(*args, fail=False):
        result = run('ucode', owner, *args, fail=fail)
        intact()
        return result

    def start(target, stop=None):
        _old, token = step('begin', target).split()
        for phase in ('preparing', 'fenced', 'quiesced', 'activating'):
            current = get(path)
            assert current['phase'] == phase and current['operation_id'] == token, current
            if stop == phase:
                return token
            if phase == 'activating':
                break
            step('advance', token, phase)
        if target == 'guard':
            os.environ['CG_ROUTE_TOKEN'] = token
            step('refresh', '1240', '1241', 'strict', 'wan0', '198.51.100.1', '198.51.100.2',
                 'wan1', '192.0.2.1', '192.0.2.2', 'br-lan')
            for table in ('1240', '1241'):
                defaults = json.loads(run('ip', '-j', '-N', 'route', 'show',
                                          'table', table, 'default'))
                assert any(r.get('type') == '6' and r.get('metric') == 9999
                           and r['protocol'] == '241' for r in defaults), defaults
                assert any(r.get('dev') in ('wan0', 'wan1') for r in defaults)
            writer = get(path)['writer_instance_id']
            assert get(path)['phase'] == 'activating'
            install_route_owner(writer)
            step('confirm-guard', token)
        else:
            # Model the separate MWAN service in the activating window. Use
            # real kernel routes, then supply its own matching readback pair.
            lease = get(path)
            prior, receipt = path_state(False)
            wans = []
            for slot in range(3, 11):
                t = str(1000+slot)
                run('ip', 'route', 'add', 'default', 'via', '192.0.2.2', 'dev', 'wan1', 'table', t, 'proto', '242')
                run('ip', 'rule', 'add', 'pref', t, 'fwmark', f'{(slot+1)<<26:#x}/0xfc000000', 'table', t)
                wans.append(dict(prior['wans'][0], line_id='line'+str(slot), name='wan'+str(slot),
                                 slot=slot, table_id=int(t), table=int(t)))
            stamp = now()-10
            receipt.update(owner_generation=lease['owner_generation'], monotonic_ms=stamp, verified_ms=stamp)
            prior.update(owner_generation=lease['owner_generation'], wans=wans, monotonic_ms=stamp, published_ms=stamp)
            write(Path('/tmp/campus-mwan/receipt.json'), receipt)
            write(Path('/tmp/campus-mwan/mwan_stats.json'), prior)
            step('advance', token, 'activating')
        current = get(path)
        assert current['owner'] == target and current['phase'] == 'active'
        for slot in range(3, 11):
            row = json.loads(run('ip', '-j', '-N', 'route', 'get', '198.18.0.1', 'mark', hex((slot+1)<<26)))[0]
            expected = 1000+slot if target == 'mwan' else (1240 if slot < 7 else 1241)
            assert int(row['table']) == expected, row
        return token

    start('guard')
    route_mark_tests()
    token = start('mwan', 'activating')
    # Exercise the CLI's actual compensation boundary with a failed locked
    # callback. A second descriptor must acquire both inner locks on abort.
    cli = (auth/'usr/bin/multidial-ctl').read_text()
    probe = base/'compensation.uc'
    probe.write_text(
        "import { open } from 'fs';\n"
        + cli[cli.index('function run_quiet'):cli.index('function run_required')]
        + cli[cli.index('const coordinator='):cli.index('function apply_multidial_inner')]
        + '''
let result=with_lock(function(release) {
    release();
    let failed=with_lock(function(done) {
        let dir=getenv('CAMPUSWRT_LOCK_DIR');
        for (let name in ['campuswrt-owner','multidial']) {
            let other=open(dir+'/'+name+'.lock','a',0600);
            if (other.lock('xn')) die('lock_missing');
            other.close();
        }
        die('fault_after_grant');
    });
    if (failed.error!='fault_after_grant') die('wrong_failure');
    return owner_abort(ARGV[0],failed);
},true);
if (result.ok!==false || result.code!='apply_failed') die('compensation_failed');
''')
    run('ucode', probe, token)
    current = get(path)
    assert current['owner'] == 'none' and current['phase'] == 'active'
    assert current['reason'] == 'apply_failed'
    assert 'cwrt_'+token not in run('nft', 'list', 'tables')
    intact()
    run('nft', 'delete', 'table', 'inet', 'campusguard')
    print('MWAN-02 with_lock callback failure and post-grant compensation passed')
    start('guard')
    for _ in range(10):
        start('mwan')
        start('guard')
    print('MWAN-02 10 complete bidirectional cycles, 8 overlapping marks per leg passed')
    with (base/'multidial.lock').open('a') as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        step('begin', 'mwan', fail=True)
        assert get(path)['phase'] == 'active'
    for phase in ('preparing', 'fenced', 'quiesced', 'activating'):
        token = start('mwan', phase)
        step('advance', '0'*32, phase, fail=True)
        step('recover', token, phase)
        assert get(path)['phase'] == 'repair_required'
        step('begin', 'guard', fail=True)
        assert 'policy drop' in run('nft', 'list', 'table', 'inet', 'cwrt_'+token)
        # Simulate an operator resetting the isolated fixture between cases.
        run('nft', 'delete', 'table', 'inet', 'cwrt_'+token)
        run('nft', 'delete', 'table', 'inet', 'campusguard')
        for row in json.loads(run('ip', '-j', '-N', 'rule', 'show')):
            if row['table'] in ('1240', '1241'):
                run('ip', 'rule', 'del', 'pref', str(row['priority']), 'table', row['table'])
        for row in json.loads(run('ip', '-j', '-N', 'route', 'show', 'table', 'all')):
            if row.get('protocol') == '241':
                if row.get('type') == '6':
                    assert row['dst'] == 'default' and row['metric'] == 9999
                    run('ip', 'route', 'del', 'blackhole', 'default', 'metric',
                        '9999', 'table', row['table'], 'proto', '241')
                else:
                    run('ip', 'route', 'del', row['dst'], 'dev', row['dev'],
                        'table', row['table'], 'proto', '241')
        path.unlink()
        Path('/tmp/campusguard/owned-routes.json').unlink(missing_ok=True)
        start('guard')
    run('conntrack', '-I', '-p', 'udp', '--orig-src', '192.0.2.1', '--orig-dst', '198.51.100.1',
        '--sport', '4567', '--dport', '5555', '--timeout', '30', '--mark', '0x10000000')
    token = start('mwan', 'fenced')
    step('advance', token, 'fenced', fail=True)
    assert get(path)['phase'] == 'repair_required' and get(path)['reason'] == 'old_flows'
    assert 'mark=268435456' in run('conntrack', '-L', '-o', 'extended')
    print('MWAN-02 4 interrupted phases, stale CT retained, lock contention passed, foreign checks',
          survival, '100%')




def admission_tests():
    stats, r = path_state()
    path = Path('/tmp/campuswrt/owner-lease.json')
    lease = get(path)
    lease.update(management_verified=True, ct_scope={'state': 'drained'}, offload_state='drained')
    write(path, lease)
    write(trust/'board.json', tuple_data)
    idx = int(Path('/sys/class/net/br-lan/ifindex').read_text())
    b = {'schema_version': 1, 'boot_id': BOOT, 'desired_generation': 1, 'owner_generation': 1,
             'topology_generation': 1, 'ifindex': idx, 'qos': True, 'operation_id': op, 'instance_id': 'e'*32,
             'roles': [{'role': 'single'}], 'offload_mode': 'selective_sw'}
    qfile = Path('/tmp/campus-qos/obligations.json')
    q = dict(b, instance_id='9'*32, scopes=[], client_sets=[], monotonic_ms=now()-50, expires_ms=now()+9000)
    for family in (4, 6):
        for direction in ('up', 'down'):
            q['scopes'].append({'family': family, 'direction': direction, 'ifindex': idx, 'path_epoch': 1,
                                    'rules_generation': 1, 'decision': 'satisfied', 'state': 'verified',
                                    'requires': ['accounting'], 'backend': 'cpu', 'excluded_clients': None})
    write(qfile, q)
    qreceipt = Path('/tmp/campus-qos/receipt.json')
    ureceipt = Path('/tmp/campusguard/uarf_status.json')
    write(qreceipt, dict(r, owner='campus-qos', instance_id=q['instance_id'], effective_digest='f'*64,
                         checks={'links': True, 'maps': True, 'qdisc': True, 'limits': True}))
    write(ureceipt, dict(r, owner='ua2f-rs', role='single', instance_id='8'*32,
                         checks={'queues': True, 'workers': True, 'links': True, 'ecn': True}))
    backend = Path('/tmp/campusguard/backend.json')
    live = dict(b, backend='flowtable_sw', path_epoch=1, ifindex=stats['local_out']['ifindex'],
                lan='br-lan', line_id='line3', policy_digest='f'*64, observed=True, hit_delta=12,
                monotonic_ms=now()-50, pending=False, per_packet=False, exceptions=False, draining=False,
                checks={k: True for k in ('firewall', 'nat', 'topology', 'exclusive', 'expiry',
                                         'withdrawal', 'terminal_only', 'accounting', 'enforcement')})
    write(backend, live)
    write(base/'budget', b)
    probe = guard/'lib/campusguard/test-admission.uc'
    probe.write_text("""
import { candidate, transition, reconcile } from './admission.uc';
import { record, publish } from './runtime.uc';
let q=record('/tmp/campus-qos/obligations.json',32768);
let input={...q,scopes:{}};
for (let s in q.scopes) input.scopes[s.family+'_'+s.direction]=s;
let c=candidate(b,input,true), t=transition(null,c,false,false);
if (ARGV[0]=='trace') {
    let states=[];
    for (let i=0;i<4;i++) {
        push(states,t.state);
        t=transition(t,c,i>0,false);
    }
    print(sprintf('%J',states));
} else {
    let path='/tmp/campusguard/admission.json';
    let a=reconcile({...b,expires_ms:q.expires_ms,monotonic_ms:q.monotonic_ms,scopes:q.scopes},b,input,true);
    publish(path,a,32768);
    print(a.state);
}
""")

    def decision(action='tick'):
        return run('ucode', '-F', 'b='+str(base/'budget'), probe, action)

    # Exercise each restrictive producer predicate independently, keeping
    # model-positive data separate from required CPU readback.
    if 'CAMPUSWRT_PRODUCERS' in os.environ:
        exports = Path(os.environ['CAMPUSWRT_PRODUCERS'])
        actual = [get(exports/f'{k}.json') for k in ('u', 'm', 'q')]
        assert actual[0]['owner_generation'] is None and actual[0]['topology_generation'] is None
        assert actual[1]['operation_id'] != op and actual[1]['request_id'] == request
        assert all(s['decision'] == 'pending' and s['state'] == 'prepared'
                   and 'media' in s['requires'] for s in actual[2]['scopes'])
        for file, value in zip([ureceipt, Path('/tmp/campus-mwan/receipt.json'), qfile], actual, strict=True):
            saved = file.read_bytes()
            file.write_bytes(release.encode(value))
            assert decision() == 'cpu_required'
            file.write_bytes(saved)
        print('AT-C-04 three native serializer negatives, 0 eligible')
    for file, fault in [(ureceipt, {'owner_generation': None, 'topology_generation': None}),
                        (Path('/tmp/campus-mwan/receipt.json'), {'operation_id': '1'*32})]:
        saved = get(file)
        write(file, dict(saved, **fault))
        assert decision() == 'cpu_required'
        write(file, saved)
    write(qfile, dict(q, scopes=[dict(s, state='prepared', decision='pending',
                                        requires=['accounting', 'media']) for s in q['scopes']]))
    assert decision() == 'cpu_required'
    write(qfile, q)
    strict = probe.with_name('cpu.uc')
    strict.write_text("""
import { admission } from './evidence.uc';
import { reconcile } from './admission.uc';
let cfg={...b,offload_mode:'strict',ecn_policy:'preserve',qos:false};
let cpu=admission(cfg,null,true);
print(sprintf('%J',reconcile(cpu,cfg,null,true)));
""")
    result = json.loads(run('ucode', '-F', 'b='+str(base/'budget'), strict))
    assert all(s['state'] == 'verified' and s['decision'] == 'cpu_required'
               and s['offload_state'] == 'cpu_required' for s in [result, *result['scopes']])
    assert len(result['scopes']) == 4 and not result['path']
    assert json.loads(decision('trace')) == ['eligible', 'requested', 'installed', 'observed']
    matrix = trust/'board-matrix.json'
    original = matrix.read_bytes()
    matrix.unlink()
    assert decision() == 'cpu_required'
    for fault in [{'expires_at': 0}, {'image_sha256': '1'*64}]:
        write(matrix, {'schema_version': 1, 'role': 'qualification', 'rows': [dict(row, **fault) for row in rows]})
        release.ed25519(key, matrix, matrix.with_suffix('.sig'), True)
        assert decision() == 'cpu_required'
    matrix.write_bytes(original)
    release.ed25519(key, matrix, matrix.with_suffix('.sig'), True)
    for file in [qreceipt, ureceipt, Path('/tmp/campus-mwan/receipt.json')]:
        value = get(file)
        file.unlink()
        assert decision() == 'cpu_required'
        write(file, dict(value, verified_ms=now()-11000))
        assert decision() == 'cpu_required'
        write(file, value)
    write(qfile, dict(q, scopes=[dict(x, decision='pending') for x in q['scopes']]))
    assert decision() == 'cpu_required'
    write(qfile, q)
    assert decision() == 'eligible'
    write(backend, dict(live, pending=True))
    assert decision() == 'withdrawing'
    assert decision() == 'uncertain'
    write(backend, dict(live, pending=True, withdrawn=True, remaining_flows=0, monotonic_ms=now()-5))
    time.sleep(.02)
    assert decision() == 'drained'
    assert decision() == 'cpu_required'
    run('nft', 'add table inet cg_gate; add set inet cg_gate allowed { type iface_index; flags timeout; size 1; }; '
        f'add element inet cg_gate allowed {{ {idx} timeout 1500ms }}')
    def allowed():
        return json.loads(run('nft', '-j', 'list', 'set', 'inet', 'cg_gate', 'allowed'))['nftables'][1]['set'].get('elem')
    assert allowed()[0]['elem']['val'] == 'br-lan'
    time.sleep(1.6)
    assert not allowed()
    print('CI-23 real ifindex timeout gate expired without renewal')
    print('CI-23 signed eligibility, simulated install/hit readbacks, missing/stale/pending refusal, '
          'real withdrawal decisions including uncertain and drained passed')


def clock_tests():
    # Override the clock before ucode imports its read-only fs bindings.
    clock_io = """
let io=require('fs'), read=io.readfile, ticks=0, records=0, waits=[];
io.readfile = function(path,limit) {
    if (path=='/proc/uptime') return times[ticks++];
    if (path=='/tmp/campusguard/backend.json') records++;
    return read(path,limit);
};
global.sleep = ms => push(waits,ms);
"""
    probe = guard/'lib/campusguard/test-clock.uc'
    probe.write_text(clock_io+"""
import { reconcile } from './admission.uc';
let result=reconcile({scopes:[]},null,null,false);
print(sprintf('%J',[result.state,records,ticks,waits]));
""")
    path = {'backend': 'flowtable_sw', 'policy_digest': 'f'*64, 'ifindex': 2, 'path_epoch': 1, 'line_id': 'line3'}
    write(Path('/tmp/campusguard/admission.json'),
          {'state': 'uncertain', 'path': path, 'owner_generation': 1, 'monotonic_ms': 90000})
    drained = dict(path, boot_id=BOOT, owner_generation=1, withdrawn=True, remaining_flows=0)

    def drain(lead, state, retry=False, second='100.01 '):
        write(Path('/tmp/campusguard/backend.json'), dict(drained, monotonic_ms=100000+lead))
        result = run('ucode', '-D', 'times='+json.dumps(['100.00 ', second]), probe)
        assert json.loads(result) == [state, 1, 2 if retry else 1, [15] if retry else []], (lead, result)

    for lead in range(1, 10):
        drain(lead, 'drained', True)
    drain(9, 'uncertain', True, '100.00 ')
    drain(1, 'uncertain', True, None)
    for lead in (10, 11, 1000, -10000):
        drain(lead, 'uncertain')
    for lead in (0, -9999):
        drain(lead, 'drained')
    print('CI-23 frozen drain record, single +1..9 ms retry, persistent lead, +10 ms and expiry gates passed')

    write(Path('/tmp/campusauth/attempt.json'), {'attempt_id': instance, 'outcome': 'confirmed', 'retry_after_s': 0})
    writer = clock_io+(auth/'lib/campusauth/receipt.uc').read_text()
    receipt = Path('/tmp/campusauth/receipt.json')
    for uptime, expected in [('2.01 ', 2010), ('2.1 ', 2100), ('12.60 ', 12600), ('12345.08 ', 12345080),
                             (None, None), ('2.011 ', None)]:
        receipt.unlink(missing_ok=True)
        run('ucode', '-D', 'times='+json.dumps([uptime]), '-e', writer, fail=expected is None)
        if expected is None:
            assert not receipt.exists()
        else:
            stamp = get(receipt)['monotonic_ms']
            assert isinstance(stamp, int) and stamp == expected, (uptime, stamp)
    fixed = base/'uptime'
    fixed.write_text('12.60 0.00\n')
    common = (auth/'lib/campusauth/common.sh').read_text()
    helper = common[common.index('ca_now_ms()'):common.index('ca_attempt_begin()')]
    assert run('busybox', 'ash', '-c', helper.replace('/proc/uptime', str(fixed))+'ca_now_ms').strip() == '12600'
    print('Auth exact uptime milliseconds and unreadable/malformed clock refusal passed')



def resource_tests():
    if not Path('/tmp/campuswrt/owner-lease.json').exists():
        write(Path('/tmp/campuswrt/owner-lease.json'), {'owner': 'none'})
    script = guard/'lib/campusguard/budget.sh'
    for tier, total, need in [(128, 98304, 36), (256, 229376, 72), (512, 458752, 144)]:
        for cpus in (1, 2, 4):
            for delta in (-1, 0, 1):
                run('busybox', 'ash', '-c', f'. {script}; mode=dual_split; pc_q_start=1; mb_q_start=3; '
                    f'cg_launch {total} {need*1024+delta} {cpus}',
                    fail=delta < 0 or cpus < (2 if tier == 128 else 4))
    run('sh', '-c', f'. {script}; mode=dual_split; pc_q_start=1; mb_q_start=2; cg_launch 229376 90000 4', fail=True)
    run('sh', '-c', f'. {script}; UARF_BIN=/bin/false; cg_capabilities', fail=True)
    if os.environ.get('UARF_BIN'):
        run('busybox', 'ash', '-c', f'. {script}; mode=dual_split; cg_capabilities && test "$cg_abi_v3" = 1')
        print('AT-C-01 native UARF capabilities verified')
    path = Path('/tmp/campuswrt/owner-lease.json')
    original = path.read_bytes()
    ct = base/'ct'
    ct.mkdir()
    (ct/'conntrack').write_text('#!/bin/sh\nhead -c "$SIZE" /dev/zero\n')
    (ct/'conntrack').chmod(0o755)
    for size in [262143, 262144, 262145]:
        run('env', 'PATH='+str(ct)+':'+os.environ['PATH'], 'SIZE='+str(size), 'ucode',
            guard/'lib/campusguard/owner_lease.uc', 'screen', 'guard', fail=size > 262144)
        assert path.read_bytes() == original
    watchdog_tests()
    publication_tests()
    print('AT-C-01/14 27 CPU/RAM cases, overlap, missing capability, CT cap ±1 and unchanged lease')


def watchdog_tests():
    import fcntl
    from concurrent.futures import ThreadPoolExecutor

    source = (auth/'lib/campusauth/watchdog_runner.sh').read_text()
    notify = source[source.index('notify_line()'):source.index('if [ "$ONCE"')]
    loop = source[source.index('# Save the next allowed recovery'):]
    events = base/'events'
    sink = base/'sink'
    sink.write_text("""#!/bin/sh
[ "$sample" != refused ] || exit 1
echo "$CA_LINE $1" >> "$events"
echo '{"ok":true}'
""")
    sink.chmod(0o755)
    control = base/'watch.sh'
    control.write_text("""iface=$1
export sample=$2 events=$3
on_outage=$4
notify_enabled=1
max_fail=3
probe_online() { [ "$sample" = ok ]; }
log_msg() { :; }
uci() { echo 0; }
""" + notify.replace(str(auth/'lib/campusauth/notify.sh'), str(sink))
        + loop.replace('sleep "$interval"', 'exit 0'))

    def probe(sample, line='wan', opening='1'):
        run('busybox', 'ash', control, line, sample, events, opening)

    for misses in [1, 2, 3, 6]:
        events.write_text('')
        for sample in ['miss']*misses + ['ok', 'ok']:
            probe(sample)
        expected = ['wan outage', 'wan recover'] if misses >= 3 else []
        assert events.read_text().splitlines() == expected
    events.write_text('')
    with Path('/tmp/campusauth/recovery.lock').open('a') as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with ThreadPoolExecutor(max_workers=2) as pool:
            for _ in range(3):
                list(pool.map(lambda line: probe('miss', line), ('wan', 'wan2')))
        probe('ok', 'wan2')
        assert not events.read_bytes()
    probe('miss')
    probe('ok')
    assert events.read_text().splitlines() == ['wan outage', 'wan recover']
    for _ in range(3):
        probe('refused', 'wan2')
    probe('ok', 'wan2')
    for sample in ['miss']*3 + ['ok']:
        probe(sample, 'wan3', '0')
    assert events.read_text().splitlines() == ['wan outage', 'wan recover', 'wan3 recover']
    print('AC14 real recovery lock, two lines, restart, refused send and recovery-only subscription')


def publication_tests():
    directory = Path('/tmp/campusguard')
    gate = 'inet campusguard cg_admitted'
    run('nft', f'add table inet campusguard; add set {gate} '
        '{ type iface_index . iface_index . mark; flags timeout; size 1; }')
    script = guard/'lib/campusguard/publish-test.uc'
    script.write_text("""
import { publish } from './evidence.uc';
import { publish_admission } from './admission.uc';
if (ARGV[1]=='receipt') publish(ARGV[0],{expires_ms:999999},4096);
else publish_admission({expires_ms:999999,requested:true,instance_id:'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'});
""")
    for resource in ['blocks', 'inodes']:
        run('mount', '-t', 'tmpfs', '-o', 'size=2m,nr_inodes=64', 'tmpfs', directory)
        try:
            for kind in ['receipt', 'admission']:
                path = directory/(kind+'.json')
                write(path, {'expires_ms': 1})
                fill = directory/'fill'
                fill.mkdir()
                if resource == 'blocks':
                    (fill/'data').write_bytes(bytes(1900*1024))
                else:
                    for i in range(55):
                        (fill/str(i)).touch()
                if kind == 'admission':
                    run('nft', f'add element {gate} {{ "lo" . "lo" . 0x04000000 timeout 30s }}')
                    assert 'elements =' in run('nft', f'list set {gate}')
                before = set(directory.iterdir())
                run('ucode', script, path, kind, fail=True)
                assert get(path) == {'expires_ms': 1} and set(directory.iterdir()) == before
                assert 'elements =' not in run('nft', f'list set {gate}')
                shutil.rmtree(fill)
                run('ucode', script, path, kind)
                assert get(path)['expires_ms'] == 999999
        finally:
            run('umount', directory)
    run('nft', f'delete set {gate}')
    print('AC09 tmpfs block/inode pressure, expired proofs unchanged, gate removed and writers recovered')


def uci_fixture():
    config = base/'config'
    config.mkdir(exist_ok=True)
    save = base/'uci'
    save.mkdir(exist_ok=True)
    return config, f"cursor('{config}','{save}')"


def preimage_tests():
    config, cursor = uci_fixture()
    helper = guard/'lib/campusguard/preimage.uc'
    helper.write_text(helper.read_text().replace('cursor()', cursor).replace('/etc/campusguard', str(base/'persist')))
    net = config/'network'
    dns = config/'dhcp'
    net.write_text("config interface wan\n option proto dhcp\n option vendorid 'original'\n list reqopts '1'\n list reqopts '3'\n"
                   "config interface wan2\n option proto dhcp\n option hostname 'owner'\n")
    dns.write_text("config dnsmasq first\n option filter_aaaa '0'\n option confdir '/custom'\n"
                   " option use_stale_cache '900'\n option min_cache_ttl '3600'\n list server 'a'\n list server 'b'\n")
    def export(package):
        return run('uci', '-c', config, '-P', base/'uci', '-q', 'show', package).splitlines()
    before = sorted(export('dhcp'))
    for _ in range(2):
        run('ucode', helper, 'dns', 'apply', '1', '1', 'doh', '1')
        run('ucode', helper, 'dns', 'accept')
    assert "dhcp.first.min_cache_ttl='60'" in export('dhcp')
    run('ucode', helper, 'dns', 'apply', '1', '0', 'campus_dhcp', '0')
    run('ucode', helper, 'dns', 'rollback')
    run('ucode', helper, 'dns', 'restore')
    run('ucode', helper, 'dns', 'restore')
    assert sorted(export('dhcp')) == before
    # Legacy export with known, non-empty originals. Replay both sides
    # of restoring an interrupted conversion into the new per-WAN format.
    with net.open('a') as stream:
        stream.write("config interface prior\n option proto dhcp\n option sendclientid hardware\n option vendorid 'MSFT 5.0'\n")
    legacy = base/'persist/dhcp_orig_prior.env'
    legacy.write_text("hostname=original\nvendorid=vendor\nreqopts=1\ndefaultreqopts=1\nclasslessroute=1\nsendclientid=0\n")
    legacy.chmod(0o600)
    run('ucode', helper, 'dhcp', 'apply', 'prior', 'lab', 'MSFT 5.0', '1 3')
    run('ucode', helper, 'dhcp', 'restore', 'prior')
    run('ucode', helper, 'dhcp', 'restore', 'prior')
    assert "network.prior.hostname='original'" in export('network') and not legacy.exists()
    before = sorted(export('network'))
    for name in ['wan', 'wan2']:
        run('ucode', helper, 'dhcp', 'apply', name, 'lab', 'MSFT 5.0', '1 3')
    data = get(base/'persist/dhcp.json')
    data['rows']['wan']['next'] = data['rows']['wan']['last']
    write(base/'persist/dhcp.json', data)
    run('ucode', helper, 'dhcp', 'restore', 'wan2')
    run('ucode', helper, 'dhcp', 'restore', 'wan')
    assert sorted(export('network')) == before
    run('ucode', helper, 'dns', 'apply', '1', '1', 'doh', '1')
    dns.write_text(dns.read_text().replace("min_cache_ttl '60'", "min_cache_ttl '123'"))
    run('ucode', helper, 'dns', 'restore', fail=True)
    assert "dhcp.first.min_cache_ttl='123'" in export('dhcp') and "dhcp.first.confdir='/custom'" in export('dhcp')
    # Local UDP servers exercise the production ucode resolver, including
    # wrong answers, a bound silent endpoint and downstream readback.
    import socket
    import threading
    dns_probe = guard/'lib/campusguard/dns_probe.uc'
    sockets = []
    for port in [5053, 5054, 53]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('127.0.0.1', port))
        s.settimeout(2)
        sockets.append(s)
    def reply(sock):
        data, addr = sock.recvfrom(4096)
        end = data.index(b'\0', 12)+5
        sock.sendto(data[:2]+bytes.fromhex('81800001000100000000')+data[12:end]+
                    bytes.fromhex('c00c000100010000000a0004c000020a'), addr)
    try:
        threads = [threading.Thread(target=reply, args=(s,)) for s in sockets]
        for thread in threads:
            thread.start()
        run('ucode', dns_probe, 'probe.test', '192.0.2.10', '2')
        for thread in threads:
            thread.join()
        wrong = threading.Thread(target=reply, args=(sockets[2],))
        wrong.start()
        run('ucode', dns_probe, 'probe.test', '192.0.2.11', '0', fail=True)
        wrong.join()
        start = time.monotonic()
        run('ucode', dns_probe, 'probe.test', '192.0.2.10', '1', fail=True)
        assert time.monotonic()-start < 3
    finally:
        for s in sockets:
            s.close()
    sock = base/'ubus.sock'
    daemon = subprocess.Popen(['ubusd', '-s', sock])
    try:
        for _ in range(50):
            if sock.exists():
                break
            time.sleep(.02)
        run('ubus', '-s', sock, 'list')
        run('ucode', '-e', "import { connect } from 'ubus'; if (!connect(ARGV[0])) exit(1);", sock)
    finally:
        daemon.terminate()
        daemon.wait(timeout=5)
    print('PB2-01/07 IK2-01 FG2-07 real UCI list, presence, edited TTL, crash replay, two WANs, ubusd')


def account_tests():
    """Only the disposable account store may contain credentials."""
    acct = auth/'lib/campusauth/account.uc'
    store = base/'local'
    acct.write_text(acct.read_text().replace('/etc/campusauth/local', str(store)))
    script = auth/'lib/campusauth/account-test.uc'
    script.write_text("""
import { stage, activate, inverse, release_account } from './account.uc';
let o={plan_id:'p',request_id:'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',principal:'user',operation_id:'op',
    expires:99,intent:{auth:'weblogin',account:true}};
let a={account:'weblogin',plan_id:'p',request_id:o.request_id,action:'replace',username:'fixture',password:'CWRT_CANARY'};
stage(a,o,'user',1);
if (ARGV[0]==='expire') activate(o,99);
if (ARGV[0]==='supersede') stage({...a,password:'newer'},null,'user',2);
activate(o,2);
if (ARGV[0]==='external') stage({...a,password:'external'},null,'user',3);
inverse(o);
release_account(o.operation_id);
""")
    live = store/'weblogin.json'
    for old in [None, {'version': 'cleared', 'username': '', 'password': ''}, {'version': 'versioned', 'username': 'before', 'password': 'old'}]:
        if old:
            write(live, old)
        run('ucode', script, 'expire', fail=True)
        run('ucode', script, 'restore')
        assert (get(live) if live.exists() else None) == old
    run('ucode', script, 'supersede', fail=True)
    assert get(live)['password'] == 'newer'
    run('ucode', script, 'external', fail=True)
    assert get(live)['password'] == 'external'
    assert (store/'.undo').exists()
    (store/'.undo').unlink()  # Isolate the deliberate external edit above.


@contextmanager
def planner_environment(config):
    from unittest.mock import patch

    tools = base/'planner'
    tools.mkdir()
    # Keep both real planner calls, the launch budget and the CT screen.
    # Redirect only the OpenWrt CLI configuration and optional producer.
    uci = tools/'uci'
    uci.write_text(f'#!/bin/sh\nexec {shutil.which("uci")} -c {config} -t {base}/uci "$@"\n')
    uci.chmod(0o755)
    env = {'PATH': str(tools) + ':' + os.environ['PATH']}
    if not os.environ.get('UARF_BIN'):
        flags = ('-q -n --session-limit --shard-cap --rcvbuf-bytes --reserve-kib --role '
                 '--generation --operation-id --status-file --stats-file --maxlen '
                 '--preserve-mark-mask --ecn-policy --peer-queue-start --peer-queues')
        caps = {'schema_version': 1, 'producer': 'ua2f-rs', 'budget_version': 1, 'receipt_version': 1,
                    'stats_version': 2, 'flags': flags.split(), 'ebpf': True, 'ebpf_abi': 3}
        binary = tools/'capabilities'
        binary.write_text(f"#!/bin/sh\n[ \"$1\" = --print-capabilities ] || exit 1\necho '{json.dumps(caps)}'\n")
        binary.chmod(0o755)
        env['UARF_BIN'] = str(binary)
    with patch.dict(os.environ, env):
        yield


def wizard_stale_tests(core, config, private):
    probe = base/'stale.uc'
    account = auth/'lib/campusauth/account.uc'
    probe.write_text(f"import {{ stage }} from '{account}';\n" + core + """
let intent={mode:'dual_split',auth:'none',protected:false,protocol:3,account:false};
let request_id='cccccccccccccccccccccccccccccccc';
if (ARGV[0]=='preview') {
    if (ARGV[1]=='staged') { intent.auth='weblogin'; intent.account=true; }
    if (ARGV[1]!='change') mutate(make_delta(intent),false);
    let p=run('preview_v2',{intent,base_generation:0},'operator');
    check(!!length(p.changes)===(ARGV[1]=='change'),'wrong_delta');
    if (intent.account) stage({plan_id:p.plan_id,request_id,account:'weblogin',action:'replace',
        username:'user',password:'CWRT_CANARY'},load(dir+'plan.json'),'operator',now());
    print(sprintf('%J',p));
} else {
    let p=load(dir+'plan.json');
    try { run('apply_v2',{plan_id:p.plan_id,request_id},'operator'); }
    catch(e) { check(trim(e.message)==='stale_topology',e.message); exit(0); }
    die('unexpected_apply');
}
""")
    saved = {config/p: (config/p).read_bytes() for p in ('network', 'campusguard', 'campusauth')}
    runtime = Path('/tmp/campuswrt')
    (runtime/'operation.json').unlink(missing_ok=True)
    for variant in ('change', 'unchanged', 'staged'):
        for key, value in [('network.wan_mb.device', 'changed'),
                           ('network.wan2.device', 'changed'),
                           ('campusguard.main.doh_primary_url', 'https://example.test/new'),
                           ('campusguard.main.doh_secondary_url', 'https://example.test/second')]:
            for path, data in saved.items():
                path.write_bytes(data)
            for item in ['campusguard.dual.wan_pc_iface=wan2', 'campusguard.main.doh_preset=custom',
                         'campusguard.main.doh_primary_url=https://example.test/CWRT_CANARY']:
                run('uci', 'set', item)
            run('uci', 'commit', 'campusguard')
            public = run('ucode', probe, 'preview', variant)
            plan = (runtime/'plan.json').read_text()
            assert 'CWRT_CANARY' not in public+plan and 'https://' not in public+plan
            run('uci', 'set', key+'='+value)
            run('uci', 'commit', key.split('.')[0])
            before = {p: p.read_bytes() for p in saved}
            run('ucode', probe, 'apply')
            assert all(p.read_bytes() == data for p, data in before.items())
            assert not (private/'pending.json').exists() and not (runtime/'operation.json').exists()
            assert (runtime/'account.json').exists() == (variant == 'staged')
    for path, data in saved.items():
        path.write_bytes(data)
    (runtime/'account.json').unlink()
    (runtime/'plan.json').unlink()
    print('AC04 real planner and UCI, 12 stale refusals for both WANs and DNS, empty delta and staged-only')


def wizard_finish_tests(core, config, private):
    # Terminate a real coordinator process on each side of every commit
    # boundary. Re-enter with a fresh ucode process and the same files.
    runtime = Path('/tmp/campuswrt')
    store = base/'local'
    account = auth/'lib/campusauth/account.uc'
    state, pending = runtime/'operation.json', private/'pending.json'
    probe = base/'finish.uc'
    body = f"import {{ stage }} from '{account}';\n" + core + """
if (ARGV[0]=='recover') {
    if (fs.stat(backup)) compensate(load(backup).operation_id);
    exit(0);
}
let intent={mode:'single_pc',auth:'weblogin',protected:false,protocol:3,account:true};
let p=run('preview_v2',{intent,base_generation:0},'operator'), request_id=nonce();
stage({plan_id:p.plan_id,request_id,account:'weblogin',action:'replace',
    username:'user',password:'CWRT_CANARY'},load(dir+'plan.json'),'operator',now());
let accepted=run('apply_v2',{plan_id:p.plan_id,request_id},'operator');
let o=load(state);
activate(o,now());
mutate(load(backup).changes,false);
check(account_owned(o) && projection().sum===o.post,'candidate');
o.phase='applied'; o.code='verified'; o.applied_generation=o.desired_generation;
finish(o);
"""
    boundaries = ['save(backup,{operation_id:o.operation_id,operation:o},8192);',
                  'save(state,o);', 'outcome(o);', 'release_account(o.operation_id);',
                  "check(fs.unlink(backup),'pending_cleanup_failed');"]
    start, end = body.index('function finish('), body.index('function all_ok(')
    finish = body[start:end]
    stop = "\nsystem(['kill','-9',''+proc('self').pid]);\n"
    saved = {config/p: (config/p).read_bytes() for p in ('campusguard', 'campusauth')}
    for index, boundary in enumerate(boundaries):
        assert finish.count(boundary) == 1
        for after in (False, True):
            for path, data in saved.items():
                path.write_bytes(data)
            write(store/'weblogin.json', {'version': 'prior', 'username': 'prior', 'password': 'prior'})
            state.unlink(missing_ok=True)
            instrumented = finish.replace(boundary, boundary+stop if after else stop+boundary)
            probe.write_text(body[:start]+instrumented+body[end:])
            child = subprocess.run(['ucode', probe, 'commit'], timeout=15, check=False)
            assert child.returncode == -9, (boundary, after, child.returncode)
            oid = get(state)['operation_id']
            probe.write_text(body)
            run('ucode', probe, 'recover')
            run('ucode', probe, 'recover')
            committed = index > 0 or after
            phase = 'applied' if committed else 'rolled_back'
            events = [r for r in get(runtime/'outcomes.json') if r['id'] == oid]
            assert get(state)['phase'] == phase and [e['phase'] for e in events] == [phase]
            assert get(store/'weblogin.json')['password'] == ('CWRT_CANARY' if committed else 'prior')
            assert not pending.exists() and not (store/'.undo').exists()
    for path, data in saved.items():
        path.write_bytes(data)
    state.unlink()
    print('AC05 ten SIGKILL boundaries, predecessor or committed account, single outcome, replay twice')


def wizard_tests():
    config, cursor = uci_fixture()
    for root, package in ((guard, 'campusguard'), (auth, 'campusauth')):
        shutil.copyfile(root/'etc/config'/package, config/package)
    with (config/'network').open('a') as net:
        net.write("config interface lan\n option device 'br-lan'\n")
        net.write("config interface wan_mb\n option device 'wan1'\n")
    account_tests()
    ops = ROOT/'Packages/campusguard/luci-app-campusguard/root/usr/share/rpcd/ucode/luci.campusguard.ops'
    code = ops.read_text().split("if (ARGV?.[0]=='worker'")[0].replace('cursor()', cursor)
    code = code.replace('/lib/campusguard/', str(guard/'lib/campusguard')+'/').replace('/lib/campusauth/', str(auth/'lib/campusauth')+'/')
    driver = code + """
let self=proc('self'), o={boot_id:boot,operation_id:'id',worker_pid:self.pid,start_ticks:self.ticks,phase:'applied'};
check(alive(o) && !alive({...o,start_ticks:'wrong'}) && !alive({boot_id:boot,claim_by:now()}));
check(remaining({deadline:now()})===0);
outcome(o); outcome(o);
check(length(load(dir+'outcomes.json'))===1);
make_delta({mode:'single_pc',auth:ARGV[0],protocol:3,protected:false,account:false});
print(projection().sum);
"""
    probe = base/'ops.uc'
    probe.write_text(driver)
    for name in ('none', 'mentohust', 'minieap', 'drcom', 'atclient', 'weblogin', 'esurfing', 'netkeeper'):
        run('ucode', probe, name, fail=name in ('mentohust', 'minieap', 'netkeeper'))
    before = run('ucode', probe, 'none')
    run('uci', '-c', config, '-t', base/'uci', 'set', 'campusguard.dual.mb_table=2345')
    run('uci', '-c', config, '-t', base/'uci', 'commit', 'campusguard')
    assert run('ucode', probe, 'none') != before
    assert 'CWRT_CANARY' not in Path('/tmp/campuswrt/outcomes.json').read_text()

    # Run the coordinator under real ubusd and libuci. Replace only the
    # procd/netifd services and transport paths in the disposable copy.
    (config/'firewall').write_text("config zone wan\n option name wan\n list network wan\n")
    run('uci', '-c', config, '-t', base/'uci', 'set', 'campusguard.main.enabled=0')
    run('uci', '-c', config, '-t', base/'uci', 'commit', 'campusguard')
    Path('/tmp/campuswrt/owner-lease.json').unlink(missing_ok=True)
    sock = base/'ops.sock'
    services = base/'services.uc'
    services.write_text("""
import { connect } from 'ubus';
import * as loop from 'uloop';
loop.init();
let bus=connect(ARGV[0]);
let services=bus.publish('service',{list:{args:{name:''},call:req=>({campusguard:{instances:{}},campusauth:{instances:{}}})}});
let link=bus.publish('network.interface.wan',{status:{call:req=>({up:true,l3_device:'lo'})}});
if (!services || !link) exit(1);
loop.run();
""")
    daemon = subprocess.Popen(['ubusd', '-s', sock])
    hooks = base/'hooks'
    hooks.mkdir()
    for name in ['campusguard', 'campusauth']:
        (hooks/name).write_text('#!/bin/sh\nexit 0\n')
        (hooks/name).chmod(0o755)
    monitor = None
    try:
        for _ in range(50):
            if sock.exists():
                break
            time.sleep(.02)
        monitor = subprocess.Popen(['ucode', services, sock])
        for _ in range(50):
            if 'network.interface.wan' in run('ubus', '-s', sock, 'list'):
                break
            time.sleep(.02)
        assert monitor.poll() is None
        private = base/'ops-private'
        private.mkdir(mode=0o700)
        core = code.replace('connect()', f"connect('{sock}')")
        core = core.replace('/etc/campusguard', str(private)).replace('/etc/init.d/', str(hooks)+'/')
        with planner_environment(config):
            wizard_stale_tests(core, config, private)
            wizard_finish_tests(core, config, private)
            wizard_recovery_tests(core, config, private, hooks, probe)
    finally:
        for child in (monitor, daemon):
            if child is not None:
                child.terminate()
                child.wait(timeout=5)
    print('AT-C-02/03/05/06/07/08 account predecessors, supersession, lost PID, terminal dedup, auth matrix, mb_table')


def wizard_recovery_tests(core, config, private, hooks, probe):
    probe.write_text(core+"""
let intent={mode:'single_mb',auth:'none',protected:true,protocol:3,account:false};
let old=load(state), request_id=nonce(), id;
if (ARGV[0]==='legacy') {
    delete intent.protocol;
    run('preview_v2',{intent,base_generation:0},'operator');
    exit(0);
}
if (ARGV[0]==='prepare') {
    let p=run('preview_v2',{intent,base_generation:old?.desired_generation ?? 0},'operator');
    let a=run('apply_v2',{plan_id:p.plan_id,request_id},'operator');
    let o=load(state);
    mutate(load(backup).changes,false);
    check(projection().sum===o.post,'post_mismatch');
    o.claim_by=0;
    save(state,o);
} else if (ARGV[0]==='late') work(old.operation_id,old.worker_nonce);
else if (ARGV[0]==='recover') supervise(old.operation_id,old.worker_nonce);
""")
    run('ucode', probe, 'legacy', fail=True)
    assert not (private/'pending.json').exists()
    run('ucode', probe, 'prepare')
    pending = private/'pending.json'
    assert pending.exists() and 'CWRT_CANARY' not in pending.read_text()
    run('ucode', probe, 'late')
    assert pending.exists()
    run('ucode', probe, 'recover')
    result = get(Path('/tmp/campuswrt/operation.json'))
    assert result['phase'] == 'rolled_back' and not pending.exists(), result['phase']
    assert run('uci', '-c', config, '-t', base/'uci', 'get', 'campusguard.main.enabled').strip() == '0'
    run('ucode', probe, 'prepare')
    (hooks/'campusguard').write_text('#!/bin/sh\nexit 1\n')
    run('ucode', probe, 'recover')
    assert get(Path('/tmp/campuswrt/operation.json'))['phase'] == 'repair_required' and pending.exists()
    print('AT-C-02/06 real inverse commit, disabled service proof, late claim refused, failed reload retained')


def stats_tests():
    # WSL lacks nf_flow_table. Exercise production predicates with real
    # forwarded datagrams here and run --flowtable on a capable guest.
    print(run('unshare', '-mn', 'sh', '-ec',
              'mount -t sysfs sysfs /sys; exec python3 -u "$1"', 'sh',
              ROOT/'Scripts/probe/managed_flow.py'), end='')
    luci = ROOT/'Packages/campusguard/luci-app-campusguard'
    script = (luci/'root/usr/share/rpcd/ucode/luci.campusguard.stats').read_text()
    parser = base/'stats.uc'
    parser.write_text(script.split('function empty_uarf')[0].replace(
        '/lib/campusguard/', str(guard/'lib/campusguard')+'/').replace('popen(nft_cmd)', "popen('cat '+ARGV[0])") +
        "\nprint(sprintf('%J',read_nft_stats(false)));\n")
    fixture = base/'rules.json'
    templates = (guard/'lib/campusguard/nft_rules.sh').read_text().count('flow add @cg_ft comment')
    assert templates == 12
    def rule(tag, chain, action):
        return {'rule': {'family': 'inet', 'table': 'campusguard', 'chain': chain, 'comment': tag,
                         'expr': [{'counter': {'packets': 1, 'bytes': 40}}, action]}}
    for spelling in ['flow', 'flow_offload']:
        action = {spelling: {'op': 'add', 'flowtable': '@cg_ft'}}
        rules = [{'table': {'name': 'campusguard'}}] + [rule('cg_terminal', 'forward_offload', action)]*templates
        rules += [rule(None, 'forward_offload', action), rule('cg_terminal', 'other', action),
                  rule('cg_terminal', 'forward_offload', {spelling: {}}),
                  rule('cg_ban', 'forward_guard', {'drop': None}), rule('cg_ban', 'prerouting_classify', {'drop': None}),
                  rule('cg_icmp6', 'forward_guard', {'drop': None}), rule('cg_icmp', 'forward_guard', {'drop': None})]
        write(fixture, {'nftables': rules})
        result = json.loads(run('ucode', parser, fixture))
        c = result['counters']
        assert result['loaded'] and c['cg_flow_offload'] == {'p': 13, 'b': 520}
        assert c['cg_ban']['p'] == c['cg_icmp']['p'] == 2
    # A drop in prerouting must not also count at the later verdict.
    import socket
    import struct
    run('ip', 'link', 'add', 'cg_src', 'type', 'veth', 'peer', 'name', 'cg_rx')
    for dev in ['cg_src', 'cg_rx']:
        run('ip', 'link', 'set', dev, 'up')
    mac = bytes.fromhex(Path('/sys/class/net/cg_rx/address').read_text().strip().replace(':', ''))
    rule_file = """table inet campusguard {
chain prerouting_classify {
type filter hook prerouting priority -150; policy accept;
iifname "cg_rx" ip saddr 192.0.2.99 counter drop comment "cg_ban"
}
chain forward_guard {
type filter hook prerouting priority -140; policy accept;
iifname "cg_rx" ip saddr 192.0.2.0/24 counter drop comment "cg_ban"
}
}
"""
    run('nft', '-f', '-', data=rule_file)
    try:
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
            sock.bind(('cg_src', 0))
            for host in (99, 100):
                ip = bytes.fromhex('4500001c0000000040110000c00002')+bytes([host])+socket.inet_aton('192.0.2.1')
                total = sum(struct.unpack('!10H', ip))
                total = (total & 65535) + (total >> 16)
                ip = ip[:10]+struct.pack('!H', (~total) & 65535)+ip[12:]
                sock.send(mac + bytes.fromhex('0200000000010800') + ip + struct.pack('!HHHH', 1042, 1043, 8, 0))
        time.sleep(.05)
        raw = run('nft', '-j', 'list', 'table', 'inet', 'campusguard')
        fixture.write_text(raw)
        c = json.loads(run('ucode', parser, fixture))['counters']
        assert c['cg_ban']['p'] == 2, c['cg_ban']
        assert [ex['counter']['packets'] for item in json.loads(raw)['nftables'] if 'rule' in item
                for ex in item['rule']['expr'] if 'counter' in ex] == [1, 1]
    finally:
        run('nft', 'delete', 'table', 'inet', 'campusguard')
        run('ip', 'link', 'del', 'cg_src')
    fixture.write_text('broken')
    assert not json.loads(run('ucode', parser, fixture))['loaded']
    view = luci/'htdocs/luci-static/resources/view/campusguard'
    helper = (view/'clients.js').read_text().split('function routeConflicts')[1].split('function warnRoutes')[0]
    run('node', '-e', 'function routeConflicts'+helper+"""
const p={ip:'10.0.0.2',route:'pc'}, m={...p,route:'mobile'};
for (let rows of [[p,m],[m,p]]) if(routeConflicts(rows,'dual_split').length!==1) process.exit(1);
if(routeConflicts([m,p],'single_pc').length || routeConflicts([p,p,{...m,enabled:'0'}],'dual_split').length) process.exit(1);
""")
    wizard = (view/'diag.js').read_text()
    ui = wizard[wizard.index('async function callWizard'):wizard.index('function stepPill')]
    run('node', '-e', ui+"""
let calls=0, capabilities=async()=>({protocol:2}), preview=()=>{calls++};
(async()=>{
  for (const caps of [{protocol:2},{protocol:3,protected:true,staging:true,methods:['preview_v2']}]) {
    capabilities=async()=>caps;
    if((await callWizard()).code!=='upgrade_required'||calls!==0)process.exit(1);
  }
})();
""")
    print('AT-C-13/15 12 x 2 actions, legacy, malformed, ban+ICMP, static precedence, N/N-1 refusal')


def release_boundary_tests():
    bundle = base/'bundle'
    check = guard/'usr/bin/campuswrt-upgrade-check'
    manifest, sig = bundle/'release.json', bundle/'release.sig'
    shutil.rmtree(stage/'verified')
    original = get(manifest)
    def test(doc, fail):
        write(manifest, doc)
        release.ed25519(key, manifest, sig, True)
        run('python3', ROOT/'Scripts/release.py', 'preflight', bundle, trust, fail=fail)
        run('ucode', check, bundle, stage, fail=fail)
        if not fail:
            shutil.rmtree(stage/'verified')
        assert not list(stage.iterdir())
    for change in [{'catalog_sha256': '0'*64}, {'deps_lock_sha256': 'c'*64},
                   {'issued_at': int(time.time())+3600}, {'tests': [{'result': 'passed', 'sha256': 'a'*64}]}]:
        test({**original, **change}, True)
    for name, value in [('lab.manifest', 'kernel - 6.18\nkernel - 6.18\n'),
                        ('sha256sums.txt', 'unrelated\n'), ('tests.json', '[{"id":"kvm"}]')]:
        file = bundle/name
        saved = file.read_bytes()
        file.write_text(value)
        if name != 'sha256sums.txt':
            (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
        test({**original, 'files': release.inventory(bundle, set())}, True)
        file.write_bytes(saved)
        (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
    archive = bundle/'bootloaders-test.tar.gz'
    blob = base/'stage.bin'
    blob.write_bytes(b'fixture')
    run('tar', '-czf', archive, '-C', base, blob.name)
    archive.chmod(0o644)
    (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
    trial = {**original, 'files': release.inventory(bundle, set())}
    test(trial, False)
    next(row for row in trial['files'] if row['path'] == archive.name)['members'][blob.name] = '1'*64
    test(trial, True)
    archive.unlink()
    for count in (512, 513):
        for i in range(count-5):
            f = bundle/f'x{i}.bin'
            f.write_bytes(b'X')
            f.chmod(0o644)
        (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
        doc = {**original, 'files': release.inventory(bundle, set())}
        assert len(doc['files']) == count and len(release.encode(doc)) <= 131072
        test(doc, count > 512)
    for item in bundle.glob('x*.bin'):
        item.unlink()
    (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
    test(original, False)
    run('mount', '-t', 'tmpfs', '-o', 'size=16m,nr_inodes=8,mode=0700', 'none', stage)
    try:
        test(original, True)
    finally:
        run('umount', stage)
    # Kill the real copier after it has persisted its journal and verify
    # that the next process owns the same source and can stage again.
    with (bundle/'lab.bin').open('ab') as stream:
        stream.truncate(16 << 20)
    (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
    doc = {**original, 'files': release.inventory(bundle, set())}
    write(manifest, doc)
    release.ed25519(key, manifest, sig, True)
    child = subprocess.Popen(['ucode', check, bundle, stage], stdout=subprocess.DEVNULL)
    try:
        end = time.monotonic()+10
        while child.poll() is None and time.monotonic() < end:
            if any(f.stat().st_size > 0 for f in stage.glob('.incoming-*/lab.bin')):
                child.kill()
                break
        assert child.wait(timeout=10) < 0 and (stage/'.stage.json').is_file()
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    test(doc, False)
    print('IK2-09 AT-C-09/16 FG2-12 dual validators: 512/513, projection, kernels, clock, inodes, SIGKILL replay')


def reject(fn, *args, reason=None):
    try:
        fn(*args)
    except SystemExit as exc:
        assert reason is None or str(exc) == reason, str(exc)
        return
    raise AssertionError(f'{fn.__name__} accepted invalid evidence')


def deployment_tests():
    import board_matrix

    sample = {'tier_mib': 128, 'duration_s': 120, 'capacity_Bps': 100, 'peak_kib': 4000,
                  'cpu_count': 2, 'queue_count': 2, 'ct_entries': 50, 'ct_limit': 100,
                  'disk_free_kib': 4096, 'disk_required_kib': 2048,
                  'reserve_kib': 16384, 'minimum_available_kib': 18000}
    cases = [dict(r, platform='software', case_id=f"{r['family']}_{r['direction']}")
             for r in rows]
    measurements = {r['case_id']: {**r, **sample} for r in cases}
    profile = dict(tuple_data, measurements=measurements, tier_mib=128, platform='software')
    deploy = board_matrix.deployable
    deploy(cases, profile)
    reject(deploy, cases[:1], profile)
    reject(deploy, rows, profile)
    reject(deploy, [dict(r, case_id='integration') for r in cases],
           dict(profile, measurements={'integration': measurements['4_up']}))
    reject(deploy, [dict(r, platform='vm') for r in cases],
           dict(profile, platform='vm', measurements={k: dict(v, platform='vm')
                                                    for k, v in measurements.items()}))
    for change in [{'expires_at': int(time.time()) + 2}, {'expires_at': 0},
                   {'policy_digest': '1'*64}, {'withdrawal_scope': 'client'}]:
        reject(deploy, [dict(r, **change) for r in cases], profile)
    for latency in [3000, 3001, 120000]:
        current = [dict(r, management_latency_ms=latency) for r in cases]
        updated = {k: dict(v, management_latency_ms=latency) for k, v in measurements.items()}
        args = current, dict(profile, measurements=updated)
        if latency > 3000:
            reject(deploy, *args)
        else:
            deploy(*args)
    original = measurements['4_up']
    for key in sample:
        measurements['4_up'] = {k: v for k, v in original.items() if k != key}
        reject(deploy, cases, profile)
    for fault in [{'queue_count': 3}, {'ct_entries': 100}, {'disk_free_kib': 1024},
                  {'reserve_kib': 1}, {'minimum_available_kib': 16383}, {'cpu_count': True},
                  {'case_id': '6_up'}, {'family': 6}, {'duration_s': 119}]:
        measurements['4_up'] = dict(original, **fault)
        reject(deploy, cases, profile)
    print('AC03 distinct scope samples, expiry, VM, 3000/3001/120000ms and resource bounds')


def vm_failover_tests():
    # Exercise the release assertion with independent kernel CT IDs and
    # numeric route readback. Only the endpoint/producer records are fixtures.
    work = base/'withdrawal'
    work.mkdir()
    source = (ROOT/'Scripts/test-x86-vm.sh').read_text()
    verifier = source.split('if python3 - "$WORK" "$CONTROL_IP"', 1)[1]
    verifier = verifier.split("<<'PY'\n", 1)[1].split('\nPY\n', 1)[0]
    first, second = '10.88.1.2', '10.88.2.2'
    cmd = ['python3', '-c', verifier, work, first, first, second, '']
    active = {'dev': 'eth1', 'up': True, 'accept_new': True}
    standby = dict(active, dev='eth2')
    failed = dict(active, up=False, accept_new=False, retain_existing=False,
                  withdrawal='ProbeOnly', withdrawal_pending=False, route_ready=False)
    write(work/'mwan_stats_up.json', {'wans': [active, standby]})
    write(work/'mwan_stats_down.json', {'wans': [failed, standby]})
    write(work/'mwan_curl.txt', {'client_ip': second})
    gate = {'decision': 'cpu_required', 'scopes': [{'decision': 'cpu_required'}]*4}
    for tag in ('up', 'down'):
        write(work/f'gate-{tag}.json', gate)
    run('unshare', '-n', 'bash', '-ec', """
cd "$1"
ip -4 route add unreachable default table 1000 proto 242
ip -4 -j -N route show table 1000 > routes-down.json
for port in 45554 45555 45556; do
    addr=10.88.1.2
    [ "$port" != 45556 ] || addr=10.88.2.2
    conntrack -I -p udp --orig-src 192.168.100.101 --orig-dst 203.0.113.10 \\
        --sport "$port" --dport 5555 --reply-src 203.0.113.10 --reply-dst "$addr" \\
        --reply-port-src 5555 --reply-port-dst "$port" --timeout 30
    if [ "$port" = 45555 ]; then
        conntrack -L -o id -p udp --dport 5555 > ct-before
        conntrack -L -o id -p udp --dport 5555 > ct-down
    fi
done
conntrack -L -o id -p udp --dport 5555 > ct-after
""", 'sh', work)
    assert 'MWAN_WITHDRAWAL_OK' in run(*cmd)
    for name, bad in [('ct-down', ''), ('ct-after', (work/'ct-before').read_text()),
                      ('mwan_curl.txt', json.dumps({'client_ip': first})), ('routes-down.json', '[]'),
                      ('gate-up.json', json.dumps(dict(gate, decision='eligible')))]:
        path = work/name
        old = path.read_bytes()
        path.write_text(bad)
        run(*cmd, fail=True)
        path.write_bytes(old)
    print('AC01 real CT identity and unreachable route, failover verifier and five rejection controls')


def vm_trial_tests():
    bundle = base/'x86'
    bundle.mkdir()
    log, image = base/'vm-log', bundle/'squashfs-combined.img.gz'
    image.write_bytes(b'fixture')
    base_lines = ['KVM_EXIT test=0 cleanup=0 graceful=1', 'KVM_ACCEL enabled=1', 'KVM_MODE bios']
    boot = base_lines + ['KVM_GROUP boot=1', 'KVM_CHECK PASS case=boot.ssh']
    failed = 'KVM_CHECK FAIL line=3'

    def parse(lines, auxiliary=False, fail=False, ram=128):
        log.write_text('\n'.join(lines))
        extra = ['auxiliary'] if auxiliary else []
        raw = run('python3', ROOT/'Scripts/vm-evidence.py', log, image, str(ram), *extra, fail=fail)
        if not fail:
            return json.loads(raw)

    aux = parse(boot, True)
    for sample in [boot[:-1], boot + [failed], boot[:-1] + [failed], boot + [boot[-1]],
                   boot + ['KVM_EXIT test=1 cleanup=1 graceful=0']]:
        parse(sample, True, True)
    groups = [f'KVM_GROUP {k}={len(v)}' for k, v in release.VM_CASES.items()]
    checks = [f'KVM_CHECK PASS case={k}.{name}'
              for k, names in release.VM_CASES.items() for name in names]
    prefix = base_lines + groups + checks
    trials = []
    for ram, reserve in release.RESERVE_KIB.items():
        metrics = [f'KVM_METRIC minimum_available_kib={reserve}', 'KVM_METRIC maximum_management_ms=3000']
        trials.append(parse(prefix + metrics, ram=ram))
        parse(prefix + [f'KVM_METRIC minimum_available_kib={reserve-1}', metrics[1]], fail=True, ram=ram)
    lines = prefix + metrics
    for sample in [[], lines[:-1], lines[1:], lines + [lines[-1]], lines + [failed],
                   base_lines + groups + [checks[0]]*11 + metrics,
                   prefix[:-1] + [checks[0]] + metrics,
                   prefix + ['KVM_METRIC minimum_available_kib=1', metrics[1]],
                   lines[:-1] + ['KVM_METRIC maximum_management_ms=120000']]:
        parse(sample, fail=True)
    # Exercise both whole, signed validators with each inconsistent signed manifest.
    build = get(base/'bundle/build-lock.json')
    write(bundle/'build-lock.json', dict(build, board='x86'))
    write(bundle/'boot-tests.json', {'version': 1, 'boots': [aux]})
    (bundle/'lab.manifest').write_text('kernel - 6.18\n')
    policy = trust/'device.json'
    write(policy, dict(get(policy), board='x86'))

    def prepare(items):
        write(bundle/'tests.json', items)
        (bundle/'sha256sums.txt').write_text(release.checksums(bundle))
        for file in bundle.iterdir():
            if file.name not in release.META:
                file.chmod(0o644)

    prepare(trials)
    release.manifest(bundle)
    path = bundle/'release.json'
    doc = get(path)
    for fault in [None, {'minimum_available_kib': 1}, {'maximum_management_ms': 120000},
                  {'cases': [checks[0].split('=')[1]] * len(checks)}]:
        items = [dict(trials[0], **(fault or {})), *trials[1:]]
        prepare(items)
        files = release.inventory(bundle, {trials[0]['sha256']})
        write(path, dict(doc, files=files, tests=items))
        release.ed25519(key, path, bundle/'release.sig', True)
        run('python3', ROOT/'Scripts/release.py', 'preflight', bundle, trust, fail=bool(fault))
        run('ucode', guard/'usr/bin/campuswrt-upgrade-check', bundle, stage, fail=bool(fault))
        if not fault:
            shutil.rmtree(stage/'verified')
    print('AC06 auxiliary FAIL/empty, duplicate cases, four RAM floors, signed host and device trials')


def nowifi_tests():
    env = dict(os.environ, WRT_TARGET='qualcommax', WRT_WIFI='WIFI-NO', GITHUB_WORKSPACE=str(ROOT))

    def apply(expected=0):
        p = subprocess.run(['bash', ROOT/'Scripts/Settings.sh'], cwd=work, env=env,
                           text=True, capture_output=True, timeout=10, check=False)
        assert p.returncode == expected, (p.stdout, p.stderr)
        return p.stderr if expected else p.stdout

    for sub, chips in [('ipq60xx', ['ipq6018']), ('ipq807x', ['ipq8074']), ('', ['ipq6018', 'ipq8074'])]:
        work = base/('nowifi-' + sub)
        target = work/'target/linux/qualcommax'
        boards, overlays = target/'dts', target/'files/arch/arm64/boot/dts/qcom'
        boards.mkdir(parents=True)
        overlays.mkdir(parents=True)
        env['WRT_SUBTARGET'] = sub
        files = {boards/'board.dts': 'ipq6018', boards/'common.dtsi': 'ipq8074'}
        for board, chip in files.items():
            board.write_text(f'#include "{chip}.dtsi"\n')
            (overlays/f'{chip}-nowifi.dtsi').write_bytes(board.read_bytes())
        missing = overlays/f'{chips[-1]}-nowifi.dtsi'
        missing.unlink()
        error = apply(1)
        assert all(s in error for s in (missing.name, 'qualcommax/dts', 'files/arch/arm64/boot/dts/qcom'))
        missing.write_text(f'#include "{chips[-1]}.dtsi"\n')
        apply()
        assert 'already patched' in apply()
        for board, chip in files.items():
            suffix = '-nowifi' if chip in chips else ''
            assert board.read_text() == f'#include "{chip}{suffix}.dtsi"\n'
            assert (overlays/f'{chip}-nowifi.dtsi').read_text() == f'#include "{chip}.dtsi"\n'
            board.unlink()
        fallback = missing.rename(boards/missing.name)
        assert 'No matching' in apply(1)
        (boards/'other.dts').write_bytes(fallback.read_bytes())
        apply()
        assert (boards/'other.dts').read_text() == f'#include "{fallback.name}"\n'
        assert fallback.read_text() == f'#include "{chips[-1]}.dtsi"\n'
        if sub:
            chip = chips[0]
            board = boards/'other.dts'
            comments = (f'/dts-v1/;\n/* old board include\n#include "{chip}.dtsi"\n'
                        f'#include <{chip}-nowifi.dtsi>\n*/\n// #include "{chip}.dtsi"\n')
            board.write_text(comments)
            assert 'No matching' in apply(1) and board.read_text() == comments
            (overlays/f'{chip}.dtsi').write_text(f'WIFI_{chip}\n')
            fallback.write_text(f'NOWIFI_{chip}\n')
            fallback.rename(missing)
            directive = (f'#include /* vendor base */ "{chip}.dtsi"\n' if sub == 'ipq60xx'
                         else f'# /* vendor */ include /* base\n header */ <{chip}.dtsi>\n')
            board.write_text(comments + directive)
            cpp = ('cpp', '-P', '-nostdinc', '-I', overlays, board)
            assert run(*cpp).splitlines()[-1] == f'WIFI_{chip}'
            apply()
            assert board.read_text() == comments + directive.replace('.dtsi', '-nowifi.dtsi')
            assert run(*cpp).splitlines()[-1] == f'NOWIFI_{chip}'
            assert 'already patched' in apply()
            print(f'WIFI-NO {chip}: comment-only rejected, comments intact, cpp WIFI -> NOWIFI')
    print('WIFI-NO: ipq60xx, ipq807x, unset, missing overlay, no matches, fallback and rerun passed')


def elf_fixture(root, machine):
    import struct

    # Minimal ELF64 files are inspected by real readelf, never executed.
    def header(kind, machine):
        return struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01', kind, machine, 1,
                           0, 0, 0, 0, 64, 0, 0, 0, 0, 0)

    names = ['bin/busybox', 'usr/lib/pppd/2.5/campus_netkeeper.so']
    names += [f'usr/lib/ucode/{name}.so' for name in ('uci', 'ubus', 'fs', 'resolv')]
    for name in names:
        path = root/name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(header(3, machine))  # ET_DYN
    (root/'policy.bpf.o').write_bytes(header(1, 247))  # ET_REL, EM_BPF
    return len(names)


def rootfs_target_tests():
    root = base/'target-elf'
    count = elf_fixture(root, 183)  # EM_AARCH64
    cli = ROOT/'Scripts/rootfs.py'
    for target in ('rockchip', 'qualcommbe'):
        result, = json.loads(run('python3', cli, target, root))
        assert result['arch'][2] == 'AArch64' and result['elfs'] == count
    elf_fixture(root, 62)  # EM_X86_64
    for target in ('rockchip', 'qualcommbe', 'unknown'):
        p = subprocess.run(['python3', cli, target, root], capture_output=True, text=True, timeout=10, check=False)
        expected = 'unknown target unknown' if target == 'unknown' else 'wrong target architecture'
        assert p.returncode == 1 and p.stderr.strip() == expected, p
    print('rootfs: rockchip and qualcommbe AArch64, wrong arch, unknown target and ET_REL BPF passed')


def invariant_tests():
    # Each fault gets a clean copy of its original file and must trip the intended check.
    repo = base/'gate/repo'
    for folder in ('Config', 'Scripts', 'Packages', '.github/workflows'):
        shutil.copytree(ROOT/folder, repo/folder, ignore=shutil.ignore_patterns('__pycache__'))
    for pkg in ('campus-mwan', 'campus-qos'):
        dep = repo.parent/pkg/'openwrt'/pkg/'Makefile'
        dep.parent.mkdir(parents=True)
        dep.write_text('DEPENDS:= +tc-full\n')
    gate = repo/'Scripts/check-ci-invariants.py'
    run('python3', gate)
    pr = '.github/workflows/PR-Checks.yml'
    core = '.github/workflows/WRT-CORE.yml'
    nft = 'Packages/campusguard/campusguard/files/lib/campusguard/nft_rules.sh'
    faults = [
        ('Config/GENERAL.txt', 'tc-full=y', 'tc-tiny=y', 'GENERAL.txt'),
        ('Config/X86.txt', 'CONFIG_TARGET_x86=y', 'CONFIG_TARGET_x86=y\nCONFIG_PACKAGE_tc-bpf=m', 'conflicting tc'),
        ('../campus-qos/openwrt/campus-qos/Makefile', '+tc-full', '+tc-tiny', 'require +tc-full'),
        (core, 'CONFIG_PACKAGE_uarf=y', 'CONFIG_PACKAGE_uarf=m', 'missing required uarf'),
        (core, 'tc-(tiny|bpf)=[ym]', 'tc-tiny=y', 'missing tc-tiny/tc-bpf'),
        ('Scripts/Handles.sh', "'qualcommbe'", "'other'", 'incorrect qualcommbe'),
        ('Scripts/Handles.sh', 'text = path.read_bytes().decode()',
         "text = path.read_bytes().decode().replace('OTHER_VAR += tc-tiny', 'OTHER_VAR += tc-full')",
         'changed unrelated variable'),
        ('Scripts/Handles.sh', "defaults is None or op in ('=', ':=')", "defaults is None",
         'overridden = accepted'),
        ('Scripts/Handles.sh', "elif op == '+=':", "elif op in ('+=', '?='):", 'ignored ?= accepted'),
        (nft, '| 0x10000000', '| ' + 'ct mark', 'dynamic nft mark'),
        ('Scripts/Settings.sh', 'files/arch/arm64/boot/dts/qcom', 'dts', 'kernel overlays'),
        ('Scripts/rootfs.py', "'rockchip':", "'other':", 'unmapped target'),
        ('Scripts/rootfs.py', 'sys.argv[1] in machines', 'True', 'reject unknown'),
        ('Scripts/release.py', 'src.iterdir()', "src.rglob('*')", 'exclude package indexes'),
        ('Scripts/deps.lock', ' main ', ' main Z', 'invalid dependency lock'),
        ('Scripts/deps.lock', '\n', '\r\n', 'LF only'),
        ('.github/workflows/QCB-ALL.yml', 'CONFIG: [IPQ53XX', 'CONFIG: [MISSING', 'workflow/profile mismatch'),
        ('Scripts/target.sh', 'x86/64', 'x86/32', 'cannot resolve X86'),
        (pr, 'python3 Scripts/check-ci-invariants.py', 'true', 'invariant gate missing'),
        (pr, 'pkg-config', 'other', 'missing pkg-config'),
        (pr, 'sudo modprobe nf_conntrack', 'true', 'missing nf_conntrack'),
        ('Scripts/build-phase3-tools.sh', 'from "uloop"', 'from "other"', 'missing uloop'),
        (pr, 'actions/checkout@', 'actions/checkout@11d5960a', 'legacy Node 20'),
    ]
    for filename, old, new, reason in faults:
        path = repo/filename
        original = path.read_text()
        assert old in original, (filename, old)
        path.write_text(original.replace(old, new, 1))
        p = subprocess.run(['python3', '-B', gate], check=False, text=True, capture_output=True, timeout=20)
        assert p.returncode == 1 and reason in p.stderr, (filename, p.stdout, p.stderr)
        path.write_text(original)
    print(f'CI invariants: positive control and {len(faults)} negative mutations passed')


def x86_staging_tests(workspace, step):
    import gzip

    wrt = workspace/'wrt'
    (wrt/'.config').write_text('CONFIG_TARGET_x86=y\nCONFIG_TARGET_x86_64=y\n')
    write(wrt/'build-lock.json', {'board': 'x86', 'subtarget': '64', 'arch': 'x86_64'})
    elf_fixture(wrt/'build_dir/target-x86/root-x86', 62)
    board = wrt/'bin/targets/x86/64'
    packages = board/'packages'
    packages.mkdir(parents=True)
    (board/'x86.manifest').write_text('kernel - 6.18\ncampusguard - 1\n')
    (packages/'Packages.manifest').write_text('badindex - 1\n')
    (board/'x86-squashfs-combined.img.gz').write_bytes(gzip.compress(b'BIOS' + bytes(2**20-4)))
    raw = workspace/'efi.raw'
    raw.write_bytes(b'UEFI' + bytes(2**20-4))
    formats = ('qcow2', 'vmdk')
    for case in ('normal', 'nested-images', 'nested-efi-only'):
        nested = case == 'nested-efi-only'
        efi = (packages if nested else board)/'x86-squashfs-combined-efi.img.gz'
        efi.write_bytes(gzip.compress(raw.read_bytes()))
        if case == 'nested-images':
            for fmt in formats:
                run('qemu-img', 'create', '-q', '-f', fmt, packages/('stray.'+fmt), '1M')
        result = step('Package Firmware & VM Images', GITHUB_WORKSPACE=str(ROOT),
                      WRT_TARGET='x86', WRT_CONFIG='X86', WRT_WIFI='none', WRT_SUBTARGET='64',
                      WRT_DATE='fixture', GITHUB_OUTPUT=str(workspace/'output'), WRT_TEST='false')
        assert result.returncode == 0, (case, result.stdout, result.stderr)
        upload = wrt/'upload'
        assert (upload/efi.name).exists() == (not nested)
        for fmt in formats:
            files = list(upload.glob('*.'+fmt))
            if nested:
                assert not files, files
            else:
                assert len(files) == 1 and 'stray' not in files[0].name, files
                run('qemu-img', 'compare', '-f', 'raw', '-F', fmt, raw, files[0])
        print('x86 stage', case, 'passed:', sorted(p.name for p in upload.iterdir()))
        shutil.rmtree(upload)
        efi.unlink()
        for stray in packages.glob('stray.*'):
            stray.unlink()


def firmware_step_tests():
    from textwrap import dedent

    workflow = (ROOT/'.github/workflows/WRT-CORE.yml').read_text()
    workspace = base/'workflow'
    (workspace/'wrt').mkdir(parents=True)

    def step(name, prelude='', **env):
        block = workflow.split('- name: '+name+'\n', 1)[1].split('\n      - ', 1)[0]
        script = dedent(block.split('run: |\n', 1)[1])
        return subprocess.run(['bash', '-ec', prelude+script], cwd=workspace, timeout=10, check=False,
                              env=dict(os.environ, GITHUB_WORKSPACE=str(workspace)) | env,
                              text=True, capture_output=True)

    config = workspace/'wrt/.config'
    required = workflow.split('required=(', 1)[1].split(')', 1)[0].split()
    config.write_text('\n'.join(required)+'\n')
    assert step('Validate Mandatory Firmware Packages').returncode == 0
    conflicts = [f'CONFIG_PACKAGE_tc-{pkg}={value}' for pkg in ('tiny', 'bpf') for value in 'ym']
    config.write_text('\n'.join(required+conflicts)+'\n')
    result = step('Validate Mandatory Firmware Packages')
    assert result.returncode == 1
    assert all('::error::Conflicting tc package selected: '+line in result.stdout for line in conflicts)
    # A shell function stands in for make. Exercise pipefail, the exact exit status and cleanup.
    stub = '''make() {
        [[ "$1 $2" == "-j1 V=s" ]] || return 1
        seq 350
        echo serial-failure >&2
        return 2
    }
    '''
    result = step('Compile Firmware', stub)
    reports = workspace/'build-reports'
    assert result.returncode == 2, result
    tail = (reports/'serial-error-tail.txt').read_text().splitlines()
    assert tail == [str(n) for n in range(52, 351)] + ['serial-failure']
    assert not (reports/'serial-full.log').exists()
    (reports/'serial-error-tail.txt').unlink()
    assert step('Compile Firmware', stub.replace('return 2', 'return 0')).returncode == 0
    assert not list(reports.iterdir())
    print('WRT-CORE: tc y/m conflicts, serial exit 2, 300-line tail and success cleanup passed')
    x86_staging_tests(workspace, step)


def host_tests():
    import rootfs
    nowifi_tests()
    rootfs_target_tests()
    invariant_tests()
    firmware_step_tests()
    deployment_tests()
    vm_failover_tests()
    vm_trial_tests()
    root = base/'elf'
    (root/'bin').mkdir(parents=True)
    (root/'lib').mkdir()
    code = root/'provider.c'
    code.write_text('int provided(void) { return 0; }')
    run('gcc', '-shared', '-nostdlib', '-fPIC', code, '-o', root/'lib/libcase.so')
    code.write_text('extern int provided(void); void _start(void) { provided(); }')
    run('gcc', '-nostdlib', '-Wl,--no-dynamic-linker', code, '-L'+str(root/'lib'), '-lcase', '-o', root/'bin/busybox')
    assert rootfs.closure(root, ['/lib/libcase.so'])['edges'] == 1
    (root/'lib/libcase.so').unlink()
    try:
        rootfs.closure(root, [])
    except SystemExit:
        pass
    else:
        raise AssertionError('missing provider passed')
    print('AT-C-10/12 FG2-09/16/18 subset, ELF missing-provider, boot evidence, cleanup and early-exit negatives')

if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as scratch:
        base = Path(scratch)
        setup()
        groups = [matrix_tests, release_tests, media_tests, stats_tests, line_tests, wg_tests, owner_tests,
                  admission_tests, clock_tests, resource_tests, preimage_tests, wizard_tests,
                  release_boundary_tests, host_tests]
        if len({fn.__name__ for fn in groups}) != 14:
            raise RuntimeError('missing or duplicate Phase 3 group')
        for group in groups:
            group()
            print('PHASE3_PASS', group.__name__, flush=True)
        for key, env in [('PRODUCERS', 'CAMPUSWRT_PRODUCERS'), ('UARF', 'UARF_BIN')]:
            status = 'verified' if os.environ.get(env) else 'skipped'
            print(f'PHASE3_NATIVE_{key}={status}')
        print('PHASE3_COMPLETE', len(groups))
