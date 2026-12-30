#!/usr/bin/env python3
"""Disposable Linux integration tests. Run as root via unshare -mnpf --mount-proc, TMPDIR on disk."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

import release

ROOT = Path(__file__).resolve().parents[1]
G = ROOT/'Packages/campusguard/campusguard/files'
A = ROOT/'Packages/campusauth/campusauth/files'
BOOT = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
op, instance, request = 'a'*32, 'b'*32, 'c'*32


def run(*argv, fail=False, data=None):
    p = subprocess.run(argv, input=data, text=True, capture_output=True)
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
    global base, guard, auth, trust, key, clock, stage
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
    write(clock, dict(boot_id=BOOT, synchronized=True, unix_s=int(time.time())-5))


def matrix_tests():
    global rows, tuple_data
    tool = ROOT/'Scripts/board_matrix.py'
    target = trust/'board-matrix.json'
    source = base/'rows.json'
    query = base/'tuple.json'
    tuple_data = dict(board_revision='lab-v1', image_sha256='d'*64, arch='x86_64', endian='little',
                      kernel=os.uname().release, driver='veth', topology='ethernet', family=4,
                      direction='up', backend='flowtable_sw', actuator='tc', feature='accounting',
                      policy_digest='f'*64)
    write(query, tuple_data)
    row = dict(**tuple_data, platform='vm', installed=True, observed=True, accounting=True,
               enforcement=True, withdrawal_scope='interface', case_id='integration',
               issued_at=int(time.time())-2, expires_at=int(time.time())+3600,
               receiver_bytes=10000, management_latency_ms=10, pairs=5, byte_error_bps=10,
               forbidden_admissions=0, recovery=True, positive_control=True,
               negative_controls=dict(class_44=True, pending=True, client_policy=True,
                                      strict_routing=True, ecn=True))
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
    for fault in [dict(expires_at=row['issued_at']+91*86400), dict(expires_at=int(time.time())-1),
                  dict(negative_controls={}), dict(positive_control=False),
                  *(dict(backend=k) for k in ('qca_ecm', 'qca_ppe', 'mtk_hwnat'))]:
        write(source, [dict(row, **fault)])
        run('python3', tool, 'sign', target, key, source, fail=True)
        write(target, dict(schema_version=1, role='qualification', rows=get(source)))
        release.ed25519(key, target, target.with_suffix('.sig'), True)
        verify(True)
    write(source, rows)
    run('python3', tool, 'sign', target, key, source)
    verify()
    print('CI-31 host/device exact tuple, signature, lifetime, controls and VM exclusions passed')


def release_tests():
    bundle = base/'bundle'
    bundle.mkdir()
    check = guard/'usr/bin/campuswrt-upgrade-check'
    image = bundle/'lab.bin'
    image.write_bytes(b'x'*300000)
    write(bundle/'build-lock.json', dict(board='lab', subtarget='generic', arch='x86_64', config_sha256='1'*64))
    write(bundle/'tests.json', [])
    (bundle/'lab.manifest').write_text('kernel - 6.18\n')
    for f in bundle.iterdir():
        f.chmod(0o644)
    os.environ.update(SIGNER_ID='local', GITHUB_RUN_NUMBER='8')
    release.manifest(bundle)
    manifest = bundle/'release.json'
    signature = bundle/'release.sig'
    doc = get(manifest)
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
        run('ucode', check, bundle, stage, fail=True)
        assert not list(stage.iterdir())

    for fault in [dict(board='wrong'), dict(abi='other'), dict(kernel='old'), dict(arch='bad'),
                  dict(release_counter=6), dict(release_counter=7), dict(channel='other'),
                  dict(role='recovery'), dict(expires_at=0), dict(key_id='other')]:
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
    b = dict(schema_version=1, boot_id=BOOT, instance_id=instance, desired_generation=1,
             owner_generation=1, ifindex=1, qos=True)
    write(Path('/tmp/campuswrt/budget.json'), b)
    lease = Path('/tmp/campuswrt/owner-lease.json')
    write(lease, dict(schema_version=1, boot_id=BOOT, phase='active', owner='none', owner_generation=1))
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
    write(state, dict(schema_version=1, epoch=0, lines=[]))

    def apply(ids, fail=False, parent='wan@10', bindings=None):
        write(items, dict(items=[dict(line_id=n, role='wired', parent=parent) for n in ids], bindings=bindings))
        return run('ucode', '-F', 'lines='+str(items), '-F', 'prior='+str(state), probe, fail=fail)

    ids = [f'account-{i}' for i in range(24)]
    budget = Path('/tmp/campuswrt/budget.json')
    write(budget, dict(schema_version=1, boot_id=BOOT, limits=dict(mwan_lines=24)))
    before = json.loads(apply(ids))
    write(state, before)
    assert json.loads(apply(ids[::-1])) == before
    assert json.loads(apply(ids, parent='wan@11'))['epoch'] > before['epoch']
    apply(ids+['another'], True)
    apply(ids[1:]+['replacement'], True, bindings=before['lines'])
    apply(['dup', 'dup'], True)
    write(budget, dict(schema_version=1, boot_id=BOOT, limits=dict(mwan_lines=4)))
    apply(ids[:5], True)
    print('MWAN-11 persisted 24 slots, reorder, parent epoch, duplicate, 25th and budget gates passed')


def path_state(register=True):
    stamp = now()-50
    common = dict(boot_id=BOOT, instance_id=instance, operation_id=op, owner_generation=1,
                  applied_generation=1, topology_generation=1, monotonic_ms=stamp, role='main')
    p = dict(slot=3, table=1003, ifindex=int(Path('/sys/class/net/wan1/ifindex').read_text()),
             source='192.0.2.1', gateway='192.0.2.2', path_epoch=1)
    w = dict(name='line3', line_id='line3', up=True, dev='wan1', route_ready=True, accept_new=True,
             table_id=p['table'], **p)
    stats = dict(schema_version=2, producer='campus-mwan', instance_start_ms=stamp-500, enabled=True,
                 validity=dict(links=True, topology=True), wans=[w], seq=1, omitted=0, local_out=p,
                 published_ms=stamp, valid_for_ms=10000, degraded=False, **common)
    receipt = dict(schema_version=1, owner='campus-mwan', phase='applied', ready=True, accepted=True,
                   degraded=False, desired_generation=1, verified_ms=stamp, request_id=request,
                   effective_digest='d'*64, checks={k: True for k in
                   ('routes', 'rules', 'guard', 'schedule', 'maps', 'links', 'local_out')}, **common)
    if register:
        write(Path('/tmp/campuswrt/owner-lease.json'), dict(schema_version=1, boot_id=BOOT, phase='active',
              operation_id=op, owner='mwan', owner_generation=1, writer_instance_id=instance, slots=[w]))
    write(Path('/tmp/campus-mwan/receipt.json'), receipt)
    write(Path('/tmp/campus-mwan/mwan_stats.json'), stats)
    return stats, receipt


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
            'wg': 'case "$1:$3" in show:listen-port) echo 51821;; show:latest-handshakes) echo peer 0;; show:endpoints) echo peer '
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
    os.environ['PATH'] = old_path
    run('ip', 'rule', 'del', 'pref', '900', 'lookup', 'main', 'suppress_prefixlength', '0')
    run('ip', 'rule', 'del', 'pref', '1150', 'iif', 'lo', 'table', '1003')
    run('ip', 'rule', 'del', 'pref', '1003', 'fwmark', '0x10000000/0xfc000000', 'table', '1003')
    run('ip', 'route', 'del', 'default', 'via', '192.0.2.2', 'dev', 'wan1', 'table', '1003', 'proto', '242')
    print('MWAN-13 busybox sync with real ip route, opt-in, stale pair, tunnel, ambiguity, rollback and scoped conntrack cleanup passed')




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
        old, token = step('begin', target).split()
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
            run('nft', 'add table inet campusguard; add chain inet campusguard route_owner; '
                'add chain inet campusguard prerouting_classify { type filter hook prerouting priority -160; }; '
                'add rule inet campusguard prerouting_classify jump route_owner; '
                f'add rule inet campusguard route_owner counter comment "writer_{writer}"; '
                'add rule inet campusguard route_owner ct mark set ct mark & 0x03ffffff | 0x10000000; '
                'add rule inet campusguard route_owner ct mark & 0xfc000000 { 0x10000000, 0x20000000 } '
                'meta mark set meta mark & 0x03ffffff | ct mark & 0xfc000000')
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
    lease.update(management_verified=True, ct_scope=dict(state='drained'), offload_state='drained')
    write(path, lease)
    write(trust/'board.json', tuple_data)
    idx = int(Path('/sys/class/net/br-lan/ifindex').read_text())
    b = dict(schema_version=1, boot_id=BOOT, desired_generation=1, owner_generation=1,
             topology_generation=1, ifindex=idx, qos=True, operation_id=op, instance_id='e'*32,
             roles=[dict(role='single')], offload_mode='selective_sw')
    qfile = Path('/tmp/campus-qos/obligations.json')
    q = dict(b, instance_id='9'*32, scopes=[], client_sets=[], monotonic_ms=now()-50, expires_ms=now()+9000)
    for family in (4, 6):
        for direction in ('up', 'down'):
            q['scopes'].append(dict(family=family, direction=direction, ifindex=idx, path_epoch=1,
                                    rules_generation=1, decision='satisfied', state='verified',
                                    requires=['accounting'], backend='cpu', excluded_clients=None))
    write(qfile, q)
    qreceipt = Path('/tmp/campus-qos/receipt.json')
    ureceipt = Path('/tmp/campusguard/uarf_status.json')
    write(qreceipt, dict(r, owner='campus-qos', instance_id=q['instance_id'], effective_digest='f'*64,
                         checks=dict(links=True, maps=True, qdisc=True, limits=True)))
    write(ureceipt, dict(r, owner='ua2f-rs', role='single', instance_id='8'*32,
                         checks=dict(queues=True, workers=True, links=True, ecn=True)))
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

    assert json.loads(decision('trace')) == ['eligible', 'requested', 'installed', 'observed']
    matrix = trust/'board-matrix.json'
    original = matrix.read_bytes()
    matrix.unlink()
    assert decision() == 'cpu_required'
    for fault in [dict(expires_at=0), dict(image_sha256='1'*64)]:
        write(matrix, dict(schema_version=1, role='qualification', rows=[dict(row, **fault) for row in rows]))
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
    path = dict(backend='flowtable_sw', policy_digest='f'*64, ifindex=2, path_epoch=1, line_id='line3')
    write(Path('/tmp/campusguard/admission.json'),
          dict(state='uncertain', path=path, owner_generation=1, monotonic_ms=90000))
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

    write(Path('/tmp/campusauth/attempt.json'), dict(attempt_id=instance, outcome='confirmed', retry_after_s=0))
    writer = clock_io+(auth/'lib/campusauth/receipt.uc').read_text()
    receipt = Path('/tmp/campusauth/receipt.json')
    for uptime, expected in [('2.01 ', 2010), ('2.1 ', 2100), ('12345.08 ', 12345080),
                             (None, None), ('2.011 ', None)]:
        receipt.unlink(missing_ok=True)
        run('ucode', '-D', 'times='+json.dumps([uptime]), '-e', writer, fail=expected is None)
        if expected is None:
            assert not receipt.exists()
        else:
            stamp = get(receipt)['monotonic_ms']
            assert isinstance(stamp, int) and stamp == expected, (uptime, stamp)
    print('Auth exact uptime milliseconds and unreadable/malformed clock refusal passed')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as scratch:
        base = Path(scratch)
        setup()
        matrix_tests()
        release_tests()
        media_tests()
        line_tests()
        wg_tests()
        owner_tests()
        admission_tests()
        clock_tests()
