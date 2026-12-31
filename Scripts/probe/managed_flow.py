"""Forward only between private veth pairs in a disposable Linux namespace."""
import json
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path


def run(*cmd, data=None):
    return subprocess.run(cmd, input=data, text=True, check=True, stdout=subprocess.PIPE).stdout


def checksum(data):
    total = sum(struct.unpack(f'!{len(data) // 2}H', data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def mac(dev):
    return bytes.fromhex(Path(f'/sys/class/net/{dev}/address').read_text().strip().replace(':', ''))


def send(port, reply=False, offset=None):
    src, dst = '192.0.2.2', '203.0.113.31'
    wire, peer = 'in0', 'client'
    sport, dport = port, 7800
    if reply:
        src, dst, sport, dport = dst, src, dport, sport
        wire, peer = 'out0', 'server'
    addresses = socket.inet_aton(src) + socket.inet_aton(dst)
    if offset is None:
        proto = 17
        segment = struct.pack('!HHHH', sport, dport, 12, 0) + b'game'
    else:
        proto = 6
        segment = struct.pack('!HHIIBBHHH', sport, dport, 100, 100, offset, 16, 1500, 0, 0)
        check = checksum(addresses + struct.pack('!BBH', 0, proto, 20) + segment)
        segment = segment[:16] + struct.pack('!H', check) + segment[18:]
    header = struct.pack('!BBHHHBBH', 69, 0, len(segment) + 20, 1, 0, 128, proto, 0) + addresses
    header = header[:10] + struct.pack('!H', checksum(header)) + addresses
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sock:
        sock.bind((peer, 0))
        sock.send(mac(wire) + mac(peer) + b'\x08\x00' + header + segment)
    time.sleep(.03)


def counters():
    doc = json.loads(run('nft', '-j', 'list', 'table', 'inet', 'campusguard'))
    counts = {}
    for entry in doc['nftables']:
        rule = entry.get('rule', {})
        for expr in rule.get('expr', []):
            if 'counter' in expr:
                row = counts.setdefault(rule['comment'], [0, 0])
                for i, key in enumerate(('packets', 'bytes')):
                    row[i] += expr['counter'][key]
    return counts


def generated(source, dual):
    func = source[source.index('_cg_emit_offload()'):].split('\n\t\t}', 1)[0] + '\n}'
    ack = next(line for line in source.splitlines() if 'cg_ebpf_fast' in line and 'echo ' in line)
    settings = f"""
lan_dev=in0 non_wan_out=lo dpi_split=1 per_packet_l3=0 desync_reorder=0
flow_offload_min_bytes=1 pc_ttl_thresh=80 ttl_enabled={dual} eff_dual={dual}
"""
    return (run('bash', '-c', settings + func + '\n_cg_emit_offload'),
            run('bash', '-c', settings + ack))


def trial(source, dual, native, stats):
    chain, ack = generated(source, dual)
    flow = 'flowtable cg_ft { hook ingress priority 0; devices = { in0, out0 }; }'
    if not native:
        # Some host kernels have nftables without the flowtable module.
        # Keep every predicate and counter intact and label this lane.
        flow = ''
        chain = chain.replace('flow add @cg_ft', '')
    mark = '0x10000000' if dual else '0x04000000'
    run('nft', '-f', '-', data=f"""
table inet campusguard {{
    {flow}
    set game_cdn_ips {{ type ipv4_addr; elements = {{ 203.0.113.31 }}; }}
    set cg_admitted {{ type iface_index . iface_index . mark; flags timeout; size 1; }}
    chain before {{
        type filter hook forward priority -6; policy accept;
        udp dport 7800 ct mark set {hex(int(mark, 16) + 43)} counter comment "before"
    }}
    chain independent {{
        type filter hook forward priority 3; policy accept;
        udp dport 7800 counter comment "independent"
    }}
    chain managed {{
        type filter hook postrouting priority -155; policy accept;
        tcp dport 7800 meta mark set 0x2002e counter comment "hint"
        {ack}
    }}
    {chain}
}}
""")
    port = 34567 + dual
    send(port)
    send(port, reply=True)
    send(port)
    old = counters()
    assert old['cg_terminal'] == [0, 0] and old['before'] == old['independent'] == [2, 64], old
    run('nft', f'add element inet campusguard cg_admitted {{ "in0" . "out0" . {mark} timeout 2s }}')
    send(port)
    new = counters()
    for name in ('before', 'independent', 'cg_terminal'):
        assert [a - b for a, b in zip(new[name], old[name], strict=True)] == [1, 32], new
    print('AT-C-13', 'dual' if dual else 'single', 'flow_add' if native else 'host_predicates', old, new)
    if native:
        result = json.loads(run('ucode', '-e', """
let api=loadfile(ARGV[0])()['luci.campusguard.stats'];
print(sprintf('%J',api.get.call({args:{}}).nft.counters.cg_flow_offload));
""", str(stats)))
        print('luci.campusguard.stats.get cg_flow_offload', result)
        assert result == {'p': 1, 'b': 32}
    for value in range(0x50, 0x60):
        send(36000 + value + dual * 16, offset=value)
        seen = counters()
        assert seen['hint'] == [value - 0x4f, (value - 0x4f) * 40], seen
        assert seen['cg_ebpf_fast'] == [1, 40], (value, seen)
    print('AT-U-04 ACK 0x50 accepted, 0x51..0x5f rejected', seen)
    run('nft', 'delete', 'table', 'inet', 'campusguard')


def main():
    if not __debug__ or run('ip', '-o', 'link').count('\n') != 1:
        raise RuntimeError('needs assertions and a new network namespace')
    root = Path(__file__).resolve().parents[2] / 'Packages/campusguard'
    source = (root / 'campusguard/files/lib/campusguard/nft_rules.sh').read_text()
    stats = root / 'luci-app-campusguard/root/usr/share/rpcd/ucode/luci.campusguard.stats'
    for dev, peer, addr, target in [('in0', 'client', '192.0.2.1', '192.0.2.2'),
                                    ('out0', 'server', '203.0.113.1', '203.0.113.31')]:
        run('ip', 'link', 'add', dev, 'type', 'veth', 'peer', 'name', peer)
        for link in (dev, peer):
            run('ip', 'link', 'set', link, 'up')
        run('ip', 'addr', 'add', addr + '/24', 'dev', dev)
        run('ip', 'neigh', 'replace', target, 'lladdr', '02:00:00:00:00:fe', 'nud', 'permanent', 'dev', dev)
    run('sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.netfilter.nf_conntrack_acct=1')
    native = '--flowtable' in sys.argv
    for dual in (0, 1):
        trial(source, dual, native, stats)


if __name__ == '__main__':
    main()
