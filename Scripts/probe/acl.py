#!/usr/bin/env python3
"""Exercise real HTTP rpcd session ACLs from the disposable LAN."""
import json
import sys
import urllib.request

if not __debug__:
    raise RuntimeError('ACL assertions disabled')

URL = 'http://192.168.100.1/ubus'
sid = '0'*32


def call(obj, method, args):
    request = {'jsonrpc': '2.0', 'id': 1, 'method': 'call', 'params': [sid, obj, method, args]}
    data = json.dumps(request).encode()
    req = urllib.request.Request(URL, data, {'Content-Type': 'application/json',
                                            'Origin': 'http://192.168.100.1'})
    with urllib.request.urlopen(req, timeout=3) as response:
        return json.load(response)


def denied(obj, method, args):
    answer = call(obj, method, args)
    assert answer.get('error', {}).get('code') in (-32002, -32000, -32001) or \
        answer.get('result', [None])[0] == 6, (obj, method)


denied('luci.campusauth', 'summary_v2', {})
login = call('session', 'login', {'username': 'cwrt_test', 'password': sys.stdin.readline().strip()})
sid = login['result'][1]['ubus_rpc_session']
for obj in ('luci.campusguard.stats', 'luci.campusauth', 'luci.multidial'):
    response = call(obj, 'summary_v2', {})['result']
    assert response[0] == 0 and set(response[1]) == {'configured', 'schema_version'}
    assert 'CWRT_CANARY' not in json.dumps(response)
for obj, method, args in [
    ('uci', 'get', {'config': 'campusauth'}), ('luci.multidial', 'status', {}),
    ('luci.campusauth', 'read_file', {'target': 'dogcom'}),
    ('luci.campusauth', 'log', {'name': 'weblogin'}),
    ('luci.campusguard', 'capture', {'seconds': 1}),
    ('luci.campusauth.secrets', 'stage_v3', {}),
    ('luci.campusguard.ops', 'confirm_protected_v3', {}),
    ('luci.campusguard.ops', 'apply_v2', {})]:
    denied(obj, method, args)
