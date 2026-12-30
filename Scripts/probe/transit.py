#!/usr/bin/env python3
"""Independent backend log, translated tuple and held/new TCP observations."""
import json
from pathlib import Path
import secrets
import socket
import socketserver
import sys
import time

DEST = ('203.0.113.10', 18080)


def serve(leg, path):
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            for line in self.rfile:
                if len(line) != 33:
                    break
                record = dict(backend=leg, nonce=line.strip().decode('ascii'),
                              source=self.client_address[0], port=self.client_address[1])
                data = (json.dumps(record) + '\n').encode()
                with open(path, 'ab', buffering=0) as log:
                    log.write(data)
                try:
                    self.wfile.write(data)
                except ConnectionError:
                    return

    class Server(socketserver.ThreadingTCPServer):
        def handle_error(self, request, client_address):
            if not isinstance(sys.exception(), ConnectionError):
                super().handle_error(request, client_address)

    with Server(DEST, Handler) as server:
        server.serve_forever()


def exchange(stream, nonce, leg):
    stream.write((nonce+'\n').encode())
    row = json.loads(stream.readline(1024))
    if (row['backend'] != leg or row['nonce'] != nonce or
            not row['source'].startswith('10.88.'+leg+'.')):
        raise ValueError('unexpected translation or backend')
    return row


def sample(leg, nonce):
    with socket.create_connection(DEST, timeout=1) as sock, sock.makefile('rwb', buffering=0) as io:
        print(json.dumps(exchange(io, nonce, leg)))


def continuity(leg, path):
    with socket.create_connection(DEST, timeout=1) as held, held.makefile('rwb', buffering=0) as io:
        with open(path, 'w', buffering=1) as log:
            while True:
                start = time.monotonic()
                for channel in ('held', 'new'):
                    try:
                        nonce = secrets.token_hex(16)
                        if channel == 'held':
                            exchange(io, nonce, leg)
                        else:
                            with socket.create_connection(DEST, timeout=.5) as fresh, \
                                    fresh.makefile('rwb', buffering=0) as f:
                                exchange(f, nonce, leg)
                        result = 'continued'
                    except TimeoutError:
                        result = 'timeout'
                    except (OSError, ValueError):
                        result = 'reset'
                    print(time.monotonic_ns(), channel, result, file=log)
                time.sleep(max(0, .25-(time.monotonic()-start)))


def verify(work, leg, nonce):
    work = Path(work)
    expected = json.loads((work/'response').read_bytes())
    assert expected['nonce'] == nonce and expected['backend'] == leg
    for name in ('lan', '1', '2'):
        trace = (work/(name+'.trace')).read_bytes()
        assert (nonce.encode() in trace) == (name in ('lan', leg))
        if name != 'lan':
            hits = [json.loads(line) for line in (work/(name+'.jsonl')).read_bytes().splitlines()
                    if nonce.encode() in line]
            assert hits == ([expected] if name == leg else [])
        if name == leg:
            peer = f"{expected['source']}.{expected['port']} > 203.0.113.10.18080"
            assert peer.encode() in trace


if __name__ == '__main__':
    {'serve': serve, 'sample': sample, 'continuity': continuity,
     'verify': verify}[sys.argv[1]](*sys.argv[2:])
