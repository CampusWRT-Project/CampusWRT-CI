#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Passive raw-socket adversarial fingerprint probe for CampusWRT E2E verification.

Captures IPv4 TCP SYN options, DHCP client fingerprint options (12/55/60/61),
and ICMP echo payloads on a target Linux interface and emits JSON Lines.
Uses Python 3 standard library only (AF_PACKET).
"""

import argparse
import json
import math
import signal
import socket
import struct
import sys
import time

STOP = False
TCP_OPTION_LENGTHS = {2: 4, 3: 3, 4: 2, 8: 10}


def _handle_signal(_signum: int, _frame: object) -> None:
    global STOP
    STOP = True


def _parse_tcp_options(opts: bytes) -> tuple:
    mss = None
    ws_scale = None
    sack_ok = False
    ts_present = False
    option_order = []
    options_valid = True
    i = 0
    n = len(opts)
    while i < n:
        kind = opts[i]
        if kind == 0:
            option_order.append("EOL")
            break
        if kind == 1:
            option_order.append("NOP")
            i += 1
            continue
        if i + 1 >= n:
            options_valid = False
            break
        olen = opts[i + 1]
        if (
            olen < 2
            or i + olen > n
            or olen != TCP_OPTION_LENGTHS.get(kind, olen)
        ):
            options_valid = False
            break
        data = opts[i + 2 : i + olen]
        if kind == 2:
            option_order.append("MSS")
            mss = struct.unpack("!H", data)[0]
        elif kind == 3:
            option_order.append("WSCALE")
            ws_scale = data[0]
        elif kind == 4:
            option_order.append("SACK_PERM")
            sack_ok = True
        elif kind == 8:
            option_order.append("TS")
            ts_present = True
        else:
            option_order.append(f"OPT_{kind}")
        i += olen
    return mss, ws_scale, sack_ok, ts_present, option_order, options_valid


def _parse_dhcp(payload: bytes) -> tuple | None:
    # BOOTP fixed header (236B) + DHCP magic cookie (4B: 63 82 53 63)
    if (
        len(payload) < 240
        or payload[0] not in (1, 2)
        or payload[236:240] != b"\x63\x82\x53\x63"
    ):
        return None
    opts = {}
    opts_all = []
    dhcp_valid = True
    msg_type = None
    i = 240
    n = len(payload)
    while i < n:
        code = payload[i]
        if code == 0:
            i += 1
            continue
        if code == 255:
            break
        if i + 1 >= n:
            dhcp_valid = False
            break
        olen = payload[i + 1]
        if i + 2 + olen > n:
            dhcp_valid = False
            break
        val = payload[i + 2 : i + 2 + olen]
        opts_all.append([str(code), val.hex()])
        if code == 53 and olen == 1:
            msg_type = val[0]
        elif code == 55:
            opts.setdefault("55", val.hex())
        elif code in (12, 60, 61):
            opts[str(code)] = val.hex()
        i += 2 + olen
    if not dhcp_valid or msg_type is None:
        return None
    return msg_type, opts, opts_all


def parse_frame(frame: bytes, ts: float) -> dict | None:
    """Return one probe record, ignoring incomplete or unsupported datagrams."""
    if len(frame) < 14:
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    ip_off = 14
    # Handle single or double 802.1Q VLAN tags if present
    while eth_type in (0x8100, 0x88A8) and len(frame) >= ip_off + 4:
        eth_type = struct.unpack("!H", frame[ip_off + 2 : ip_off + 4])[0]
        ip_off += 4
    if eth_type != 0x0800 or len(frame) < ip_off + 20:
        return None

    ver_ihl, _tos, tot_len, ipid, frag_flags, ttl, proto = struct.unpack(
        "!BBHHHBB", frame[ip_off : ip_off + 10]
    )
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    ip_end = ip_off + tot_len
    if ihl < 20 or tot_len < ihl or ip_end > len(frame):
        return None
    # We do not reassemble fragments, including the first one with MF set.
    if frag_flags & 0x3FFF:
        return None

    src_ip = socket.inet_ntoa(frame[ip_off + 12 : ip_off + 16])
    dst_ip = socket.inet_ntoa(frame[ip_off + 16 : ip_off + 20])
    l4_off = ip_off + ihl

    if proto == 6 and ip_end >= l4_off + 20:
        sport, dport, _seq, _ack, off_rsv, flags, window = struct.unpack(
            "!HHIIBBH", frame[l4_off : l4_off + 16]
        )
        # SYN without ACK, RST or FIN; allow ECN negotiation.
        if (flags & 0x17) != 0x02:
            return None
        doff = (off_rsv >> 4) * 4
        if doff < 20 or ip_end < l4_off + doff:
            return None
        mss, ws_scale, sack_ok, ts_present, option_order, options_valid = (
            _parse_tcp_options(frame[l4_off + 20 : l4_off + doff])
        )
        return {
            "type": "tcp_syn",
            "ts": round(ts, 6),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "sport": sport,
            "dport": dport,
            "window": window,
            "ws_scale": ws_scale,
            "mss": mss,
            "sack_ok": sack_ok,
            "ts_present": ts_present,
            "option_order": option_order,
            "options_valid": options_valid,
            "df": bool(frag_flags & 0x4000),
            "ttl": ttl,
            "ipid": ipid,
        }

    if proto == 17 and ip_end >= l4_off + 8:
        sport, dport, udp_len = struct.unpack(
            "!HHH", frame[l4_off : l4_off + 6]
        )
        if (sport, dport) in ((68, 67), (67, 68)):
            udp_end = l4_off + udp_len
            if udp_len < 8 or udp_end > ip_end:
                return None
            parsed = _parse_dhcp(frame[l4_off + 8 : udp_end])
            if parsed is None:
                return None
            msg_type, opts, opts_all = parsed
            return {
                "type": "dhcp",
                "ts": round(ts, 6),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "sport": sport,
                "dport": dport,
                "msg_type": msg_type,
                "options": opts,
                "options_all": opts_all,
            }
        return None

    if proto == 1 and ip_end >= l4_off + 8:
        icmp_type = frame[l4_off]
        if icmp_type in (0, 8):
            payload = frame[l4_off + 8 : ip_end]
            return {
                "type": "icmp_echo",
                "ts": round(ts, 6),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "icmp_type": icmp_type,
                "df": bool(frag_flags & 0x4000),
                "ttl": ttl,
                "ipid": ipid,
                "payload_len": len(payload),
                "payload_head": payload[:8].hex(),
            }
        return None

    return None


def main() -> int:
    """Open the capture socket and stop cleanly at the requested deadline."""
    parser = argparse.ArgumentParser(
        description="Adversarial raw-socket fingerprint probe (TCP SYN, DHCP, ICMP)"
    )
    parser.add_argument(
        "--iface", required=True, help="Interface to capture on"
    )
    parser.add_argument(
        "--out", required=True, help="Output JSON Lines file path"
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Capture duration in seconds (0 = until SIGTERM/SIGINT)",
    )
    args = parser.parse_args()
    if not math.isfinite(args.duration) or args.duration < 0:
        parser.error("--duration must be finite and nonnegative")

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    with socket.socket(
        socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003)
    ) as sock:
        sock.bind((args.iface, 0))
        sock.settimeout(0.25)
        return _capture(sock, args.out, args.duration)


def _capture(sock: socket.socket, path: str, duration: float) -> int:
    """Write JSON lines until stopped, surfacing capture failures to CI."""
    deadline = time.monotonic() + duration if duration else None
    with open(path, "w", encoding="utf-8") as fp:
        while not STOP:
            if deadline is not None and time.monotonic() >= deadline:
                break
            try:
                frame = sock.recv(65560)
            except TimeoutError:
                continue
            rec = parse_frame(frame, time.time())
            if rec is not None:
                fp.write(json.dumps(rec, separators=(",", ":")) + "\n")
                fp.flush()

    return 0


if __name__ == "__main__":
    sys.exit(main())
