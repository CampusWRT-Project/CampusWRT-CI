# SPDX-License-Identifier: MIT
"""Socket-free wire fixtures for the passive fingerprint probe."""

import struct
import unittest

if __package__:
    from .fingerprint_probe import parse_frame
else:
    from fingerprint_probe import parse_frame


SYN_OPTIONS = bytes.fromhex("020405b4 030307 0402 080a0000000100000000 00")
DISCOVER = bytes.fromhex("350101 0c027063 37020103 3c044d534654 3d0701001122334455")


def frame(proto, payload, frag=0x4000, tags=()):
    ethernet = bytes(12) + b"".join(struct.pack("!HH", tag, 1) for tag in tags) + b"\x08\x00"
    ip = struct.pack("!BBHHHBBHII", 0x45, 0, 20 + len(payload), 0, frag, 64, proto,
                     0, 0xc0000201, 0xc0000202)
    return ethernet + ip + payload


def syn(options=SYN_OPTIONS, flags=2, **kwargs):
    offset = ((20 + len(options)) // 4) << 4
    tcp = struct.pack("!HHIIBBHHH", 12345, 80, 1, 0, offset, flags, 65535, 0, 0)
    return frame(6, tcp + options, **kwargs)


def dhcp(options=DISCOVER + b"\xff", op=1, ports=(68, 67)):
    payload = bytes([op, 1, 6]) + bytes(233) + b"\x63\x82\x53\x63" + options
    return frame(17, struct.pack("!HHHH", *ports, 8 + len(payload), 0) + payload)


class ParseFrameTests(unittest.TestCase):
    def valid(self, packet, expected):
        record = parse_frame(packet, 1.0)
        self.assertIsNotNone(record)
        self.assertEqual(record["type"], expected)
        for size in range(len(packet)):
            self.assertIsNone(parse_frame(packet[:size], 1.0), f"{expected} truncated at {size}")
        return record

    def test_syn(self):
        for frag in (0, 0x4000):
            for tags in ((), (0x8100,), (0x88A8, 0x8100)):
                with self.subTest(frag=frag, tags=tags):
                    r = self.valid(syn(frag=frag, tags=tags), "tcp_syn")
                    self.assertIs(r["df"], bool(frag))
                    self.assertIs(r["options_valid"], True)
                    self.assertEqual(r["option_order"], ["MSS", "WSCALE", "SACK_PERM", "TS", "EOL"])
                    self.assertEqual((r["mss"], r["ws_scale"]), (1460, 7))
                    self.assertIs(r["ts_present"], True)
                    self.assertIs(r["sack_ok"], True)

    def test_invalid_options(self):
        for data in ("08020402", "02020000", "03040000", "04040000",
                     "01010108", "08010000", "080a0000"):
            with self.subTest(data=data):
                r = parse_frame(syn(bytes.fromhex(data)), 1.0)
                self.assertIs(r["options_valid"], False)
                self.assertIs(r["ts_present"], False)
                self.assertIs(r["sack_ok"], False)
                self.assertIsNone(r["mss"])
                self.assertIsNone(r["ws_scale"])
                self.assertFalse(set(r["option_order"]) - {"NOP"})

    def test_flags_and_fragments(self):
        for flags in (0x03, 0x06, 0x12):
            self.assertIsNone(parse_frame(syn(flags=flags), 1.0))
        self.assertIs(self.valid(syn(flags=0xC2), "tcp_syn")["options_valid"], True)
        for frag in (0x2000, 1):
            self.assertIsNone(parse_frame(syn(frag=frag), 1.0))

    def test_dhcp(self):
        r = self.valid(dhcp(), "dhcp")
        self.assertEqual(r["msg_type"], 1)
        self.assertEqual(r["options"], {"12": "7063", "55": "0103", "60": "4d534654",
                                        "61": "01001122334455"})
        self.valid(dhcp(b"\x35\x01\x02\xff", op=2, ports=(67, 68)), "dhcp")

    def test_repeated_option(self):
        r = self.valid(dhcp(DISCOVER + b"\x37\x01\x06\xff"), "dhcp")
        self.assertEqual(r["options"]["55"], "0103")
        self.assertEqual([p for p in r["options_all"] if p[0] == "55"],
                         [["55", "0103"], ["55", "06"]])

    def test_invalid_dhcp(self):
        for packet in (dhcp(ports=(67, 9999)), dhcp(op=0), dhcp(DISCOVER[3:] + b"\xff"),
                       dhcp(DISCOVER + b"\x37"), dhcp(DISCOVER + b"\x37\x02\x01")):
            self.assertIsNone(parse_frame(packet, 1.0))

    def test_echo(self):
        r = self.valid(frame(1, b"\x08" + bytes(7) + b"ping"), "icmp_echo")
        self.assertIs(r["df"], True)
        self.assertEqual(r["icmp_type"], 8)


if __name__ == "__main__":
    unittest.main()
