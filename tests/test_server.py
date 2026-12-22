"""TCP 传输层集成测试：拆帧、多客户端、多帧粘连、密文、静默。"""
from __future__ import annotations

import socket
import time
import unittest
from datetime import datetime
from decimal import Decimal

from cjt188.codec import (
    FrameStream,
    decode_bcd_le,
    decode_datetime_le,
    parse_frame,
)
from cjt188.master import (
    TcpClient,
    build_cipher_write_frame,
    build_read_frame,
)
from cjt188.model import Meter
from cjt188.security import decrypt_payload
from cjt188.server import TcpServer
from cjt188.station import Station

FIXED = datetime(2026, 12, 22, 15, 4, 5)
WATER_ADDR = "10010000000001"
HEAT_ADDR = "10010000000002"


@unittest.skipUnless(hasattr(socket, "socket"), "需要 socket 支持")
class TcpServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.water = Meter({"type": 0x10, "address": WATER_ADDR}, clock=lambda: FIXED)
        cls.heat = Meter({"type": 0x22, "address": HEAT_ADDR}, clock=lambda: FIXED)
        cls.station = Station([cls.water, cls.heat], preamble=4)
        cls.server = TcpServer("127.0.0.1", 0, cls.station)
        cls.port = cls.server.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()

    def recv_frames(self, sock: socket.socket, count: int = 1, timeout: float = 1.0):
        sock.settimeout(0.05)
        stream = FrameStream()
        frames = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(frames) < count:
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                break
            frames.extend(stream.feed(chunk))
        return frames

    def test_read_over_tcp(self):
        with TcpClient("127.0.0.1", self.port, timeout=1.0) as client:
            frames = client.transact(build_read_frame(0x10, WATER_ADDR, 0x901F, ser=1))
            self.assertEqual(len(frames), 1)
            f = frames[0]
            self.assertEqual(f.control, 0x81)
            self.assertEqual(decode_bcd_le(f.data[3:7], 2), Decimal("1234.56"))
            self.assertEqual(decode_datetime_le(f.data[13:20]), FIXED)

            frames = client.transact(build_read_frame(0x22, HEAT_ADDR, 0x901F, ser=2))
            self.assertEqual(len(frames), 1)
            self.assertEqual(frames[0].meter_type, 0x22)
            self.assertEqual(len(frames[0].data), 0x2E)

    def test_byte_by_byte_split(self):
        req = build_read_frame(0x10, WATER_ADDR, 0x901F, ser=3)
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as sock:
            for b in b"\xfe\xfe" + req:
                sock.sendall(bytes([b]))
                time.sleep(0.002)
            frames = self.recv_frames(sock, count=1)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].control, 0x81)
        self.assertEqual(frames[0].ser, 3)

    def test_two_requests_concatenated(self):
        req1 = build_read_frame(0x10, WATER_ADDR, 0x901F, ser=1)
        req2 = build_read_frame(0x22, HEAT_ADDR, 0x911F, ser=2)
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as sock:
            sock.sendall(req1 + req2)
            frames = self.recv_frames(sock, count=2, timeout=1.5)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0].meter_type, 0x10)
        self.assertEqual(frames[1].meter_type, 0x22)
        self.assertEqual(frames[1].ser, 2)

    def test_bad_checksum_gets_no_reply(self):
        raw = bytearray(build_read_frame(0x10, WATER_ADDR, 0x901F, ser=4))
        raw[-2] ^= 0x55
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as sock:
            sock.sendall(bytes(raw))
            frames = self.recv_frames(sock, count=1, timeout=0.4)
        self.assertEqual(frames, [])

    def test_wrong_address_silent(self):
        with TcpClient("127.0.0.1", self.port, timeout=0.3) as client:
            frames = client.transact(build_read_frame(0x10, "10010000000099", 0x901F))
        self.assertEqual(frames, [])

    def test_multiple_clients(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as s1, \
                socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as s2:
            s1.sendall(build_read_frame(0x10, WATER_ADDR, 0x901F, ser=5))
            s2.sendall(build_read_frame(0x22, HEAT_ADDR, 0x901F, ser=6))
            f1 = self.recv_frames(s1, count=1)
            f2 = self.recv_frames(s2, count=1)
        self.assertEqual(len(f1), 1)
        self.assertEqual((f1[0].meter_type, f1[0].ser), (0x10, 5))
        self.assertEqual(len(f2), 1)
        self.assertEqual((f2[0].meter_type, f2[0].ser), (0x22, 6))

    def test_cipher_roundtrip_over_tcp(self):
        with TcpClient("127.0.0.1", self.port, timeout=1.0) as client:
            frames = client.transact(build_read_frame(0x10, WATER_ADDR, 0x901F, ser=9, cipher=True))
            self.assertEqual(len(frames), 1)
            f = frames[0]
            self.assertEqual(f.control, 0x89)
            payload = decrypt_payload(self.water.key, 0x10, self.water.address, 9, f.data[3:])
            self.assertEqual(decode_bcd_le(payload[0:4], 2), Decimal("1234.56"))

            # 密文写：关闭阀门
            req = build_cipher_write_frame(0x10, WATER_ADDR, 0xA017, b"\x99", self.water.key, ser=10, now=FIXED)
            frames = client.transact(req)
            self.assertEqual(frames[0].control, 0x8C)
            st = decrypt_payload(self.water.key, 0x10, self.water.address, 10, frames[0].data[3:])
            self.assertEqual(st[0], 0x01)
            # 恢复开阀，避免影响后续用例
            self.water.valve_open = True

    def test_abnormal_reply_over_tcp(self):
        with TcpClient("127.0.0.1", self.port, timeout=1.0) as client:
            frames = client.transact(build_read_frame(0x10, WATER_ADDR, 0x1234, ser=7))
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].control, 0xC1)
        self.assertEqual(frames[0].data, bytes([7, 0, 0]))

    def test_preamble_count(self):
        # 应答含 4 个 FE 前导：直接看原始字节
        with socket.create_connection(("127.0.0.1", self.port), timeout=2.0) as sock:
            sock.sendall(build_read_frame(0x10, WATER_ADDR, 0x901F, ser=1))
            sock.settimeout(1.0)
            raw = sock.recv(4096)
        self.assertTrue(raw.startswith(b"\xfe" * 4 + b"\x68"), raw[:8].hex())
        frame = parse_frame(raw[4:])
        self.assertEqual(frame.control, 0x81)


if __name__ == "__main__":
    unittest.main()