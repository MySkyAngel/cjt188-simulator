"""数据链路层编解码单元测试。"""
from __future__ import annotations

import unittest
from datetime import datetime
from decimal import Decimal

from cjt188 import const as C
from cjt188.codec import (
    FrameError,
    FrameStream,
    address_match,
    build_frame,
    checksum,
    decode_bcd_le,
    decode_datetime_le,
    encode_bcd,
    encode_bcd_le,
    encode_datetime_le,
    encode_single_bcd,
    decode_single_bcd,
    encode_timestamp_6,
    format_address,
    format_hex,
    is_special_broadcast,
    make_address,
    parse_address,
    parse_frame,
    parse_hex,
    split_address,
)
from cjt188.master import build_read_frame


class BcdTest(unittest.TestCase):
    def test_big_endian(self):
        self.assertEqual(encode_bcd("1234.56", 8, 2), bytes.fromhex("00123456"))
        self.assertEqual(encode_bcd(0, 8, 2), bytes.fromhex("00000000"))

    def test_little_endian_wire_order(self):
        self.assertEqual(encode_bcd_le("1234.56", 8, 2), bytes.fromhex("56341200"))
        self.assertEqual(decode_bcd_le(bytes.fromhex("56341200"), 2), Decimal("1234.56"))

    def test_small_values_keep_unit_byte_position(self):
        # 0.35 m³/h 瞬时流量：4 位整数 + 4 位小数 → 数字串 00003500 → 低字节在前
        self.assertEqual(encode_bcd_le("0.35", 8, 4), bytes.fromhex("00350000"))

    def test_overflow_and_negative(self):
        with self.assertRaises(ValueError):
            encode_bcd("1000000", 8, 2)
        with self.assertRaises(ValueError):
            encode_bcd("-1", 8, 2)

    def test_single_byte_day(self):
        self.assertEqual(encode_single_bcd(15), b"\x15")
        self.assertEqual(decode_single_bcd(b"\x31"), 31)
        with self.assertRaises(ValueError):
            encode_single_bcd(100)


class TimeTest(unittest.TestCase):
    def test_datetime_little_endian(self):
        dt = datetime(2026, 12, 22, 15, 4, 5)
        raw = encode_datetime_le(dt)
        self.assertEqual(raw, bytes.fromhex("05041522122620"))
        self.assertEqual(decode_datetime_le(raw), dt)

    def test_timestamp_6(self):
        dt = datetime(2026, 12, 22, 15, 4, 5)
        self.assertEqual(encode_timestamp_6(dt), bytes.fromhex("050415221226"))


class AddressTest(unittest.TestCase):
    def test_parse_format(self):
        raw = parse_address("10010000000001")
        self.assertEqual(raw, bytes([0x01, 0x00, 0x00, 0x00, 0x00, 0x01, 0x10]))
        self.assertEqual(format_address(raw), "10010000000001")

    def test_split_and_make(self):
        self.assertEqual(split_address("10010000000001"), ("1001", "0000000001"))
        self.assertEqual(make_address("1", "1001"), "10010000000001")
        self.assertEqual(make_address("1234567890", "88"), "00881234567890")

    def test_broadcast_addresses(self):
        self.assertEqual(parse_address("AA" * 7), b"\xAA" * 7)
        self.assertEqual(parse_address("9" * 14), b"\x99" * 7)
        self.assertTrue(is_special_broadcast(b"\x99" * 7))
        self.assertFalse(is_special_broadcast(b"\xaa" * 7))

    def test_match_wildcard(self):
        meter = parse_address("10010000000001")
        self.assertTrue(address_match(meter, meter))
        self.assertTrue(address_match(b"\xaa" * 7, meter))
        self.assertTrue(address_match(bytes([0xAA, 0, 0, 0, 0, 0x01, 0x10]), meter))
        self.assertFalse(address_match(parse_address("10010000000002"), meter))

    def test_invalid(self):
        with self.assertRaises(ValueError):
            parse_address("123")
        with self.assertRaises(ValueError):
            parse_address("1001000000000X")


class FrameTest(unittest.TestCase):
    def test_checksum(self):
        body = bytes.fromhex("68 10 01 00 00 00 00 01 10 01 03 90 1F 00")
        self.assertEqual(checksum(body), sum(body) & 0xFF)

    def test_build_parse_roundtrip(self):
        addr = parse_address("10010000000001")
        raw = build_frame(0x10, addr, 0x81, b"\x90\x1F\x01\x00")
        frame = parse_frame(raw)
        self.assertEqual(frame.meter_type, 0x10)
        self.assertEqual(frame.address, addr)
        self.assertEqual(frame.control, 0x81)
        self.assertEqual(frame.data, b"\x90\x1F\x01\x00")
        self.assertTrue(frame.is_response)
        self.assertEqual(frame.di, 0x901F)
        self.assertEqual(frame.ser, 1)

    def test_known_read_request_layout(self):
        # 读冷水表 901FH：68 10 A0..A6 01 03 90 1F 00 CS 16
        frame = build_read_frame(0x10, "10010000000001", 0x901F, ser=0)
        self.assertEqual(format_hex(frame),
                         "68 10 01 00 00 00 00 01 10 01 03 90 1F 00 " + format_hex(bytes([checksum(frame[:-2])])) + " 16")
        self.assertEqual(len(frame), 16)

    def test_bad_checksum_raises(self):
        raw = bytearray(build_frame(0x10, b"\x01" * 7, 0x01, b"\x90\x1F\x00"))
        raw[-2] ^= 0xFF
        with self.assertRaises(FrameError):
            parse_frame(bytes(raw))

    def test_bad_end_raises(self):
        raw = bytearray(build_frame(0x10, b"\x01" * 7, 0x01, b"\x90\x1F\x00"))
        raw[-1] = 0x17
        with self.assertRaises(FrameError):
            parse_frame(bytes(raw))

    def test_parse_hex(self):
        self.assertEqual(parse_hex("68 10 0x01"), b"\x68\x10\x01")
        with self.assertRaises(ValueError):
            parse_hex("68 1")


class FrameStreamTest(unittest.TestCase):
    def test_skips_preamble_and_garbage(self):
        raw = build_frame(0x10, b"\x01" * 7, 0x01, b"\x90\x1F\x00")
        stream = FrameStream()
        frames = stream.feed(b"\x00\xFF\xFE\xFE" + raw + b"\xFE" + raw)
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0].raw, raw)

    def test_split_delivery(self):
        raw = build_frame(0x10, b"\x01" * 7, 0x01, b"\x90\x1F\x00")
        stream = FrameStream()
        got = []
        for i in range(len(raw)):
            got.extend(stream.feed(raw[i:i + 1]))
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0].raw, raw)

    def test_bad_frame_dropped_and_resync(self):
        bad = bytearray(build_frame(0x10, b"\x01" * 7, 0x01, b"\x90\x1F\x00"))
        bad[-2] ^= 0xFF
        good = build_frame(0x10, b"\x01" * 7, 0x01, b"\x90\x1F\x01")
        errors = []
        stream = FrameStream(on_error=lambda raw, exc: errors.append((raw, exc)))
        frames = stream.feed(bytes(bad) + good)
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].raw, good)

    def test_68_inside_payload(self):
        # 数据域中出现 0x68 不应干扰拆帧
        raw = build_frame(0x10, b"\x01" * 7, 0x04, b"\xA0\x15\x00\x68\x68\x68")
        stream = FrameStream()
        self.assertEqual([f.raw for f in stream.feed(raw)], [raw])


if __name__ == "__main__":
    unittest.main()