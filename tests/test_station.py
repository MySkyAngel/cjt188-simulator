"""从站业务逻辑测试：报文格式、长度、读写、密文、异常应答、多表路由。"""
from __future__ import annotations

import unittest
from datetime import datetime, timedelta
from decimal import Decimal

from cjt188 import const as C
from cjt188.codec import (
    decode_bcd_le,
    decode_datetime_le,
    encode_bcd_le,
    encode_datetime_le,
    encode_single_bcd,
    parse_address,
    parse_frame,
)
from cjt188.master import (
    build_cipher_write_frame,
    build_read_frame,
    build_write_frame,
    describe_frame,
)
from cjt188.model import Meter
from cjt188.security import decrypt_payload, decrypt_payload_with_timestamp, encrypt_payload
from cjt188.station import Station

FIXED = datetime(2026, 12, 22, 15, 4, 5)
WATER_ADDR = "10010000000001"
HEAT_ADDR = "10010000000002"
GAS_ADDR = "10010000000003"

# 901FH 冷水表（默认参数）应答数据域黄金样本
GOLDEN_901F_WATER = bytes.fromhex(
    "90 1F 01 "
    "56 34 12 00 2C "      # 当前累积流量 1234.56 m³
    "00 00 12 00 2C "      # 结算日累积流量 1200.00 m³
    "05 04 15 22 12 26 20 "  # 实时时间 2026-12-22 15:04:05
    "00 00"                # 状态 ST
)


def num5(value: str, unit: int = C.UNIT_M3) -> bytes:
    return encode_bcd_le(value, 8, 2) + bytes([unit])


class StationTestBase(unittest.TestCase):
    def setUp(self):
        self.water = Meter({"type": 0x10, "address": WATER_ADDR, "name": "冷水表"}, clock=lambda: FIXED)
        self.heat = Meter({"type": 0x22, "address": HEAT_ADDR, "name": "热量表"}, clock=lambda: FIXED)
        self.gas = Meter({"type": 0x30, "address": GAS_ADDR, "name": "燃气表"}, clock=lambda: FIXED)
        self.station = Station([self.water, self.heat, self.gas], preamble=4)

    # ---- 辅助 ----
    def exchange(self, req: bytes, expect: bool = True):
        resp = self.station.handle_frame(parse_frame(req))
        if resp is None:
            self.assertFalse(expect, "期望收到应答，但从站保持静默")
            return None
        self.assertTrue(expect, "期望从站静默，但收到了应答")
        self.assertEqual(resp[:4], b"\xfe" * 4, "应答前导应为 4 个 FE")
        return parse_frame(resp[4:])

    def read(self, mtype, addr, di, ser=1, func=C.CTRL_READ, cipher=False):
        return self.exchange(build_read_frame(mtype, addr, di, ser=ser, func=func, cipher=cipher))

    # ============================================================ 读：报文与长度
    def test_901f_water_golden_bytes(self):
        resp = self.read(0x10, WATER_ADDR, 0x901F, ser=1)
        self.assertEqual(resp.control, 0x81)
        self.assertEqual(resp.meter_type, 0x10)
        self.assertEqual(resp.address, parse_address(WATER_ADDR))
        self.assertEqual(resp.data, GOLDEN_901F_WATER)
        self.assertEqual(len(resp.data), 0x16)
        self.assertEqual(len(resp.raw), 13 + 0x16)

    def test_911f_water_fields(self):
        resp = self.read(0x10, WATER_ADDR, 0x911F, ser=2)
        self.assertEqual(resp.control, 0x81)
        self.assertEqual(len(resp.data), 0x24)
        d = resp.data
        self.assertEqual(d[:3], bytes.fromhex("91 1F 02"))
        self.assertEqual(decode_bcd_le(d[3:7], 2), Decimal("1234.56"))
        self.assertEqual(d[7], C.UNIT_M3)
        self.assertEqual(decode_bcd_le(d[8:12], 2), Decimal("1200.00"))
        self.assertEqual(decode_bcd_le(d[13:17], 4), Decimal("0.35"))   # 瞬时流量
        self.assertEqual(d[17], C.UNIT_M3H)
        self.assertEqual(decode_bcd_le(d[18:21], 2), Decimal("18.50"))  # 温度
        self.assertEqual(decode_bcd_le(d[21:24], 2), Decimal("210.00"))  # 压力
        self.assertEqual(decode_bcd_le(d[24:27], 0), Decimal("8760"))   # 累积工作时间
        self.assertEqual(decode_datetime_le(d[27:34]), FIXED)
        self.assertEqual(d[34:36], b"\x00\x00")

    def test_901f_heat_length_and_fields(self):
        resp = self.read(0x22, HEAT_ADDR, 0x901F, ser=3)
        self.assertEqual(resp.control, 0x81)
        self.assertEqual(len(resp.data), 0x2E)
        d = resp.data
        self.assertEqual(d[:3], bytes.fromhex("90 1F 03"))
        self.assertEqual(decode_bcd_le(d[3:7], 2), Decimal("320.00"))    # 结算日热量
        self.assertEqual(d[7], C.UNIT_GJ)
        self.assertEqual(decode_bcd_le(d[8:12], 2), Decimal("325.50"))   # 当前热量
        self.assertEqual(decode_bcd_le(d[13:17], 2), Decimal("4.20"))    # 热功率
        self.assertEqual(d[17], C.UNIT_KW)
        self.assertEqual(decode_bcd_le(d[18:22], 4), Decimal("0.35"))    # 瞬时流量
        self.assertEqual(decode_bcd_le(d[23:27], 2), Decimal("1234.56"))  # 累积流量
        self.assertEqual(decode_bcd_le(d[28:31], 2), Decimal("55.00"))   # 供水温度
        self.assertEqual(decode_bcd_le(d[31:34], 2), Decimal("42.00"))   # 回水温度
        self.assertEqual(decode_bcd_le(d[34:37], 0), Decimal("8760"))    # 累积工作时间
        self.assertEqual(decode_datetime_le(d[37:44]), FIXED)
        self.assertEqual(d[44:46], b"\x00\x00")

    def test_911f_heat_length(self):
        resp = self.read(0x22, HEAT_ADDR, 0x911F, ser=4)
        self.assertEqual(len(resp.data), 0x3E)
        d = resp.data
        self.assertEqual(decode_bcd_le(d[3:7], 2), Decimal("320.00"))     # 结算日热量
        self.assertEqual(decode_bcd_le(d[8:12], 2), Decimal("0.00"))      # 结算日冷量
        self.assertEqual(decode_bcd_le(d[13:17], 2), Decimal("325.50"))   # 当前热量
        self.assertEqual(decode_bcd_le(d[18:22], 2), Decimal("0.00"))     # 当前冷量
        self.assertEqual(decode_bcd_le(d[23:27], 2), Decimal("4.20"))     # 热功率
        self.assertEqual(decode_bcd_le(d[28:32], 4), Decimal("0.35"))     # 瞬时流量
        self.assertEqual(decode_bcd_le(d[33:37], 2), Decimal("1234.56"))  # 累积流量
        self.assertEqual(decode_bcd_le(d[38:41], 2), Decimal("55.00"))    # 供水温度
        self.assertEqual(decode_bcd_le(d[41:44], 2), Decimal("42.00"))    # 回水温度
        self.assertEqual(decode_bcd_le(d[44:47], 2), Decimal("320.00"))   # 供水压力
        self.assertEqual(decode_bcd_le(d[47:50], 2), Decimal("180.00"))   # 回水压力
        self.assertEqual(decode_bcd_le(d[50:53], 0), Decimal("8760"))     # 累积工作时间
        self.assertEqual(decode_datetime_le(d[53:60]), FIXED)
        self.assertEqual(d[60:62], b"\x00\x00")

    def test_common_read_di_lengths(self):
        cases = [
            (0x10, WATER_ADDR, 0x8102, 0x12),
            (0x10, WATER_ADDR, 0x8103, 0x04),
            (0x10, WATER_ADDR, 0x8104, 0x04),
            (0x10, WATER_ADDR, 0x8105, 0x12),
            (0x10, WATER_ADDR, 0xD120, 0x08),
            (0x10, WATER_ADDR, 0xD12B, 0x08),
            (0x10, WATER_ADDR, 0xD200, 0x08),
            (0x10, WATER_ADDR, 0xD300, 0x1A),
            (0x10, WATER_ADDR, 0xD400, 0x1A),
            (0x22, HEAT_ADDR, 0xD120, 0x08),
            (0x22, HEAT_ADDR, 0xD200, 0x12),
            (0x22, HEAT_ADDR, 0xD300, 0x2F),
            (0x22, HEAT_ADDR, 0xD400, 0x2F),
            (0x30, GAS_ADDR, 0x901F, 0x16),
            (0x30, GAS_ADDR, 0x911F, 0x24),
        ]
        for mtype, addr, di, expected_l in cases:
            with self.subTest(di=f"{di:04X}"):
                resp = self.read(mtype, addr, di, ser=7)
                self.assertEqual(resp.control, 0x81)
                self.assertEqual(len(resp.data), expected_l)

    def test_unavailable_freeze_index_returns_abnormal(self):
        resp = self.read(0x10, WATER_ADDR, 0xD3FF, ser=8)
        self.assertEqual(resp.control, 0xC1)
        self.assertEqual(len(resp.data), 3)
        self.assertEqual(resp.data[0], 8)
        self.assertEqual(resp.data[1:], b"\x00\x00")

    def test_history_value(self):
        resp = self.read(0x10, WATER_ADDR, 0xD120, ser=1)   # X=0 → 上 1 月
        self.assertEqual(resp.data[:3], bytes.fromhex("D1 20 01"))
        self.assertEqual(decode_bcd_le(resp.data[3:7], 2), Decimal("1224.56"))  # 1234.56-10
        self.assertEqual(resp.data[7], C.UNIT_M3)

    def test_freeze_timed_data(self):
        resp = self.read(0x10, WATER_ADDR, 0xD300, ser=2)
        d = resp.data
        self.assertEqual(d[:3], bytes.fromhex("D3 00 02"))
        self.assertEqual(decode_datetime_le(d[3:10]), FIXED)
        self.assertEqual(decode_bcd_le(d[10:14], 2), Decimal("1234.56"))
        self.assertEqual(d[14], C.UNIT_M3)
        self.assertEqual(decode_bcd_le(d[15:19], 4), Decimal("0.35"))
        self.assertEqual(decode_bcd_le(d[20:23], 2), Decimal("18.50"))
        self.assertEqual(decode_bcd_le(d[23:26], 2), Decimal("210.00"))
        self.assertEqual(len(d), 0x1A)

    def test_price_settle_and_purchase_read(self):
        r = self.read(0x10, WATER_ADDR, 0x8102, ser=1)
        self.assertEqual(len(r.data), 0x12)
        self.assertEqual(decode_bcd_le(r.data[3:6], 2), Decimal("3.20"))
        self.assertEqual(decode_bcd_le(r.data[6:9], 0), Decimal("50"))
        self.assertEqual(decode_bcd_le(r.data[9:12], 2), Decimal("3.80"))
        self.assertEqual(decode_bcd_le(r.data[12:15], 0), Decimal("80"))
        self.assertEqual(decode_bcd_le(r.data[15:18], 2), Decimal("4.50"))

        r = self.read(0x10, WATER_ADDR, 0x8103, ser=2)
        self.assertEqual(r.data[3:], b"\x01")
        r = self.read(0x10, WATER_ADDR, 0x8104, ser=2)
        self.assertEqual(r.data[3:], b"\x01")

        r = self.read(0x10, WATER_ADDR, 0x8105, ser=3)
        self.assertEqual(len(r.data), 0x12)
        self.assertEqual(r.data[3], 1)                                    # 购买序号
        self.assertEqual(decode_bcd_le(r.data[4:8], 2), Decimal("0.00"))   # 本次购入金额
        self.assertEqual(decode_bcd_le(r.data[12:16], 2), Decimal("50.00"))  # 剩余金额
        self.assertEqual(r.data[16:18], b"\x00\x00")

    # ============================================================ 读地址 / 地址匹配
    def test_read_address_with_wildcard(self):
        resp = self.read(0x10, "AA" * 7, 0x810A, ser=5, func=C.CTRL_READ_ADDR)
        self.assertEqual(resp.control, 0x83)
        self.assertEqual(resp.address, parse_address(WATER_ADDR))
        self.assertEqual(resp.data, bytes.fromhex("81 0A 05"))
        self.assertEqual(len(resp.data), 3)

    def test_read_address_partial_wildcard(self):
        # A0、A1 为通配，其余字节与表地址一致
        addr = bytes([0xAA, 0xAA, 0x00, 0x00, 0x00, 0x01, 0x10])
        resp = self.exchange(build_read_frame(0x10, addr, 0x810A, ser=1, func=C.CTRL_READ_ADDR))
        self.assertEqual(resp.control, 0x83)
        self.assertEqual(resp.address, parse_address(WATER_ADDR))

    def test_read_address_wrong_di_abnormal(self):
        resp = self.read(0x10, WATER_ADDR, 0x901F, ser=6, func=C.CTRL_READ_ADDR)
        self.assertEqual(resp.control, 0xC3)
        self.assertEqual(resp.data[0], 6)

    def test_wrong_address_or_type_silent(self):
        self.exchange(build_read_frame(0x10, "10010000000009", 0x901F), expect=False)
        self.exchange(build_read_frame(0x10, HEAT_ADDR, 0x901F), expect=False)
        self.exchange(build_read_frame(0x22, WATER_ADDR, 0x901F), expect=False)

    def test_response_frame_ignored(self):
        # 总线上其它从站的应答帧（D7=1）不应引发应答
        resp = self.read(0x10, WATER_ADDR, 0x901F, ser=1)
        self.exchange(resp.raw, expect=False)

    # ============================================================ 异常应答
    def test_unknown_di_abnormal(self):
        resp = self.read(0x10, WATER_ADDR, 0x9999, ser=9)
        self.assertEqual(resp.control, 0xC1)
        self.assertEqual(resp.data, bytes([9, 0x00, 0x00]))

    def test_bad_read_length_abnormal(self):
        data = bytes.fromhex("90 1F 05 00")            # L=4，读请求应为 3
        body = bytes([0x68, 0x10]) + parse_address(WATER_ADDR) + bytes([0x01, 4]) + data
        req = body + bytes([sum(body) & 0xFF, 0x16])
        resp = self.exchange(req)
        self.assertEqual(resp.control, 0xC1)
        self.assertEqual(resp.data[0], 5)

    def test_cipher_request_when_unsupported(self):
        meter = Meter({"type": 0x10, "address": WATER_ADDR, "cipher": False}, clock=lambda: FIXED)
        station = Station([meter], preamble=0)
        resp = parse_frame(station.handle_frame(parse_frame(
            build_read_frame(0x10, WATER_ADDR, 0x901F, ser=1, cipher=True))))
        self.assertEqual(resp.control, 0xC1)          # 异常应答必须明文，D3=0
        self.assertFalse(resp.is_cipher)
        self.assertEqual(resp.data, bytes([1, 0, 0]))

    def test_abnormal_is_plaintext_even_for_cipher_request(self):
        # 密文请求 + 未知 DI：异常应答 D3 必须为 0
        resp = self.read(0x10, WATER_ADDR, 0x9999, ser=3, cipher=True)
        self.assertEqual(resp.control, 0xC1)
        self.assertFalse(resp.is_cipher)
        self.assertEqual(len(resp.data), 3)

    # ============================================================ 密文
    def test_cipher_read_901f(self):
        resp = self.read(0x10, WATER_ADDR, 0x901F, ser=9, cipher=True)
        self.assertEqual(resp.control, 0x89)
        self.assertTrue(resp.is_cipher)
        self.assertEqual(resp.data[:3], bytes.fromhex("90 1F 09"))
        ct = resp.data[3:]
        self.assertEqual(len(ct), 32)                   # 6+19=25 → 32
        self.assertEqual(len(resp.data), 0x23)
        payload = decrypt_payload(self.water.key, 0x10, self.water.address, 9, ct)
        self.assertEqual(payload, GOLDEN_901F_WATER[3:])
        # 明文应答与密文应答解密结果一致
        plain = self.read(0x10, WATER_ADDR, 0x901F, ser=9)
        self.assertEqual(plain.data[3:], payload)

    def test_cipher_read_timestamp(self):
        resp = self.read(0x10, WATER_ADDR, 0x911F, ser=2, cipher=True)
        ct = resp.data[3:]
        self.assertEqual(len(ct) % 16, 0)
        payload, ts = decrypt_payload_with_timestamp(self.water.key, 0x10, self.water.address, 2, ct)
        self.assertEqual(ts.hex(), "050415221226")
        plain = self.read(0x10, WATER_ADDR, 0x911F, ser=2)
        self.assertEqual(payload, plain.data[3:])

    def test_cipher_read_address(self):
        resp = self.read(0x10, WATER_ADDR, 0x810A, ser=4, func=C.CTRL_READ_ADDR, cipher=True)
        self.assertEqual(resp.control, 0x8B)
        ct = resp.data[3:]
        self.assertEqual(len(ct), 16)
        self.assertEqual(decrypt_payload(self.water.key, 0x10, self.water.address, 4, ct), b"")

    def test_cipher_write_purchase(self):
        payload = bytes([2]) + encode_bcd_le("12.34", 8, 2)
        req = build_cipher_write_frame(0x10, WATER_ADDR, 0xA013, payload, self.water.key, ser=6, now=FIXED)
        resp = self.exchange(req)
        self.assertEqual(resp.control, 0x8C)
        self.assertEqual(resp.data[:3], bytes.fromhex("A0 13 06"))
        ct = resp.data[3:]
        self.assertEqual(decrypt_payload(self.water.key, 0x10, self.water.address, 6, ct), payload)
        self.assertEqual(self.water.purchase["this_amount"], Decimal("12.34"))

    def test_cipher_write_with_wrong_key_abnormal(self):
        wrong = bytes(16)
        req = build_cipher_write_frame(0x10, WATER_ADDR, 0xA013, b"\x02" + bytes(4), wrong, ser=6, now=FIXED)
        resp = self.exchange(req)
        self.assertEqual(resp.control, 0xC4)
        self.assertFalse(resp.is_cipher)
        self.assertEqual(len(resp.data), 3)

    def test_change_key_must_be_cipher(self):
        old_key = self.water.key
        new_key = bytes.fromhex("FFEEDDCCBBAA99887766554433221100")
        plain_payload = new_key + old_key
        # 明文写修改密钥 → 异常
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA107, plain_payload, ser=1))
        self.assertEqual(resp.control, 0xC4)
        self.assertEqual(self.water.key, old_key)
        # 密文写 → 成功，应答同样为密文（控制码 D3=1），用新密钥加密
        req = build_cipher_write_frame(0x10, WATER_ADDR, 0xA107, plain_payload, old_key, ser=11, now=FIXED)
        resp = self.exchange(req)
        self.assertEqual(resp.control, 0x8C)
        self.assertEqual(resp.data[:3], bytes.fromhex("A1 07 0B"))
        self.assertEqual(self.water.key, new_key)
        ct = resp.data[3:]
        self.assertEqual(len(ct), 16)                   # 空负载：时间戳 6 + PKCS7 10 字节 = 1 个分组
        self.assertEqual(decrypt_payload(new_key, 0x10, self.water.address, 11, ct), b"")
        # 用新密钥密文读成功
        resp = self.read(0x10, WATER_ADDR, 0x901F, ser=12, cipher=True)
        self.assertEqual(resp.control, 0x89)
        self.assertEqual(decrypt_payload(new_key, 0x10, self.water.address, 12, resp.data[3:]), GOLDEN_901F_WATER[3:])

    # ============================================================ 写操作
    def test_write_time_and_read_back(self):
        target = datetime(2025, 6, 1, 8, 9, 10)
        req = build_write_frame(0x10, WATER_ADDR, 0xA015, encode_datetime_le(target), ser=1)
        resp = self.exchange(req)
        self.assertEqual(resp.control, 0x84)
        self.assertEqual(resp.data, bytes.fromhex("A0 15 01"))
        self.assertEqual(self.water.now(), target)
        r = self.read(0x10, WATER_ADDR, 0x901F, ser=2)
        self.assertEqual(decode_datetime_le(r.data[13:20]), target)

    def test_write_time_invalid_bcd_abnormal(self):
        req = build_write_frame(0x10, WATER_ADDR, 0xA015, b"\xFF" * 7, ser=1)
        resp = self.exchange(req)
        self.assertEqual(resp.control, 0xC4)
        self.assertEqual(resp.data[0], 1)

    def test_write_valve_control(self):
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA017, b"\x99", ser=5))
        self.assertEqual(resp.control, 0x84)
        self.assertEqual(len(resp.data), 5)
        self.assertEqual(resp.data[:3], bytes.fromhex("A0 17 05"))
        self.assertEqual(resp.data[3:5], b"\x01\x00")     # 阀关位
        self.assertFalse(self.water.valve_open)
        r = self.read(0x10, WATER_ADDR, 0x901F, ser=6)
        self.assertEqual(r.data[20:22], b"\x01\x00")
        # 开阀
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA017, b"\x55", ser=7))
        self.assertEqual(resp.data[3:5], b"\x00\x00")
        self.assertTrue(self.water.valve_open)
        # 非法操作字
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA017, b"\x11", ser=8))
        self.assertEqual(resp.control, 0xC4)

    def test_write_settle_and_read_day(self):
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA011, encode_single_bcd(15), ser=1))
        self.assertEqual(resp.control, 0x84)
        self.assertEqual(resp.data, bytes.fromhex("A0 11 01"))
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA012, encode_single_bcd(28), ser=2))
        self.assertEqual(resp.control, 0x84)
        self.assertEqual(self.read(0x10, WATER_ADDR, 0x8103).data[3:], b"\x15")
        self.assertEqual(self.read(0x10, WATER_ADDR, 0x8104).data[3:], b"\x28")
        # 非法日期 0
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA011, b"\x00", ser=3))
        self.assertEqual(resp.control, 0xC4)

    def test_write_purchase_and_read(self):
        payload = bytes([2]) + encode_bcd_le("12.34", 8, 2)
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA013, payload, ser=3))
        self.assertEqual(resp.control, 0x84)
        self.assertEqual(resp.data, bytes.fromhex("A0 13 03") + payload)
        self.assertEqual(len(resp.data), 0x08)
        r = self.read(0x10, WATER_ADDR, 0x8105, ser=4)
        self.assertEqual(r.data[3], 2)
        self.assertEqual(decode_bcd_le(r.data[4:8], 2), Decimal("12.34"))
        self.assertEqual(decode_bcd_le(r.data[8:12], 2), Decimal("12.34"))
        self.assertEqual(decode_bcd_le(r.data[12:16], 2), Decimal("37.66"))

    def test_write_price_table_and_read(self):
        payload = (
            encode_bcd_le("2.50", 6, 2) + encode_bcd_le("10", 6, 0)
            + encode_bcd_le("3.00", 6, 2) + encode_bcd_le("20", 6, 0)
            + encode_bcd_le("4.00", 6, 2) + encode_single_bcd(15)
        )
        self.assertEqual(len(payload), 0x10)
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA010, payload, ser=4))
        self.assertEqual(resp.control, 0x84)
        self.assertEqual(len(resp.data), 0x05)
        self.assertEqual(resp.data[3:5], b"\x00\x00")
        r = self.read(0x10, WATER_ADDR, 0x8102, ser=5)
        self.assertEqual(decode_bcd_le(r.data[3:6], 2), Decimal("2.50"))
        self.assertEqual(decode_bcd_le(r.data[6:9], 0), Decimal("10"))
        self.assertEqual(decode_bcd_le(r.data[9:12], 2), Decimal("3.00"))
        self.assertEqual(decode_bcd_le(r.data[15:18], 2), Decimal("4.00"))
        # 长度错误
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA010, payload[:-1], ser=6))
        self.assertEqual(resp.control, 0xC4)

    def test_write_sync_1(self):
        payload = num5("500.00")                                  # 总长 08H：3+5
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA016, payload, ser=8, func=C.CTRL_SYNC))
        self.assertEqual(resp.control, 0x96)
        self.assertEqual(len(resp.data), 5)
        self.assertEqual(resp.data[:3], bytes.fromhex("A0 16 08"))
        self.assertEqual(resp.data[3:5], b"\x00\x00")
        self.assertEqual(self.water.total, Decimal("500.00"))
        r = self.read(0x10, WATER_ADDR, 0x901F, ser=9)
        self.assertEqual(decode_bcd_le(r.data[3:7], 2), Decimal("500.00"))

    def test_write_sync_2_flow(self):
        payload = num5("800.00") + encode_bcd_le("300", 6, 0)
        self.assertEqual(len(payload), 0x08)                      # 总长 0BH：3+8
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA116, payload, ser=8, func=C.CTRL_SYNC))
        self.assertEqual(resp.control, 0x96)
        self.assertEqual(resp.data[:3], bytes.fromhex("A1 16 08"))
        self.assertEqual(self.water.total, Decimal("800.00"))
        self.assertEqual(self.water.work_hours, Decimal("300"))

    def test_write_sync_2_heat(self):
        payload = num5("800.00") + num5("400.00", C.UNIT_GJ) + num5("5.00", C.UNIT_GJ) + encode_bcd_le("300", 6, 0)
        self.assertEqual(len(payload), 0x12)                      # 总长 15H：3+18
        resp = self.exchange(build_write_frame(0x22, HEAT_ADDR, 0xA116, payload, ser=8, func=C.CTRL_SYNC))
        self.assertEqual(resp.control, 0x96)
        self.assertEqual(resp.data[:3], bytes.fromhex("A1 16 08"))
        self.assertEqual(self.heat.total, Decimal("800.00"))
        self.assertEqual(self.heat.current_heat, Decimal("400.00"))
        self.assertEqual(self.heat.current_cool, Decimal("5.00"))
        self.assertEqual(self.heat.work_hours, Decimal("300"))

    def test_write_address(self):
        new_addr = parse_address("10010000000099")
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA018, new_addr, ser=3, func=C.CTRL_WRITE_ADDR))
        self.assertEqual(resp.control, 0x95)
        self.assertEqual(resp.address, new_addr)                   # 应答使用新地址
        self.assertEqual(resp.data, bytes.fromhex("A0 18 03"))
        self.exchange(build_read_frame(0x10, WATER_ADDR, 0x901F), expect=False)
        r = self.read(0x10, "10010000000099", 0x901F, ser=4)
        self.assertEqual(r.control, 0x81)
        self.assertEqual(r.address, new_addr)

    def test_factory_enable_once_and_silence(self):
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA019, b"", ser=1))
        self.assertEqual(resp.control, 0x84)
        self.assertEqual(resp.data, bytes.fromhex("A0 19 01"))
        # 第二次出厂启用 → 异常
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA019, b"", ser=2))
        self.assertEqual(resp.control, 0xC4)
        # 出厂启用后写地址、写机电同步不再响应
        self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA018, parse_address("10010000000088"),
                                        ser=3, func=C.CTRL_WRITE_ADDR), expect=False)
        self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA016, num5("1.00"), ser=4, func=C.CTRL_SYNC), expect=False)

    def test_calibration_comm_freeze_alarm_writes(self):
        for di, payload in [
            (0xA101, b""), (0xA102, b""), (0xA103, b"\x10"), (0xA104, b"\x30\x02\x01\x01"),
            (0xA105, num5("5.00")), (0xA106, encode_bcd_le("20.00", 8, 2)),
        ]:
            with self.subTest(di=f"{di:04X}"):
                resp = self.exchange(build_write_frame(0x10, WATER_ADDR, di, payload, ser=1))
                self.assertEqual(resp.control, 0x84)
                self.assertEqual(resp.data[:3], bytes([di >> 8, di & 0xFF, 1]))
        self.assertTrue(self.water.calibration_mode is False)
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA101, b"", ser=2))
        self.assertTrue(self.water.calibration_mode)
        self.assertEqual(self.water.comm_feature, 0x10)
        # 非法速率特征字
        resp = self.exchange(build_write_frame(0x10, WATER_ADDR, 0xA103, b"\x03", ser=3))
        self.assertEqual(resp.control, 0xC4)

    # ============================================================ 广播
    def test_broadcast_time_no_response(self):
        target = datetime(2025, 1, 2, 3, 4, 5)
        req = build_write_frame(0x10, "9" * 14, 0xA015, encode_datetime_le(target), ser=9)
        self.exchange(req, expect=False)
        self.assertEqual(self.water.now(), target)
        self.assertNotEqual(self.heat.now(), target)      # 只作用于同类型仪表

    # ============================================================ 热量表 T=20H / 21H
    def test_heat_only_meter_cold_fields_ff(self):
        meter = Meter({"type": 0x20, "address": HEAT_ADDR}, clock=lambda: FIXED)
        st = Station([meter], preamble=0)
        resp = parse_frame(st.handle_frame(parse_frame(build_read_frame(0x20, HEAT_ADDR, 0x911F, ser=1))))
        self.assertEqual(resp.control, 0x81)
        self.assertEqual(resp.meter_type, 0x20)
        self.assertEqual(resp.data[8:13], b"\xff" * 5)     # 结算日冷量
        self.assertEqual(resp.data[18:23], b"\xff" * 5)    # 当前冷量
        self.assertNotEqual(resp.data[3:8], b"\xff" * 5)   # 结算日热量正常

    def test_cool_only_meter_heat_fields_ff(self):
        meter = Meter({"type": 0x21, "address": HEAT_ADDR}, clock=lambda: FIXED)
        st = Station([meter], preamble=0)
        resp = parse_frame(st.handle_frame(parse_frame(build_read_frame(0x21, HEAT_ADDR, 0x901F, ser=1))))
        self.assertEqual(resp.control, 0x81)
        self.assertEqual(resp.data[3:8], b"\xff" * 5)      # 结算日热量
        self.assertEqual(resp.data[8:13], b"\xff" * 5)     # 当前热量
        self.assertNotEqual(resp.data[13:18], b"\xff" * 5)  # 热功率

    # ============================================================ 多表路由
    def test_multi_meter_routing(self):
        r = self.read(0x30, GAS_ADDR, 0x901F, ser=1)
        self.assertEqual(r.address, parse_address(GAS_ADDR))
        self.assertEqual(r.control, 0x81)
        self.assertEqual(len(r.data), 0x16)
        r = self.read(0x22, HEAT_ADDR, 0x901F, ser=2)
        self.assertEqual(r.address, parse_address(HEAT_ADDR))
        self.assertEqual(len(r.data), 0x2E)

    # ============================================================ 参数与工具
    def test_status_bits(self):
        meter = Meter({
            "type": 0x10, "address": WATER_ADDR,
            "values": {"valve_open": False, "valve_fault": True, "battery_low": True,
                       "vendor_status": 0b10101, "vendor_status2": 0x5A},
        }, clock=lambda: FIXED)
        self.assertEqual(meter.status_bytes(), bytes([0x01 | 0x02 | 0x04 | (0b10101 << 3), 0x5A]))

    def test_preamble_configurable(self):
        station = Station([self.water], preamble=0)
        resp = station.handle_frame(parse_frame(build_read_frame(0x10, WATER_ADDR, 0x901F)))
        self.assertEqual(resp[0], 0x68)
        station = Station([self.water], preamble=2)
        resp = station.handle_frame(parse_frame(build_read_frame(0x10, WATER_ADDR, 0x901F)))
        self.assertEqual(resp[:2], b"\xfe\xfe")
        self.assertEqual(resp[2], 0x68)
        with self.assertRaises(ValueError):
            Station([self.water], preamble=5)

    def test_describe_frame_output(self):
        resp = self.read(0x10, WATER_ADDR, 0x901F, ser=1)
        text = describe_frame(resp)
        self.assertIn("当前累积流量: 1234.56 m³", text)
        self.assertIn("实时时间: 2026-12-22 15:04:05", text)
        # 密文应答 + 密钥解密显示
        resp = self.read(0x10, WATER_ADDR, 0x901F, ser=2, cipher=True)
        text = describe_frame(resp, key=self.water.key)
        self.assertIn("已按 SM4-CBC 解密", text)
        self.assertIn("当前累积流量: 1234.56 m³", text)
        self.assertIn("密文负载", describe_frame(resp))

    def test_cli_args_parse_di_and_type(self):
        from cjt188.cli import parse_type_arg
        from cjt188.const import parse_di
        self.assertEqual(parse_type_arg("0x22"), 0x22)
        self.assertEqual(parse_type_arg("heat"), 0x20)
        self.assertEqual(parse_di("901F"), 0x901F)
        self.assertEqual(parse_di("0xD12X"), 0xD120)
        self.assertEqual(parse_di("读计量数据1"), 0x901F)


class SimClockTest(unittest.TestCase):
    def test_simulated_water_consumption(self):
        now = [FIXED]
        meter = Meter({"type": 0x10, "address": WATER_ADDR, "simulate": {"flow_m3h": 1.0}}, clock=lambda: now[0])
        now[0] = FIXED + timedelta(minutes=30)
        payload = meter.read_payload(0x901F)
        self.assertEqual(decode_bcd_le(payload[0:4], 2), Decimal("1235.06"))
        payload2 = meter.read_payload(0x911F)
        self.assertEqual(decode_bcd_le(payload2[10:14], 4), Decimal("1.0"))

    def test_simulated_heat_accumulation(self):
        now = [FIXED]
        meter = Meter({"type": 0x22, "address": HEAT_ADDR, "simulate": {"flow_m3h": 1.0}}, clock=lambda: now[0])
        now[0] = FIXED + timedelta(hours=1)
        payload = meter.read_payload(0x901F)
        # 热功率 = 1.0 m³/h × 13 K × 1.163 = 15.12 kW
        self.assertEqual(decode_bcd_le(payload[10:14], 2), Decimal("15.12"))
        self.assertEqual(payload[14], C.UNIT_KW)
        # 当前热量 325.50 + 15.12×1h×0.0036 = 325.554 → 325.55
        self.assertEqual(decode_bcd_le(payload[5:9], 2), Decimal("325.55"))

    def test_simulated_speed_multiplier(self):
        """时间倍速：实时 5 秒 × 3600 = 模拟 5 小时，1 m³/h 累加 5 m³。"""
        now = [FIXED]
        meter = Meter({"type": 0x10, "address": WATER_ADDR,
                       "simulate": {"flow_m3h": 1.0, "speed_x": 3600}}, clock=lambda: now[0])
        now[0] = FIXED + timedelta(seconds=5)
        payload = meter.read_payload(0x901F)
        self.assertEqual(decode_bcd_le(payload[0:4], 2), Decimal("1239.56"))
        self.assertEqual(meter.simulate_speed, Decimal("3600"))

    def test_write_time_changes_clock(self):
        now = [FIXED]
        meter = Meter({"type": 0x10, "address": WATER_ADDR}, clock=lambda: now[0])
        st = Station([meter], preamble=0)
        target = datetime(2025, 6, 1, 8, 9, 10)
        resp = st.handle_frame(parse_frame(build_write_frame(0x10, WATER_ADDR, 0xA015, encode_datetime_le(target), ser=1)))
        frame = parse_frame(resp)
        self.assertEqual(frame.control, 0x84)
        self.assertEqual(meter.now(), target)
        # 固定时钟源前进后，偏移依然生效
        now[0] = FIXED + timedelta(seconds=10)
        self.assertEqual(meter.now(), target + timedelta(seconds=10))


if __name__ == "__main__":
    unittest.main()