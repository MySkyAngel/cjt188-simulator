"""SM4 与数据安全性（第 7 章）单元测试。"""
from __future__ import annotations

import unittest
from datetime import datetime

from cjt188 import security, sm4
from cjt188.codec import encode_timestamp_6

KEY = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")


class SM4Test(unittest.TestCase):
    def test_standard_vector_encrypt(self):
        # GM/T 0002-2012 示例：密钥与明文相同，一次加密结果
        self.assertEqual(sm4.encrypt_block(KEY, KEY).hex(), "681edf34d206965e86b3e94f536e4246")

    def test_standard_vector_decrypt(self):
        ct = bytes.fromhex("681edf34d206965e86b3e94f536e4246")
        self.assertEqual(sm4.decrypt_block(KEY, ct), KEY)

    def test_cbc_roundtrip(self):
        iv = bytes(range(16))
        plain = bytes(range(48))
        ct = sm4.cbc_encrypt(KEY, iv, plain)
        self.assertNotEqual(ct, plain)
        self.assertEqual(sm4.cbc_decrypt(KEY, iv, ct), plain)

    def test_cbc_requires_block_multiple(self):
        with self.assertRaises(ValueError):
            sm4.cbc_encrypt(KEY, bytes(16), b"123")

    def test_pkcs7(self):
        self.assertEqual(sm4.pkcs7_pad(b""), bytes([16]) * 16)
        self.assertEqual(sm4.pkcs7_pad(b"A" * 16), b"A" * 16 + bytes([16]) * 16)
        self.assertEqual(sm4.pkcs7_pad(b"A" * 10), b"A" * 10 + bytes([6]) * 6)
        for n in (0, 1, 15, 16, 17, 31, 32):
            self.assertEqual(sm4.pkcs7_unpad(sm4.pkcs7_pad(b"x" * n)), b"x" * n)
        with self.assertRaises(ValueError):
            sm4.pkcs7_unpad(b"\x00" * 15 + b"\x00")
        with self.assertRaises(ValueError):
            sm4.pkcs7_unpad(b"A" * 10 + bytes([6]) * 5 + b"\x00")

    def test_iv_layout(self):
        # 表 4：T + A0..A6 + SER×8
        addr = bytes([1, 2, 3, 4, 5, 6, 7])
        iv = security.make_iv(0x10, addr, 0x5A)
        self.assertEqual(iv, bytes([0x10, 1, 2, 3, 4, 5, 6, 7]) + bytes([0x5A]) * 8)
        self.assertEqual(len(iv), 16)


class PayloadCryptTest(unittest.TestCase):
    def setUp(self):
        self.addr = bytes([0x01, 0, 0, 0, 0, 0x01, 0x10])
        self.now = datetime(2026, 12, 22, 15, 4, 5)

    def test_roundtrip_and_padding(self):
        payload = bytes(range(19))          # 19 字节负载
        ct = security.encrypt_payload(KEY, 0x10, self.addr, 3, self.now, payload)
        # 6 字节时间戳 + 19 字节负载 = 25 -> 填充到 32 字节
        self.assertEqual(len(ct), 32)
        self.assertEqual(security.decrypt_payload(KEY, 0x10, self.addr, 3, ct), payload)

    def test_empty_payload_still_one_block(self):
        ct = security.encrypt_payload(KEY, 0x10, self.addr, 3, self.now, b"")
        self.assertEqual(len(ct), 16)
        self.assertEqual(security.decrypt_payload(KEY, 0x10, self.addr, 3, ct), b"")

    def test_timestamp_prefix(self):
        ct = security.encrypt_payload(KEY, 0x10, self.addr, 9, self.now, b"abc")
        payload, ts = security.decrypt_payload_with_timestamp(KEY, 0x10, self.addr, 9, ct)
        self.assertEqual(payload, b"abc")
        self.assertEqual(ts, encode_timestamp_6(self.now))

    def test_wrong_key_does_not_recover_plaintext(self):
        ct = security.encrypt_payload(KEY, 0x10, self.addr, 3, self.now, b"hello")
        try:
            out = security.decrypt_payload(bytes(16), 0x10, self.addr, 3, ct)
        except ValueError:
            out = None
        self.assertNotEqual(out, b"hello")

    def test_bad_ciphertext_length(self):
        for bad in (b"", b"\x00" * 5, b"\x00" * 17):
            with self.assertRaises(ValueError):
                security.decrypt_payload(KEY, 0x10, self.addr, 3, bad)


if __name__ == "__main__":
    unittest.main()