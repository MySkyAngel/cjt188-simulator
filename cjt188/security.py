"""CJ/T 188-2018 第 7 章 数据安全性的组合逻辑。

加密流程（7.4 / 7.5）：
1. 取数据域 DATA 中除 DI、SER 之外的部分作为明文负载；
2. 明文负载前补 6 字节当前时间戳（ss mm hh DD MM YY 的 BCD 码）；
3. 按 PKCS#7 填充到 16 字节整数倍；
4. SM4-CBC 加密，IV = T + A0..A6 + SER×8；
5. 用密文替换负载，并更新数据长度域 L 与校验码 CS。
"""
from __future__ import annotations

from datetime import datetime

from .codec import encode_timestamp_6
from .sm4 import cbc_decrypt, cbc_encrypt, pkcs7_pad, pkcs7_unpad

TIMESTAMP_LEN = 6


def make_iv(meter_type: int, address: bytes, ser: int) -> bytes:
    """初始化向量：1 字节仪表类型 T + 7 字节地址域 A0..A6 + 8 字节重复的序列号 SER。"""
    if len(address) != 7:
        raise ValueError("地址域必须为 7 字节")
    return bytes([meter_type]) + bytes(address) + bytes([ser & 0xFF]) * 8


def parse_key(key) -> bytes:
    """把 32 位十六进制字符串或 bytes 统一为 16 字节密钥。"""
    if isinstance(key, (bytes, bytearray)):
        if len(key) != 16:
            raise ValueError("密钥必须为 16 字节")
        return bytes(key)
    s = str(key).strip().replace(" ", "").replace("0x", "").replace("0X", "")
    if len(s) != 32:
        raise ValueError("十六进制密钥长度必须为 32 个字符（16 字节）")
    return bytes.fromhex(s)


def encrypt_payload(key: bytes, meter_type: int, address: bytes, ser: int,
                    now: datetime, payload: bytes) -> bytes:
    """把应答负载（DI、SER 之后的部分）加密为密文。"""
    iv = make_iv(meter_type, address, ser)
    plain = pkcs7_pad(encode_timestamp_6(now) + bytes(payload))
    return cbc_encrypt(parse_key(key), iv, plain)


def decrypt_payload(key: bytes, meter_type: int, address: bytes, ser: int,
                    ciphertext: bytes) -> bytes:
    """把密文解密为负载明文（去时间戳、去填充）。"""
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("密文长度必须为 16 字节的正整数倍")
    iv = make_iv(meter_type, address, ser)
    plain = pkcs7_unpad(cbc_decrypt(parse_key(key), iv, bytes(ciphertext)))
    if len(plain) < TIMESTAMP_LEN:
        raise ValueError("解密结果长度不足以包含时间戳")
    return plain[TIMESTAMP_LEN:]


def decrypt_payload_with_timestamp(key: bytes, meter_type: int, address: bytes, ser: int,
                                   ciphertext: bytes) -> tuple[bytes, bytes]:
    """返回 (负载明文, 6 字节时间戳原文)。"""
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("密文长度必须为 16 字节的正整数倍")
    iv = make_iv(meter_type, address, ser)
    plain = pkcs7_unpad(cbc_decrypt(parse_key(key), iv, bytes(ciphertext)))
    if len(plain) < TIMESTAMP_LEN:
        raise ValueError("解密结果长度不足以包含时间戳")
    return plain[TIMESTAMP_LEN:], plain[:TIMESTAMP_LEN]