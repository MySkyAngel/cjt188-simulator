"""CJ/T 188-2018 数据链路层编解码：帧、BCD、地址、时间、流式拆帧。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

from . import const as C


class FrameError(ValueError):
    """帧格式或校验错误。"""


# ================================================================ 校验
def checksum(data: bytes) -> int:
    """校验码 CS：从帧起始符 68H 到校验码之前所有字节的算术累加和，取低 8 位。"""
    return sum(data) & 0xFF


# ================================================================ BCD
def _to_decimal(value) -> Decimal:
    if isinstance(value, Decimal):
        return value
    try:
        return Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError) as exc:
        raise ValueError(f"无法解析数值: {value!r}") from exc


def bcd_digits_to_bytes(digits: str) -> bytes:
    """把偶数字符的十进制数字串转成高位在前的 BCD 字节。"""
    if len(digits) % 2:
        digits = "0" + digits
    if any(ch < "0" or ch > "9" for ch in digits):
        raise ValueError(f"非法 BCD 数字串: {digits!r}")
    return bytes(int(digits[i:i + 2], 16) for i in range(0, len(digits), 2))


def bytes_to_bcd_digits(raw: bytes) -> str:
    for b in raw:
        if (b >> 4) > 9 or (b & 0x0F) > 9:
            raise ValueError(f"非法 BCD 字节: 0x{b:02X}")
    return raw.hex().upper()


def encode_bcd(value, total_digits: int, decimals: int = 0) -> bytes:
    """数值 -> 高位在前的 BCD 字节。

    total_digits 为字段总位数（含小数位），decimals 为小数位数。
    例如 encode_bcd(1234.56, 8, 2) == b'\\x00\\x12\\x34\\x56'。
    """
    d = _to_decimal(value)
    scaled = d.scaleb(decimals).quantize(Decimal(1), rounding=ROUND_HALF_UP)
    n = int(scaled)
    if n < 0:
        raise ValueError(f"字段不能表示负数: {value!r}")
    s = str(n).rjust(total_digits, "0")
    if len(s) > total_digits:
        raise ValueError(f"数值 {value!r} 超出 {total_digits} 位 BCD 可表示范围")
    return bcd_digits_to_bytes(s)


def encode_bcd_le(value, total_digits: int, decimals: int = 0) -> bytes:
    """数值 -> 低字节在前的 BCD 字节（CJ/T 188 多字节数据域传输次序）。"""
    return encode_bcd(value, total_digits, decimals)[::-1]


def decode_bcd_le(raw: bytes, decimals: int = 0) -> Decimal:
    """低字节在前的 BCD 字节 -> Decimal。"""
    digits = bytes_to_bcd_digits(raw[::-1])
    return Decimal(int(digits)) .scaleb(-decimals) if digits else Decimal(0)


def decode_bcd_be(raw: bytes, decimals: int = 0) -> Decimal:
    digits = bytes_to_bcd_digits(raw)
    return Decimal(int(digits)).scaleb(-decimals)


def is_fill(raw: bytes, fill: int = 0xFF) -> bool:
    """判断字段是否全为填充字节（0xFF=不支持，0xEE=错误）。"""
    return len(raw) > 0 and all(b == fill for b in raw)


# ================================================================ 时间
def encode_datetime_le(dt: datetime) -> bytes:
    """实时时间 YYYYMMDDhhmmss（7 字节 BCD，低字节在前）。"""
    raw = bcd_digits_to_bytes(dt.strftime("%Y%m%d%H%M%S"))
    return raw[::-1]


def decode_datetime_le(raw: bytes) -> datetime:
    if len(raw) != 7:
        raise ValueError("实时时间字段应为 7 字节")
    digits = bytes_to_bcd_digits(raw[::-1])
    return datetime.strptime(digits, "%Y%m%d%H%M%S")


def encode_timestamp_6(dt: datetime) -> bytes:
    """密文传输用的 6 字节时间戳：ss mm hh DD MM YY（表 5）。"""
    return bytes([
        int(dt.strftime("%S"), 16),
        int(dt.strftime("%M"), 16),
        int(dt.strftime("%H"), 16),
        int(dt.strftime("%d"), 16),
        int(dt.strftime("%m"), 16),
        int(dt.strftime("%y"), 16),
    ])


def encode_single_bcd(value: int) -> bytes:
    if not 0 <= value <= 99:
        raise ValueError(f"单字节 BCD 取值越界: {value}")
    return bytes([((value // 10) << 4) | (value % 10)])


def decode_single_bcd(raw: bytes) -> int:
    if len(raw) != 1:
        raise ValueError("需要 1 字节")
    return int(bytes_to_bcd_digits(raw))


# ================================================================ 地址
def _clean_address(text: str) -> str:
    s = text.strip().replace(" ", "").replace("-", "")
    if s.lower().startswith("0x"):
        s = s[2:]
    return s


def parse_address(text: str) -> bytes:
    """14 位十进制地址（4 位厂商代码 + 10 位表号）-> 7 字节地址域 A0..A6。

    低地址在前：A0 为表号最低两位，A4 为表号最高两位，A5 为厂商代码低两位，A6 为高两位。
    """
    s = _clean_address(text)
    if len(s) == 14 and s in ("A" * 14, "a" * 14):
        return bytes([C.ADDR_BCAST_ANY]) * 7      # 全 AA：通配地址
    if len(s) == 14 and s == "9" * 14:
        return bytes([C.ADDR_BCAST_ALL]) * 7      # 全 99：广播地址
    if len(s) != 14 or not s.isdigit():
        raise ValueError(f"地址应为 14 位十进制数（4 位厂商代码 + 10 位表号）: {text!r}")
    return bytes(int(s[i:i + 2], 16) for i in range(12, -1, -2))


def format_address(addr: bytes) -> str:
    """7 字节地址域 -> 14 位十进制地址字符串。"""
    if len(addr) != 7:
        raise ValueError("地址域应为 7 字节")
    return bytes_to_bcd_digits(addr[::-1])


def split_address(address: str) -> tuple[str, str]:
    """返回 (厂商代码 4 位, 表号 10 位)。"""
    s = _clean_address(address)
    return s[:4], s[4:]


def make_address(number, manufacturer) -> str:
    """由表号和厂商代码拼出 14 位地址字符串。"""
    num = str(number).strip()
    mfr = str(manufacturer).strip()
    if not num.isdigit() or not mfr.isdigit():
        raise ValueError("表号与厂商代码必须为数字")
    if len(num) > 10 or len(mfr) > 4:
        raise ValueError("表号最多 10 位，厂商代码最多 4 位")
    return mfr.zfill(4) + num.zfill(10)


def address_match(frame_addr: bytes, meter_addr: bytes) -> bool:
    """地址匹配：0xAA 通配字节匹配任意值。"""
    if len(frame_addr) != 7 or len(meter_addr) != 7:
        return False
    return all(fa == C.ADDR_BCAST_ANY or fa == ma for fa, ma in zip(frame_addr, meter_addr))


def is_special_broadcast(addr: bytes) -> bool:
    """全 0x99 为广播地址（不要求应答）。"""
    return len(addr) == 7 and all(b == C.ADDR_BCAST_ALL for b in addr)


def is_wildcard(addr: bytes) -> bool:
    return any(b == C.ADDR_BCAST_ANY for b in addr)


# ================================================================ 帧
@dataclass
class Frame:
    meter_type: int
    address: bytes        # 7 字节 A0..A6
    control: int
    data: bytes
    raw: bytes

    @property
    def is_response(self) -> bool:
        return bool(self.control & C.RESP_FLAG)

    @property
    def is_error(self) -> bool:
        return bool(self.control & C.ERROR_FLAG)

    @property
    def is_cipher(self) -> bool:
        return bool(self.control & C.CIPHER_FLAG)

    @property
    def di(self) -> int | None:
        if len(self.data) >= 2:
            return (self.data[0] << 8) | self.data[1]
        return None

    @property
    def ser(self) -> int | None:
        if len(self.data) >= 3:
            return self.data[2]
        return None

    def to_dict(self) -> dict:
        return {
            "meter_type": self.meter_type,
            "address": format_address(self.address),
            "control": self.control,
            "di": f"{self.di:04X}" if self.di is not None else None,
            "ser": self.ser,
            "data_hex": self.data.hex(" ").upper(),
            "raw_hex": self.raw.hex(" ").upper(),
        }


def build_frame(meter_type: int, address: bytes, control: int, data: bytes = b"") -> bytes:
    """组帧：68 T A0..A6 C L DATA CS 16。"""
    if len(address) != 7:
        raise ValueError("地址域必须为 7 字节")
    if not 0 <= meter_type <= 0xFF:
        raise ValueError("仪表类型应为 1 字节")
    if not 0 <= control <= 0xFF:
        raise ValueError("控制码应为 1 字节")
    if len(data) > 0xFF:
        raise ValueError("数据域长度超过 255 字节")
    body = bytes([C.FRAME_START, meter_type]) + bytes(address) + bytes([control, len(data)]) + bytes(data)
    return body + bytes([checksum(body), C.FRAME_END])


def parse_frame(raw: bytes) -> Frame:
    """解析单个完整帧，格式/校验错误抛出 FrameError。"""
    raw = bytes(raw)
    if len(raw) < 13:
        raise FrameError("帧长度不足")
    if raw[0] != C.FRAME_START:
        raise FrameError("帧起始符不是 0x68")
    if raw[-1] != C.FRAME_END:
        raise FrameError("帧结束符不是 0x16")
    length = raw[10]
    if len(raw) != 13 + length:
        raise FrameError(f"帧长度与数据长度域不符: L={length}, 实际={len(raw) - 13}")
    cs = checksum(raw[:11 + length])
    if cs != raw[11 + length]:
        raise FrameError(f"校验和错误: 计算=0x{cs:02X}, 帧内=0x{raw[11 + length]:02X}")
    return Frame(
        meter_type=raw[1],
        address=raw[2:9],
        control=raw[9],
        data=raw[11:11 + length],
        raw=raw,
    )


def feed_stream(buf: bytearray, chunk: bytes, on_error=None) -> list[Frame]:
    """把新收到的字节追加到 buf，返回解析出的所有完整有效帧。

    - 自动跳过前导 FE 字节与无关垃圾字节；
    - 校验和/格式错误时丢弃该帧并逐字节重新同步（6.4.4：不予响应）；
    - 不完整的尾部数据保留在 buf 中等待后续字节。
    """
    buf.extend(chunk)
    frames: list[Frame] = []
    while True:
        idx = buf.find(C.FRAME_START)
        if idx < 0:
            # 没有起始符：丢弃全部（前导字节无意义）
            buf.clear()
            break
        if idx > 0:
            del buf[:idx]
        if len(buf) < 11:
            break
        length = buf[10]
        total = C.FRAME_OVERHEAD + length
        if len(buf) < total:
            break
        cand = bytes(buf[:total])
        try:
            frame = parse_frame(cand)
        except FrameError as exc:
            if on_error is not None:
                on_error(cand, exc)
            del buf[:1]          # 从下一个字节重新寻找起始符
            continue
        frames.append(frame)
        del buf[:total]
    return frames


class FrameStream:
    """基于 feed_stream 的流式拆帧器（每个连接/串口一个实例）。"""

    def __init__(self, on_error=None):
        self.buf = bytearray()
        self.on_error = on_error

    def feed(self, chunk: bytes) -> list[Frame]:
        return feed_stream(self.buf, chunk, self.on_error)


def format_hex(data: bytes) -> str:
    return " ".join(f"{b:02X}" for b in data)


def parse_hex(text: str) -> bytes:
    s = text.replace("0x", "").replace("0X", "")
    s = "".join(ch for ch in s if ch not in " \t\r\n,:-")
    if len(s) % 2:
        raise ValueError("十六进制字符串长度必须为偶数")
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"非法十六进制字符串: {text!r}") from exc