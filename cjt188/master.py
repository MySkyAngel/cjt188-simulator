"""主站调试工具：请求帧构造、TCP/串口收发、应答帧解析。"""
from __future__ import annotations

import socket
import time
from datetime import datetime

from . import const as C
from .const import di_bytes
from .codec import (
    Frame,
    FrameStream,
    build_frame,
    decode_bcd_le,
    decode_datetime_le,
    decode_single_bcd,
    format_address,
    format_hex,
    is_fill,
    parse_address,
)
from .security import decrypt_payload, encrypt_payload, parse_key

# ================================================================ 请求帧构造
def _addr_bytes(address) -> bytes:
    return parse_address(address) if isinstance(address, str) else bytes(address)


def build_read_frame(mtype: int, address, di: int, ser: int = 0, cipher: bool = False,
                     func: int = C.CTRL_READ) -> bytes:
    """主站读请求：68 T ADDR CTR L=03 DI0 DI1 SER CS 16。"""
    addr = _addr_bytes(address)
    ctrl = (func | C.CIPHER_FLAG) if cipher else func
    data = di_bytes(di) + bytes([ser & 0xFF])
    return build_frame(mtype, addr, ctrl, data)


def build_write_frame(mtype: int, address, di: int, payload: bytes = b"", ser: int = 0,
                      cipher: bool = False, func: int = C.CTRL_WRITE) -> bytes:
    """主站写请求（明文）：68 T ADDR CTR L=03+m DI0 DI1 SER ...payload... CS 16。"""
    addr = _addr_bytes(address)
    ctrl = (func | C.CIPHER_FLAG) if cipher else func
    data = di_bytes(di) + bytes([ser & 0xFF]) + bytes(payload)
    return build_frame(mtype, addr, ctrl, data)


def build_cipher_write_frame(mtype: int, address, di: int, plain_payload: bytes, key,
                             ser: int = 0, func: int = C.CTRL_WRITE,
                             now: datetime | None = None) -> bytes:
    """主站密文写请求：按 7.4/7.5 对负载加密（时间戳取当前时间），控制码 D3=1。"""
    addr = _addr_bytes(address)
    now = now or datetime.now()
    ct = encrypt_payload(parse_key(key), mtype, addr, ser, now, plain_payload)
    data = di_bytes(di) + bytes([ser & 0xFF]) + ct
    return build_frame(mtype, addr, func | C.CIPHER_FLAG, data)


# ================================================================ 传输
class TcpClient:
    def __init__(self, host: str, port: int, timeout: float = 1.5):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(0.1)
        self.timeout = timeout
        self._stream = FrameStream()
        self._pending: list[Frame] = []

    def transact(self, frame: bytes, timeout: float | None = None) -> list[Frame]:
        """发送一帧，等待并返回从站应答帧（收到应答帧或超时为止）。"""
        timeout = self.timeout if timeout is None else timeout
        self.sock.sendall(bytes([C.PREAMBLE]) * 2 + frame)
        deadline = time.monotonic() + timeout
        got: list[Frame] = list(self._pending)
        self._pending.clear()
        while time.monotonic() < deadline:
            if any(f.is_response for f in got):
                break
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                break
            got.extend(self._stream.feed(chunk))
        return got

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class SerialClient:
    """串口（RS-485）主站客户端，8 数据位、默认偶校验、1 停止位。"""

    def __init__(self, port: str, baud: int = 2400, parity: str = "E", timeout: float = 1.5):
        try:
            import serial  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise SystemExit("串口模式需要安装 pyserial：python -m pip install pyserial") from exc
        self.ser = serial.Serial(port=port, baudrate=baud, bytesize=8,
                                 parity=parity.upper(), stopbits=1, timeout=0.05)
        self.timeout = timeout
        self._stream = FrameStream()

    def transact(self, frame: bytes, timeout: float | None = None) -> list[Frame]:
        timeout = self.timeout if timeout is None else timeout
        self.ser.reset_input_buffer()
        self.ser.write(bytes([C.PREAMBLE]) * 2 + frame)
        self.ser.flush()
        deadline = time.monotonic() + timeout
        got: list[Frame] = []
        while time.monotonic() < deadline:
            chunk = self.ser.read(self.ser.in_waiting or 1)
            if chunk:
                got.extend(self._stream.feed(chunk))
                if any(f.is_response for f in got):
                    break
        return got

    def close(self) -> None:
        try:
            self.ser.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


# ================================================================ 应答帧解析
FIELD_WIDTH = {
    "num5": 5, "flow5": 5, "temp3": 3, "press3": 3, "hours3": 3,
    "dt": 7, "st": 2, "price3": 3, "usage3": 3, "amt4": 4, "hex": 1, "day": 1,
}

SPEC_901F_FLOW = [
    ("当前累积流量", "num5"), ("结算日累积流量", "num5"), ("实时时间", "dt"), ("状态ST", "st"),
]
SPEC_901F_HEAT = [
    ("结算日热量", "num5"), ("当前热量", "num5"), ("热功率", "num5"), ("瞬时流量", "flow5"),
    ("累积流量", "num5"), ("供水温度(℃)", "temp3"), ("回水温度(℃)", "temp3"),
    ("累积工作时间(h)", "hours3"), ("实时时间", "dt"), ("状态ST", "st"),
]
SPEC_911F_FLOW = [
    ("当前累积流量", "num5"), ("结算日累积流量", "num5"), ("瞬时流量", "flow5"),
    ("温度(℃)", "temp3"), ("压力(kPa)", "temp3"), ("累积工作时间(h)", "hours3"),
    ("实时时间", "dt"), ("状态ST", "st"),
]
SPEC_911F_HEAT = [
    ("结算日热量", "num5"), ("结算日冷量", "num5"), ("当前热量", "num5"), ("当前冷量", "num5"),
    ("热功率", "num5"), ("瞬时流量", "flow5"), ("累积流量", "num5"),
    ("供水温度(℃)", "temp3"), ("回水温度(℃)", "temp3"),
    ("供水压力(kPa)", "press3"), ("回水压力(kPa)", "press3"),
    ("累积工作时间(h)", "hours3"), ("实时时间", "dt"), ("状态ST", "st"),
]
SPEC_FREEZE_FLOW = [
    ("冻结时间", "dt"), ("累积流量", "num5"), ("瞬时流量", "flow5"),
    ("温度(℃)", "temp3"), ("压力(kPa)", "press3"),
]
SPEC_FREEZE_HEAT = [
    ("冻结时间", "dt"), ("热量", "num5"), ("冷量", "num5"), ("热功率", "num5"),
    ("瞬时流量", "flow5"), ("累积流量", "num5"),
    ("供水温度(℃)", "temp3"), ("回水温度(℃)", "temp3"),
    ("供水压力(kPa)", "press3"), ("回水压力(kPa)", "press3"),
]
SPEC_D2_HEAT = [("结算日热量", "num5"), ("结算日冷量", "num5"), ("累积流量", "num5")]
SPEC_8102 = [
    ("价格一", "price3"), ("用量一", "usage3"), ("价格二", "price3"),
    ("用量二", "usage3"), ("价格三", "price3"),
]
SPEC_8105 = [
    ("购买序号", "hex"), ("本次购入金额(元)", "amt4"), ("累计购入金额(元)", "amt4"),
    ("剩余金额(元)", "amt4"), ("状态ST", "st"),
]

_CTRL_NAMES = {
    C.CTRL_READ: "读数据", C.CTRL_READ_ADDR: "读地址", C.CTRL_WRITE: "写数据",
    C.CTRL_WRITE_ADDR: "写地址", C.CTRL_SYNC: "写机电同步",
}


def control_name(ctrl: int) -> str:
    base = ctrl & ~C.RESP_FLAG & ~C.ERROR_FLAG & ~C.CIPHER_FLAG
    name = _CTRL_NAMES.get(base, f"未知功能(0x{base:02X})")
    if ctrl & C.RESP_FLAG:
        text = f"从站{('异常' if ctrl & C.ERROR_FLAG else '正常')}应答-{name}"
    else:
        text = f"主站请求-{name}"
    if ctrl & C.CIPHER_FLAG:
        text += "（密文）"
    return text


def describe_status(st: bytes) -> str:
    if len(st) < 2:
        return "长度不足"
    b0, b1 = st[0], st[1]
    parts = [
        "阀门:" + ("关" if b0 & 0x01 else "开"),
        "阀门状态:" + ("异常" if b0 & 0x02 else "正常"),
        "电池:" + ("欠压" if b0 & 0x04 else "正常"),
    ]
    vendor = b0 >> 3
    if vendor:
        parts.append(f"厂商位(D7~D3)=0b{vendor:05b}")
    parts.append(f"状态第二字节=0x{b1:02X}")
    return "，".join(parts)


def _decode_field(kind: str, raw: bytes) -> str:
    if kind in ("num5", "flow5"):
        if is_fill(raw):
            return "不支持(FF)"
        if is_fill(raw[:4]):
            return f"不支持(FF)，单位=0x{raw[4]:02X}"
        decimals = 2 if kind == "num5" else 4
        value = decode_bcd_le(raw[:4], decimals)
        unit = C.UNITS.get(raw[4], f"0x{raw[4]:02X}")
        return f"{value} {unit}"
    if kind in ("temp3", "press3", "hours3"):
        if is_fill(raw):
            return "不支持(FF)"
        if is_fill(raw, 0xEE):
            return "错误(EE)"
        decimals = 0 if kind == "hours3" else 2
        return f"{decode_bcd_le(raw, decimals)}"
    if kind == "dt":
        if is_fill(raw):
            return "不支持(FF)"
        return decode_datetime_le(raw).strftime("%Y-%m-%d %H:%M:%S")
    if kind == "st":
        return f"{raw.hex(' ').upper()}（{describe_status(raw)}）"
    if kind == "price3":
        return f"{'不支持(FF)' if is_fill(raw) else str(decode_bcd_le(raw, 2)) + ' 元'}"
    if kind == "usage3":
        return f"{'不支持(FF)' if is_fill(raw) else str(decode_bcd_le(raw, 0))}"
    if kind == "amt4":
        return f"{'不支持(FF)' if is_fill(raw) else str(decode_bcd_le(raw, 2)) + ' 元'}"
    if kind == "hex":
        return f"0x{raw[0]:02X}"
    if kind == "day":
        return f"{decode_single_bcd(raw)} 日"
    return raw.hex(" ").upper()


def _spec_for(mtype: int, di: int):
    try:
        kind = C.meter_kind(mtype)
    except ValueError:
        kind = "flow"
    if di == C.DI_READ_PRICE:
        return SPEC_8102
    if di == C.DI_READ_SETTLE_DAY:
        return [("结算日", "day")]
    if di == C.DI_READ_READ_DAY:
        return [("抄表日", "day")]
    if di == C.DI_READ_PURCHASE:
        return SPEC_8105
    if di == C.DI_READ_ADDRESS:
        return []
    if di == C.DI_READ_METER_DATA_1:
        return SPEC_901F_FLOW if kind == "flow" else SPEC_901F_HEAT
    if di == C.DI_READ_METER_DATA_2:
        return SPEC_911F_FLOW if kind == "flow" else SPEC_911F_HEAT
    if C.DI_HISTORY_1_PREFIX <= di <= C.DI_HISTORY_1_PREFIX + 0x0B:
        return [("结算日累积流量/热量", "num5")]
    if C.DI_HISTORY_2_PREFIX <= di <= C.DI_HISTORY_2_PREFIX + 0xFF:
        return [("结算日累积流量", "num5")] if kind == "flow" else SPEC_D2_HEAT
    if C.DI_TIMED_FREEZE_PREFIX <= di <= C.DI_TIMED_FREEZE_PREFIX + 0xFF:
        return SPEC_FREEZE_FLOW if kind == "flow" else SPEC_FREEZE_HEAT
    if C.DI_INSTANT_FREEZE_PREFIX <= di <= C.DI_INSTANT_FREEZE_PREFIX + 0xFF:
        return SPEC_FREEZE_FLOW if kind == "flow" else SPEC_FREEZE_HEAT
    # 写操作的正常应答（表 16）
    if di in (C.DI_WRITE_PRICE, C.DI_WRITE_VALVE, C.DI_WRITE_SYNC_1, C.DI_WRITE_SYNC_2):
        return [("状态ST", "st")]
    if di == C.DI_WRITE_PURCHASE:
        return [("购买序号", "hex"), ("本次购入金额(元)", "amt4")]
    if 0xA000 <= di <= 0xA1FF:
        return []
    return None


def describe_frame(frame: Frame, key=None) -> str:
    """把一帧解析为多行可读文本（主站/从站方向自动识别）。"""
    lines = [
        f"[{'从站应答' if frame.is_response else '主站请求'}] {format_hex(frame.raw)}",
        f"  仪表类型 T = 0x{frame.meter_type:02X}（{C.type_name(frame.meter_type)}），"
        f"地址 = {format_address(frame.address)}，控制码 C = 0x{frame.control:02X}（{control_name(frame.control)}），"
        f"数据长度 L = 0x{len(frame.data):02X}({len(frame.data)})",
    ]
    if not frame.is_response:
        return "\n".join(lines)

    if frame.is_error:
        if len(frame.data) >= 3:
            data = frame.data
            lines.append(f"  异常应答：数据标识 DI = {data[0]:02X} {data[1]:02X}，序列号 SER = {data[2]}")
            if len(data) >= 5:
                lines.append(f"  状态 ST = {data[3:5].hex(' ').upper()}（{describe_status(data[3:5])}）")
        return "\n".join(lines)

    if frame.di is None:
        return "\n".join(lines)
    data = frame.data
    di = (data[0] << 8) | data[1]
    ser = data[2] if len(data) >= 3 else None
    payload = bytes(data[3:])
    lines.append(f"  数据标识 DI = {di:04X}H（{C.di_name(di)}），序列号 SER = {ser}")

    if frame.is_cipher:
        if key is None:
            lines.append(f"  密文负载({len(payload)} 字节) = {format_hex(payload)}（提供 --key 可解密解析）")
            return "\n".join(lines)
        try:
            payload = decrypt_payload(parse_key(key), frame.meter_type, frame.address, ser, payload)
            lines.append("  密文已按 SM4-CBC 解密")
        except Exception as exc:
            lines.append(f"  解密失败: {exc}")
            return "\n".join(lines)

    spec = _spec_for(frame.meter_type, di)
    if spec is None:
        lines.append(f"  负载({len(payload)} 字节) = {format_hex(payload)}")
        return "\n".join(lines)
    expected = sum(FIELD_WIDTH[k] for _, k in spec)
    if expected != len(payload):
        lines.append(f"  负载长度与规格不符（期望 {expected}，实际 {len(payload)}）: {format_hex(payload)}")
        return "\n".join(lines)
    offset = 0
    for name, kind in spec:
        width = FIELD_WIDTH[kind]
        raw = payload[offset:offset + width]
        offset += width
        lines.append(f"  {name}: {_decode_field(kind, raw)}")
    return "\n".join(lines)