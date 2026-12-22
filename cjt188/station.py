"""从站站台：把收到的请求帧分发给匹配的仪表，并生成应答帧。

一个 Station 可挂多块仪表（一主多从模拟），按 (仪表类型 T, 地址域) 路由。
"""
from __future__ import annotations

import logging
import threading

from . import const as C
from .codec import Frame, address_match, build_frame, format_address, format_hex, is_special_broadcast
from .model import Meter, WriteOutcome
from .security import decrypt_payload, encrypt_payload


class Station:
    def __init__(self, meters: list[Meter] | None = None, preamble: int = 4,
                 logger: logging.Logger | None = None):
        self.meters: list[Meter] = list(meters or [])
        if not (0 <= preamble <= 4):
            raise ValueError("前导字节数应为 0~4")
        self.preamble = preamble
        self.log = logger or logging.getLogger("cjt188.station")
        self._lock = threading.Lock()

    # ------------------------------------------------------------ 入口
    def handle_frame(self, frame: Frame) -> bytes | None:
        """处理一个请求帧，返回完整应答字节（含前导 FE）；无需应答时返回 None。"""
        with self._lock:
            resp = self._dispatch(frame)
        self.log.info("RX %s", format_hex(frame.raw))
        if resp is None:
            self.log.info("   └─ 不匹配/广播/无需应答，保持静默")
        else:
            self.log.info("TX %s", format_hex(resp))
        return resp

    # ------------------------------------------------------------ 内部逻辑
    def _dispatch(self, frame: Frame) -> bytes | None:
        ctrl = frame.control
        if ctrl & C.RESP_FLAG:            # 总线上其它从站的应答帧：忽略
            return None
        func = ctrl & ~C.CIPHER_FLAG
        cipher_req = bool(ctrl & C.CIPHER_FLAG)
        if func not in C.REQUEST_FUNCTIONS:
            return None

        if is_special_broadcast(frame.address):    # 全 99H 广播：只处理特殊命令，不应答
            self._handle_broadcast(frame, func, cipher_req)
            return None

        meter = self._find_meter(frame.meter_type, frame.address)
        if meter is None:
            return None

        if func in (C.CTRL_READ, C.CTRL_READ_ADDR):
            return self._handle_read(meter, frame, func, cipher_req)
        return self._handle_write(meter, frame, func, cipher_req)

    def _find_meter(self, meter_type: int, address: bytes) -> Meter | None:
        for m in self.meters:
            if m.matches(meter_type, address):
                return m
        return None

    def _frame(self, meter_type: int, address: bytes, control: int, data: bytes) -> bytes:
        raw = build_frame(meter_type, address, control, data)
        return bytes([C.PREAMBLE]) * self.preamble + raw

    def _abnormal(self, meter: Meter, func: int, ser: int) -> bytes:
        """异常应答：D6=1，D3 必须为 0（明文），数据域 = SER + 状态 ST(2 字节)。"""
        control = C.RESP_FLAG | C.ERROR_FLAG | func
        data = bytes([ser & 0xFF]) + meter.status_bytes()
        return self._frame(meter.mtype, meter.address, control, data)

    # ------------------------------------------------------------ 读
    def _handle_read(self, meter: Meter, frame: Frame, func: int, cipher_req: bool) -> bytes | None:
        data = frame.data
        if len(data) < 3:
            return None
        di = (data[0] << 8) | data[1]
        ser = data[2]
        if len(data) != 3:
            return self._abnormal(meter, func, ser)
        if cipher_req and not meter.cipher:
            return self._abnormal(meter, func, ser)

        if func == C.CTRL_READ_ADDR:
            if di != C.DI_READ_ADDRESS:
                return self._abnormal(meter, func, ser)
            payload = b""
            out_ctrl = C.RESP_FLAG | C.CTRL_READ_ADDR
        else:
            payload = meter.read_payload(di)
            if payload is None:
                return self._abnormal(meter, func, ser)
            out_ctrl = C.RESP_FLAG | C.CTRL_READ

        out_data = bytes([data[0], data[1], ser])
        if cipher_req:
            out_data += encrypt_payload(meter.key, meter.mtype, meter.address, ser, meter.now(), payload)
            out_ctrl |= C.CIPHER_FLAG
        else:
            out_data += payload
        return self._frame(meter.mtype, meter.address, out_ctrl, out_data)

    # ------------------------------------------------------------ 写
    def _handle_write(self, meter: Meter, frame: Frame, func: int, cipher_req: bool) -> bytes | None:
        data = frame.data
        if len(data) < 3:
            return None
        di = (data[0] << 8) | data[1]
        ser = data[2]
        payload = bytes(data[3:])
        addr_for_iv = meter.address          # 应答地址改变（写地址）时，IV 仍用请求时的实际地址

        if cipher_req:
            if not meter.cipher:
                return self._abnormal(meter, func, ser)
            try:
                payload = decrypt_payload(meter.key, meter.mtype, addr_for_iv, ser, payload)
            except ValueError:
                return self._abnormal(meter, func, ser)

        try:
            outcome = meter.write(func, di, payload, cipher=cipher_req)
        except (ValueError, IndexError):
            outcome = WriteOutcome(False)

        if outcome.silent:
            return None
        if not outcome.ok:
            return self._abnormal(meter, func, ser)

        out_ctrl = C.RESP_FLAG | func
        out_data = bytes([data[0], data[1], ser])
        if cipher_req:
            out_data += encrypt_payload(meter.key, meter.mtype, addr_for_iv, ser, meter.now(), outcome.payload)
            out_ctrl |= C.CIPHER_FLAG
        else:
            out_data += outcome.payload
        resp_addr = outcome.new_address or meter.address
        return self._frame(meter.mtype, resp_addr, out_ctrl, out_data)

    # ------------------------------------------------------------ 广播
    def _handle_broadcast(self, frame: Frame, func: int, cipher_req: bool) -> None:
        """全 99H 广播：当前实现支持广播校时（写标准时间 A015H），不回应答。"""
        if cipher_req or func != C.CTRL_WRITE:
            return
        data = frame.data
        if len(data) != 10:
            return
        di = (data[0] << 8) | data[1]
        if di != C.DI_WRITE_TIME:
            return
        for m in self.meters:
            if m.mtype == frame.meter_type:
                m.write(C.CTRL_WRITE, di, data[3:], cipher=False)
        self.log.info("   └─ 广播校时已应用到 %d 块仪表", sum(1 for m in self.meters if m.mtype == frame.meter_type))

    # ------------------------------------------------------------ 工具
    def describe_meters(self) -> str:
        lines = []
        for m in self.meters:
            lines.append(
                f"{m.name} | T=0x{m.mtype:02X} {C.type_name(m.mtype)} | 地址={format_address(m.address)} "
                f"| 加密={'支持' if m.cipher else '不支持'}"
            )
        return "\n".join(lines)

    def meter_by_address(self, address: str) -> Meter | None:
        for m in self.meters:
            if format_address(m.address) == address:
                return m
        return None