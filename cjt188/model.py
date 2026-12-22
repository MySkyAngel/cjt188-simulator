"""从站仪表模型：状态量、计量数据模拟、读/写数据标识处理。

约定（与 CJ/T 188-2018 表 10 / 表 16 / 表 19 / 表 20 对应）：
- 流量类（水表 10H~19H、燃气表 30H~39H、自定义 40H~49H）使用 "flow" 报文族；
- 热量表（20H~29H）使用 "heat" 报文族；T=20H 只计热量（冷量字段传 FF），
  T=21H 只计冷量（热量字段传 FF），T=22H 冷热都计；
- 数值字段统一采用 8 位 BCD（6 位整数 + 2 位小数），低字节在前，末尾 1 字节单位代号；
- 不支持的数据项传全 FFH。
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal, ROUND_HALF_UP
from typing import Callable

from . import const as C
from .codec import (
    address_match,
    bytes_to_bcd_digits,
    decode_bcd_le,
    decode_bcd_be,
    decode_datetime_le,
    decode_single_bcd,
    encode_bcd_le,
    encode_datetime_le,
    encode_single_bcd,
    format_address,
    parse_address,
)
from .security import parse_key

FF5 = b"\xFF" * 5
_D0 = Decimal("0")
_D001 = Decimal("0.01")


def _dec(v) -> Decimal:
    return v if isinstance(v, Decimal) else Decimal(str(v))


def _clamp(v: Decimal, digits: int, decimals: int) -> Decimal:
    maxv = Decimal(10) ** (digits - decimals) - Decimal(1).scaleb(-decimals)
    v = _dec(v)
    if v < 0:
        return _D0
    if v > maxv:
        return maxv
    return v


@dataclass
class FreezeSnapshot:
    ts: datetime
    total: Decimal = _D0
    instant_flow: Decimal = _D0
    temperature: Decimal = _D0
    pressure: Decimal = _D0
    heat: Decimal = _D0
    cool: Decimal = _D0
    heat_power: Decimal = _D0
    supply_temp: Decimal = _D0
    return_temp: Decimal = _D0
    supply_pressure: Decimal = _D0
    return_pressure: Decimal = _D0


@dataclass
class WriteOutcome:
    ok: bool
    payload: bytes = b""                 # 应答数据域中 DI、SER 之后的内容
    new_address: bytes | None = None     # 写地址成功后的新地址
    silent: bool = False                 # True=不回应答（如出厂启用后的写地址/机电同步）


@dataclass
class Record:
    code: int
    data: bytes


class Meter:
    """单个 CJ/T 188 从站（一块仪表）的完整行为。"""

    VALUE_DEFAULTS = {
        "total": "1234.56",             # 累积流量 m³
        "settle_total": "1200.00",      # 结算日累积流量 m³
        "instant_flow": "0.35",         # 瞬时流量 m³/h
        "temperature": "18.50",         # 温度 ℃
        "pressure": "210.00",           # 压力 kPa
        "work_hours": "8760",           # 累积工作时间 h
        "settle_heat": "320.00",        # 结算日热量 GJ
        "current_heat": "325.50",       # 当前热量 GJ
        "heat_power": "4.20",           # 热功率 kW
        "supply_temp": "55.00",         # 供水温度 ℃
        "return_temp": "42.00",         # 回水温度 ℃
        "settle_cool": "0.00",          # 结算日冷量 GJ
        "current_cool": "0.00",         # 当前冷量 GJ
        "supply_pressure": "320.00",    # 供水压力 kPa
        "return_pressure": "180.00",    # 回水压力 kPa
        "settle_day": 1,                # 结算日 DD
        "read_day": 1,                  # 抄表日 DD
        "valve_open": True,
        "valve_fault": False,
        "battery_low": False,
        "vendor_status": 0,             # 状态字第一字节 D3~D7（0~31）
        "vendor_status2": 0,            # 状态字第二字节（厂商定义）
        "price_enable_day": 1,
        "alarm_volume": "5.00",
        "alarm_amount": "20.00",
        "monthly_usage": "10",          # 合成历史数据时每月递减量（m³ 或 GJ）
        "factory_enabled": False,
    }

    def __init__(self, cfg: dict | None = None, clock: Callable[[], datetime] | None = None):
        cfg = dict(cfg or {})
        values = dict(cfg.get("values") or {})
        # 允许把 values 中的键平铺在 cfg 顶层
        meta = {"name", "type", "address", "key", "cipher", "simulate", "values"}
        for k, v in cfg.items():
            if k not in meta and k in self.VALUE_DEFAULTS:
                values.setdefault(k, v)

        # ---- 身份 ----
        mtype_raw = cfg.get("type", C.DEFAULT_TYPE)
        if isinstance(mtype_raw, str):
            s = mtype_raw.strip()
            self.mtype = int(s, 0) if s.lower().startswith("0x") else int(s, 16)
        else:
            self.mtype = int(mtype_raw)
        if not (0x10 <= self.mtype <= 0x4F):
            raise ValueError(f"仪表类型超出标准范围(0x10~0x4F): 0x{self.mtype:02X}")
        self.kind = C.meter_kind(self.mtype)

        addr_text = str(cfg.get("address", C.DEFAULT_ADDRESS))
        self.address = parse_address(addr_text)
        self.name = cfg.get("name") or f"{C.type_name(self.mtype)}-{format_address(self.address)}"

        self.key = parse_key(cfg.get("key", C.DEFAULT_KEY))
        self.cipher = bool(cfg.get("cipher", True))

        # ---- 时钟 ----
        self._fixed_clock = clock
        self._offset = timedelta(0)
        self._last_tick: datetime | None = self.now()

        # ---- 数值 ----
        def val(key):
            return values.get(key, self.VALUE_DEFAULTS[key])

        self.total = _dec(val("total"))
        self.settle_total = _dec(val("settle_total"))
        self.instant_flow = _dec(val("instant_flow"))
        self.temperature = _dec(val("temperature"))
        self.pressure = _dec(val("pressure"))
        self.work_hours = _dec(val("work_hours"))
        self.settle_heat = _dec(val("settle_heat"))
        self.current_heat = _dec(val("current_heat"))
        self.heat_power = _dec(val("heat_power"))
        self.supply_temp = _dec(val("supply_temp"))
        self.return_temp = _dec(val("return_temp"))
        self.settle_cool = _dec(val("settle_cool"))
        self.current_cool = _dec(val("current_cool"))
        self.supply_pressure = _dec(val("supply_pressure"))
        self.return_pressure = _dec(val("return_pressure"))
        self.work_hours = _dec(val("work_hours"))

        self.settle_day = int(val("settle_day"))
        self.read_day = int(val("read_day"))
        self.valve_open = bool(val("valve_open"))
        self.valve_fault = bool(val("valve_fault"))
        self.battery_low = bool(val("battery_low"))
        self.vendor_status = int(val("vendor_status")) & 0x1F
        self.vendor_status2 = int(val("vendor_status2")) & 0xFF
        self.price_enable_day = int(val("price_enable_day"))
        self.alarm_volume = _dec(val("alarm_volume"))
        self.alarm_amount = _dec(val("alarm_amount"))
        self.monthly_usage = _dec(val("monthly_usage"))
        self.factory_enabled = bool(val("factory_enabled"))

        # 价格表：[(价格 元/单位, 用量 单位), ...] 最多 3 档
        price = values.get("price") or [["3.20", "50"], ["3.80", "80"], ["4.50", "0"]]
        self.price = [(_dec(p[0]), _dec(p[1])) for p in price][:3]
        while len(self.price) < 3:
            self.price.append((_D0, _D0))

        purchase = values.get("purchase") or {}
        self.purchase = {
            "seq": int(purchase.get("seq", 1)),
            "this_amount": _dec(purchase.get("this_amount", "0.00")),
            "total_amount": _dec(purchase.get("total_amount", "0.00")),
            "remaining": _dec(purchase.get("remaining", "50.00")),
        }

        self.calibration_mode = False
        self.comm_feature = 0x08        # 默认 2400bps 特征字
        self.freeze_param = b"\x00\x00\x00\x00"
        self.records: list[Record] = []  # 预留扩展
        self._lock = threading.RLock()

        # 计量模拟：simulate.flow_m3h（流速 m³/h）与 simulate.speed_x（时间倍速，默认 1=实时）
        sim = cfg.get("simulate") or {}
        sim_flow = sim.get("flow_m3h", cfg.get("simulate_flow_m3h", 0))
        self.simulate_flow = _dec(sim_flow)
        sim_speed = _dec(sim.get("speed_x", cfg.get("simulate_speed_x", 1)))
        self.simulate_speed = sim_speed if sim_speed > 0 else Decimal(1)

        # 合成历史/冻结数据（初始化时按当前时间生成）
        self._build_history_and_freezes(self.now())

    # ============================================================ 时钟
    def _base_now(self) -> datetime:
        if self._fixed_clock is not None:
            return self._fixed_clock()
        return datetime.now()

    def now(self) -> datetime:
        return (self._base_now() + self._offset).replace(microsecond=0)

    def set_time(self, dt: datetime) -> None:
        self._offset = dt.replace(microsecond=0) - self._base_now().replace(microsecond=0)
        self._last_tick = self.now()

    # ============================================================ 计量模拟
    def tick(self) -> None:
        """按 simulate.flow_m3h 与 simulate.speed_x 累计用量（流速为 0 表示静态模拟）。

        - 用量累加：dt_h = 实际经过小时数 × 时间倍速，累积量 = 流速(m³/h) × dt_h；
          实时（倍速 1）时 1 m³/h = 每秒 0.0002778 m³ = 每分钟 0.01667 m³ = 每小时 1 m³。
        - 时间倍速（speed_x）用于测试加速：例如 3600 倍时 1 m³/h 每秒累加 1 m³。
        可在任意线程调用：GUI 定时器会周期调用它驱动实时累加，服务线程处理读写请求时也会调用。
        """
        with self._lock:
            if self.simulate_flow <= 0:
                return
            now = self.now()
            if self._last_tick is None:
                self._last_tick = now
                return
            elapsed_h = _dec((now - self._last_tick).total_seconds()) / Decimal(3600)
            self._last_tick = now
            if elapsed_h <= 0:
                return
            dt_h = elapsed_h * self.simulate_speed
            vol = self.simulate_flow * dt_h
            self.total = min(self.total + vol, Decimal("999999.99"))
            self.instant_flow = self.simulate_flow
            self.work_hours = min(self.work_hours + dt_h, Decimal("999999"))
            if self.kind == "heat":
                delta_t = max(_D0, self.supply_temp - self.return_temp)
                # Q(kW) ≈ 流量(m³/h) × ΔT(K) × 1.163
                power = (self.simulate_flow * delta_t * Decimal("1.163")).quantize(_D001, rounding=ROUND_HALF_UP)
                self.heat_power = min(power, Decimal("999999.99"))
                add_gj = self.heat_power * dt_h * Decimal("0.0036")
                if self.mtype in (0x20, 0x22):
                    self.current_heat = min(self.current_heat + add_gj, Decimal("999999.99"))
                if self.mtype in (0x21, 0x22):
                    self.current_cool = min(self.current_cool + add_gj, Decimal("999999.99"))

    # ============================================================ 合成历史/冻结数据
    def _build_history_and_freezes(self, now: datetime) -> None:
        step = self.monthly_usage
        flow = self.simulate_flow if self.simulate_flow > 0 else self.instant_flow
        self.freeze_periodic: list[FreezeSnapshot] = []
        for i in range(12):
            ts = now - timedelta(days=30 * i)
            self.freeze_periodic.append(FreezeSnapshot(
                ts=ts,
                total=max(_D0, self.total - step * i),
                instant_flow=flow,
                temperature=self.temperature,
                pressure=self.pressure,
                heat=max(_D0, self.settle_heat - step * i),
                cool=max(_D0, self.settle_cool - step * i * Decimal("0.1")),
                heat_power=self.heat_power,
                supply_temp=self.supply_temp,
                return_temp=self.return_temp,
                supply_pressure=self.supply_pressure,
                return_pressure=self.return_pressure,
            ))
        self.freeze_instant: list[FreezeSnapshot] = []
        for i in range(3):
            ts = now - timedelta(hours=i + 1)
            self.freeze_instant.append(FreezeSnapshot(
                ts=ts,
                total=max(_D0, self.total - flow * Decimal(i + 1)),
                instant_flow=flow,
                temperature=self.temperature,
                pressure=self.pressure,
                heat=max(_D0, self.current_heat - self.heat_power * Decimal(i + 1) * Decimal("0.0036")),
                cool=max(_D0, self.current_cool - self.heat_power * Decimal(i + 1) * Decimal("0.0036")),
                heat_power=self.heat_power,
                supply_temp=self.supply_temp,
                return_temp=self.return_temp,
                supply_pressure=self.supply_pressure,
                return_pressure=self.return_pressure,
            ))

    def history(self, index: int) -> dict:
        """第 index 个历史月（0=上 1 月，1=上 2 月 ...），超出 12 个月按趋势外推。"""
        step = self.monthly_usage
        i = index + 1
        return {
            "total": max(_D0, self.total - step * i),
            "heat": max(_D0, self.settle_heat - step * i),
            "cool": max(_D0, self.settle_cool - step * i * Decimal("0.1")),
        }

    # ============================================================ 状态字
    def status_bytes(self) -> bytes:
        """状态 ST 2 字节（表 21）：D0 阀门开关(0开1关) D1 阀门状态(0正常1异常) D2 电池(0正常1欠压) D3~D7 厂商定义。"""
        b0 = 0
        if not self.valve_open:
            b0 |= 0x01
        if self.valve_fault:
            b0 |= 0x02
        if self.battery_low:
            b0 |= 0x04
        b0 |= (self.vendor_status & 0x1F) << 3
        return bytes([b0, self.vendor_status2 & 0xFF])

    # ============================================================ 字段编码
    @staticmethod
    def _num5(value: Decimal, unit: int) -> bytes:
        """4 字节 BCD（6 位整数+2 位小数，低字节在前）+ 1 字节单位代号。"""
        return encode_bcd_le(_clamp(value, 8, 2), 8, 2) + bytes([unit & 0xFF])

    @staticmethod
    def _flow5(value: Decimal) -> bytes:
        """瞬时流量 4 字节 BCD（4 位整数+4 位小数）+ 单位代号 m³/h。"""
        return encode_bcd_le(_clamp(value, 8, 4), 8, 4) + bytes([C.UNIT_M3H])

    @staticmethod
    def _num3(value: Decimal, decimals: int) -> bytes:
        """3 字节 BCD（低字节在前）：温度/压力 4 位整数+2 位小数；工作时间 6 位整数。"""
        digits = 6
        return encode_bcd_le(_clamp(value, digits, decimals), digits, decimals)

    def _amount4(self, value: Decimal) -> bytes:
        return encode_bcd_le(_clamp(value, 8, 2), 8, 2)

    def _price3(self, value: Decimal) -> bytes:
        return encode_bcd_le(_clamp(value, 6, 2), 6, 2)

    def _usage3(self, value: Decimal) -> bytes:
        return encode_bcd_le(_clamp(value, 6, 0), 6, 0)

    # ============================================================ 读数据
    def read_payload(self, di: int) -> bytes | None:
        """返回 DI、SER 之后的应答负载；不支持的数据标识返回 None（→ 异常应答）。"""
        with self._lock:
            self.tick()
            common = self._read_common(di)
            if common is not None:
                return common
            if self.kind == "heat":
                return self._read_heat(di)
            return self._read_flow(di)

    def _read_common(self, di: int) -> bytes | None:
        if di == C.DI_READ_PRICE:
            # 读价格表：价格一、用量一、价格二、用量二、价格三（无用量三），共 15 字节
            out = bytearray()
            for i, (p, u) in enumerate(self.price):
                out += self._price3(p)
                if i < 2:
                    out += self._usage3(u)
            return bytes(out)
        if di == C.DI_READ_SETTLE_DAY:
            return encode_single_bcd(self.settle_day)
        if di == C.DI_READ_READ_DAY:
            return encode_single_bcd(self.read_day)
        if di == C.DI_READ_PURCHASE:
            p = self.purchase
            return (
                bytes([p["seq"] & 0xFF])
                + self._amount4(p["this_amount"])
                + self._amount4(p["total_amount"])
                + self._amount4(p["remaining"])
                + self.status_bytes()
            )
        return None

    def _read_flow(self, di: int) -> bytes | None:
        st = self.status_bytes()
        if di == C.DI_READ_METER_DATA_1:  # 901FH，L=16H
            return (
                self._num5(self.total, C.UNIT_M3)
                + self._num5(self.settle_total, C.UNIT_M3)
                + encode_datetime_le(self.now())
                + st
            )
        if di == C.DI_READ_METER_DATA_2:  # 911FH，L=24H
            return (
                self._num5(self.total, C.UNIT_M3)
                + self._num5(self.settle_total, C.UNIT_M3)
                + self._flow5(self.instant_flow)
                + self._num3(self.temperature, 2)
                + self._num3(self.pressure, 2)
                + self._num3(self.work_hours, 0)
                + encode_datetime_le(self.now())
                + st
            )
        if C.DI_HISTORY_1_PREFIX <= di <= C.DI_HISTORY_1_PREFIX + 0x0B:  # D12X
            idx = di & 0x0F
            return self._num5(self.history(idx)["total"], C.UNIT_M3)
        if C.DI_HISTORY_2_PREFIX <= di <= C.DI_HISTORY_2_PREFIX + 0xFF:  # D2XX
            idx = di & 0xFF
            return self._num5(self.history(idx)["total"], C.UNIT_M3)
        if C.DI_TIMED_FREEZE_PREFIX <= di <= C.DI_TIMED_FREEZE_PREFIX + 0xFF:  # D3XX
            return self._freeze_payload_flow(di & 0xFF, periodic=True)
        if C.DI_INSTANT_FREEZE_PREFIX <= di <= C.DI_INSTANT_FREEZE_PREFIX + 0xFF:  # D4XX
            return self._freeze_payload_flow(di & 0xFF, periodic=False)
        return None

    def _freeze_payload_flow(self, idx: int, periodic: bool) -> bytes | None:
        snaps = self.freeze_periodic if periodic else self.freeze_instant
        if idx >= len(snaps):
            return None
        s = snaps[idx]
        return (
            encode_datetime_le(s.ts)
            + self._num5(s.total, C.UNIT_M3)
            + self._flow5(s.instant_flow)
            + self._num3(s.temperature, 2)
            + self._num3(s.pressure, 2)
        )

    def _read_heat(self, di: int) -> bytes | None:
        st = self.status_bytes()
        has_heat = self.mtype != 0x21
        has_cool = self.mtype != 0x20
        settle_heat = self._num5(self.settle_heat, C.UNIT_GJ) if has_heat else FF5
        current_heat = self._num5(self.current_heat, C.UNIT_GJ) if has_heat else FF5
        settle_cool = self._num5(self.settle_cool, C.UNIT_GJ) if has_cool else FF5
        current_cool = self._num5(self.current_cool, C.UNIT_GJ) if has_cool else FF5

        if di == C.DI_READ_METER_DATA_1:  # 901FH，L=2EH
            return (
                settle_heat
                + current_heat
                + self._num5(self.heat_power, C.UNIT_KW)
                + self._flow5(self.instant_flow)
                + self._num5(self.total, C.UNIT_M3)
                + self._num3(self.supply_temp, 2)
                + self._num3(self.return_temp, 2)
                + self._num3(self.work_hours, 0)
                + encode_datetime_le(self.now())
                + st
            )
        if di == C.DI_READ_METER_DATA_2:  # 911FH，L=3EH
            return (
                settle_heat
                + settle_cool
                + current_heat
                + current_cool
                + self._num5(self.heat_power, C.UNIT_KW)
                + self._flow5(self.instant_flow)
                + self._num5(self.total, C.UNIT_M3)
                + self._num3(self.supply_temp, 2)
                + self._num3(self.return_temp, 2)
                + self._num3(self.supply_pressure, 2)
                + self._num3(self.return_pressure, 2)
                + self._num3(self.work_hours, 0)
                + encode_datetime_le(self.now())
                + st
            )
        if C.DI_HISTORY_1_PREFIX <= di <= C.DI_HISTORY_1_PREFIX + 0x0B:  # D12X：结算日热量
            h = self.history(di & 0x0F)
            if self.mtype == 0x21:
                return self._num5(h["cool"], C.UNIT_GJ)
            return self._num5(h["heat"], C.UNIT_GJ)
        if C.DI_HISTORY_2_PREFIX <= di <= C.DI_HISTORY_2_PREFIX + 0xFF:  # D2XX：L=12H
            h = self.history(di & 0xFF)
            return (
                (self._num5(h["heat"], C.UNIT_GJ) if has_heat else FF5)
                + (self._num5(h["cool"], C.UNIT_GJ) if has_cool else FF5)
                + self._num5(h["total"], C.UNIT_M3)
            )
        if C.DI_TIMED_FREEZE_PREFIX <= di <= C.DI_TIMED_FREEZE_PREFIX + 0xFF:
            return self._freeze_payload_heat(di & 0xFF, periodic=True)
        if C.DI_INSTANT_FREEZE_PREFIX <= di <= C.DI_INSTANT_FREEZE_PREFIX + 0xFF:
            return self._freeze_payload_heat(di & 0xFF, periodic=False)
        return None

    def _freeze_payload_heat(self, idx: int, periodic: bool) -> bytes | None:
        snaps = self.freeze_periodic if periodic else self.freeze_instant
        if idx >= len(snaps):
            return None
        s = snaps[idx]
        return (
            encode_datetime_le(s.ts)
            + self._num5(s.heat, C.UNIT_GJ)
            + self._num5(s.cool, C.UNIT_GJ)
            + self._num5(s.heat_power, C.UNIT_KW)
            + self._flow5(s.instant_flow)
            + self._num5(s.total, C.UNIT_M3)
            + self._num3(s.supply_temp, 2)
            + self._num3(s.return_temp, 2)
            + self._num3(s.supply_pressure, 2)
            + self._num3(s.return_pressure, 2)
        )

    # ============================================================ 写数据
    def write(self, func: int, di: int, payload: bytes, cipher: bool = False) -> WriteOutcome:
        with self._lock:
            self.tick()
            try:
                return self._write_impl(func, di, bytes(payload), cipher)
            except (ValueError, IndexError):
                return WriteOutcome(False)

    def _write_impl(self, func: int, di: int, payload: bytes, cipher: bool) -> WriteOutcome:
        st = self.status_bytes()

        # ---------------- 写地址（CTR_3 = 0x15 / 0x1D，DI = A018H）
        if func == C.CTRL_WRITE_ADDR or di == C.DI_WRITE_ADDRESS:
            if func != C.CTRL_WRITE_ADDR or di != C.DI_WRITE_ADDRESS:
                return WriteOutcome(False)
            if self.factory_enabled:
                return WriteOutcome(False, silent=True)   # 出厂启用后不再响应
            if len(payload) != 7:
                return WriteOutcome(False)
            bytes_to_bcd_digits(payload)                  # 校验为合法 BCD
            self.address = bytes(payload)
            return WriteOutcome(True, b"", new_address=self.address)

        # ---------------- 写机电同步数据（CTR = 0x16 / 0x1E，DI = A016H / A116H）
        if func == C.CTRL_SYNC or di in (C.DI_WRITE_SYNC_1, C.DI_WRITE_SYNC_2):
            if func != C.CTRL_SYNC:
                return WriteOutcome(False)
            if self.factory_enabled:
                return WriteOutcome(False, silent=True)
            if di == C.DI_WRITE_SYNC_1:                    # 总长 08H：DI(2)+SER(1)+累积流量(5)
                if len(payload) != 0x05:
                    return WriteOutcome(False)
                self.total = _clamp(decode_bcd_le(payload[0:4], 2), 8, 2)
                return WriteOutcome(True, st)
            if di == C.DI_WRITE_SYNC_2 and self.kind == "heat":
                # 总长 15H：DI(2)+SER(1)+累积流量(5)+当前热量(5)+当前冷量(5)+累积工作时间(3)
                if len(payload) != 0x12:
                    return WriteOutcome(False)
                self.total = _clamp(decode_bcd_le(payload[0:4], 2), 8, 2)
                self.current_heat = _clamp(decode_bcd_le(payload[5:9], 2), 8, 2)
                self.current_cool = _clamp(decode_bcd_le(payload[10:14], 2), 8, 2)
                self.work_hours = _clamp(decode_bcd_le(payload[15:18], 0), 6, 0)
                return WriteOutcome(True, st)
            if di == C.DI_WRITE_SYNC_2:
                # 总长 0BH：DI(2)+SER(1)+累积流量(5)+累积工作时间(3)
                if len(payload) != 0x08:
                    return WriteOutcome(False)
                self.total = _clamp(decode_bcd_le(payload[0:4], 2), 8, 2)
                self.work_hours = _clamp(decode_bcd_le(payload[5:8], 0), 6, 0)
                return WriteOutcome(True, st)
            return WriteOutcome(False)

        # ---------------- 写数据（CTR = 0x04 / 0x0C）
        if func != C.CTRL_WRITE:
            return WriteOutcome(False)

        if di == C.DI_WRITE_PRICE:                     # 写价格表：L=13H(19) -> 负载 16 字节
            if len(payload) != 0x10:
                return WriteOutcome(False)
            price = []
            for k in range(3):
                p = decode_bcd_le(payload[k * 6:k * 6 + 3], 2)
                u = decode_bcd_le(payload[k * 6 + 3:k * 6 + 6], 0)
                price.append((p, u))
            self.price = price
            self.price_enable_day = decode_single_bcd(payload[15:16])
            return WriteOutcome(True, st)

        if di == C.DI_WRITE_SETTLE_DAY:                # 写结算日
            if len(payload) != 1:
                return WriteOutcome(False)
            day = decode_single_bcd(payload)
            if not 1 <= day <= 31:
                return WriteOutcome(False)
            self.settle_day = day
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_READ_DAY:                  # 写抄表日
            if len(payload) != 1:
                return WriteOutcome(False)
            day = decode_single_bcd(payload)
            if not 1 <= day <= 31:
                return WriteOutcome(False)
            self.read_day = day
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_PURCHASE:                  # 写购入金额
            if len(payload) != 5:
                return WriteOutcome(False)
            seq = payload[0]
            amount = decode_bcd_le(payload[1:5], 2)
            self.purchase["seq"] = seq
            self.purchase["this_amount"] = amount
            self.purchase["total_amount"] += amount
            self.purchase["remaining"] = self.purchase["remaining"] - amount
            return WriteOutcome(True, bytes(payload[:5]))

        if di == C.DI_WRITE_TIME:                      # 写标准时间
            if len(payload) != 7:
                return WriteOutcome(False)
            dt = decode_datetime_le(payload)
            self.set_time(dt)
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_VALVE:                     # 写阀门控制
            if len(payload) != 1:
                return WriteOutcome(False)
            op = payload[0]
            if op == C.VALVE_OPEN:
                self.valve_open = True
            elif op == C.VALVE_CLOSE:
                self.valve_open = False
            else:
                return WriteOutcome(False)
            return WriteOutcome(True, self.status_bytes())

        if di == C.DI_WRITE_FACTORY_ENABLE:            # 出厂启用：只能成功一次
            if payload or self.factory_enabled:
                return WriteOutcome(False)
            self.factory_enabled = True
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_CALIBRATE_ENTER:           # 进入检定模式
            if payload:
                return WriteOutcome(False)
            self.calibration_mode = True
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_CALIBRATE_EXIT:            # 退出检定模式
            if payload:
                return WriteOutcome(False)
            self.calibration_mode = False
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_COMM_PARAM:                # 写通信参数
            if len(payload) != 1 or payload[0] not in C.BAUD_CODES:
                return WriteOutcome(False)
            self.comm_feature = payload[0]
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_FREEZE_PARAM:              # 写冻结参数
            if len(payload) != 4:
                return WriteOutcome(False)
            self.freeze_param = bytes(payload)
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_ALARM_VOLUME:              # 写报警剩余量参数：负载 5 字节（流量 4 字节+单位）
            if len(payload) != 5:
                return WriteOutcome(False)
            self.alarm_volume = decode_bcd_le(payload[0:4], 2)
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_ALARM_AMOUNT:              # 写报警剩余金额参数：负载 4 字节
            if len(payload) != 4:
                return WriteOutcome(False)
            self.alarm_amount = decode_bcd_le(payload, 2)
            return WriteOutcome(True, b"")

        if di == C.DI_WRITE_KEY:                       # 修改密钥：必须密文写，负载=新密钥(16)+旧密钥(16)
            if not cipher:
                return WriteOutcome(False)
            if len(payload) != 32:
                return WriteOutcome(False)
            new_key, old_key = payload[:16], payload[16:32]
            if old_key != self.key:
                return WriteOutcome(False)
            self.key = new_key
            return WriteOutcome(True, b"")

        return WriteOutcome(False)

    # ============================================================ 地址匹配
    def matches(self, meter_type: int, address: bytes) -> bool:
        return self.mtype == meter_type and address_match(address, self.address)

    # ============================================================ 调试输出
    def snapshot(self) -> dict:
        return {
            "name": self.name,
            "type": f"0x{self.mtype:02X}",
            "type_name": C.type_name(self.mtype),
            "address": format_address(self.address),
            "total": str(self.total),
            "settle_total": str(self.settle_total),
            "instant_flow": str(self.instant_flow),
            "temperature": str(self.temperature),
            "pressure": str(self.pressure),
            "work_hours": str(self.work_hours),
            "valve_open": self.valve_open,
            "battery_low": self.battery_low,
            "factory_enabled": self.factory_enabled,
            "cipher": self.cipher,
            "simulate_flow": str(self.simulate_flow),
            "simulate_speed": str(self.simulate_speed),
            "time": self.now().strftime(C.TIME_FMT),
        }