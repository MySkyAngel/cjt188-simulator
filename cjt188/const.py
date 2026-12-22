"""CJ/T 188-2018《户用计量仪表数据传输技术条件》常用常量与编码表。

约定：数据标识 DI 在代码中统一用 16 位整数表示（例如 0x901F），
线上传输时高字节在前（先发 0x90，再发 0x1F）。
"""
from __future__ import annotations

# ---------------------------------------------------------------- 帧结构
FRAME_START = 0x68
FRAME_END = 0x16
PREAMBLE = 0xFE
FRAME_OVERHEAD = 13          # 68 + T + A0..A6 + C + L + CS + 16 （不含 DATA）

# ---------------------------------------------------------------- 地址
ADDR_BCAST_ANY = 0xAA        # 通配：该字节可为任意值，从站应答时返回实际地址
ADDR_BCAST_ALL = 0x99        # 广播：只针对特殊命令（广播校时、广播冻结），不要求应答

# ---------------------------------------------------------------- 控制码
RESP_FLAG = 0x80             # D7：1=从站应答帧
ERROR_FLAG = 0x40            # D6：1=通信异常
CIPHER_FLAG = 0x08           # D3：1=密文传输

CTRL_READ = 0x01             # 读数据       （密文 0x09；正常应答 0x81/0x89；异常 0xC1）
CTRL_READ_ADDR = 0x03        # 读地址(表号) （密文 0x0B；正常应答 0x83/0x8B；异常 0xC3）
CTRL_WRITE = 0x04            # 写数据       （密文 0x0C；正常应答 0x84/0x8C；异常 0xC4）
CTRL_WRITE_ADDR = 0x15       # 写地址(表号) （密文 0x1D；正常应答 0x95/0x9D；异常 0xD5）
CTRL_SYNC = 0x16             # 写机电同步数 （密文 0x1E；正常应答 0x96/0x9E；异常 0xD6）

REQUEST_FUNCTIONS = (CTRL_READ, CTRL_READ_ADDR, CTRL_WRITE, CTRL_WRITE_ADDR, CTRL_SYNC)

# ---------------------------------------------------------------- 仪表类型
METER_TYPES = {
    0x10: "冷水水表",
    0x11: "生活热水水表",
    0x12: "直饮水水表",
    0x13: "中水水表",
    0x20: "热量表(计热量)",
    0x21: "热量表(计冷量)",
    0x22: "热量表(计热量和冷量)",
    0x30: "燃气表",
    0x40: "自定义仪表",
}

TYPE_ALIASES = {
    "cold": 0x10, "coldwater": 0x10, "water": 0x10,
    "hot": 0x11, "hotwater": 0x11,
    "direct": 0x12, "reclaimed": 0x13,
    "heat": 0x20, "cool": 0x21, "heatcool": 0x22,
    "gas": 0x30, "custom": 0x40,
}


def meter_kind(mtype: int) -> str:
    """返回 "flow"（水表/燃气表/自定义，按流量类报文应答）或 "heat"（热量表）。"""
    if 0x10 <= mtype <= 0x1F or 0x30 <= mtype <= 0x4F:
        return "flow"
    if 0x20 <= mtype <= 0x2F:
        return "heat"
    raise ValueError(f"不支持的仪表类型: 0x{mtype:02X}")


def type_name(mtype: int) -> str:
    if mtype in METER_TYPES:
        return METER_TYPES[mtype]
    lo = mtype & 0xF0
    if lo in METER_TYPES:
        return f"{METER_TYPES[lo]}(0x{mtype:02X})"
    return f"未知类型(0x{mtype:02X})"


# ---------------------------------------------------------------- 数据标识 DI
DI_READ_METER_DATA_1 = 0x901F
DI_READ_METER_DATA_2 = 0x911F
DI_HISTORY_1_PREFIX = 0xD120        # D12X，X=0..B
DI_HISTORY_2_PREFIX = 0xD200        # D2XX
DI_TIMED_FREEZE_PREFIX = 0xD300     # D3XX
DI_INSTANT_FREEZE_PREFIX = 0xD400   # D4XX
DI_READ_PRICE = 0x8102
DI_READ_SETTLE_DAY = 0x8103
DI_READ_READ_DAY = 0x8104
DI_READ_PURCHASE = 0x8105
DI_READ_ADDRESS = 0x810A

DI_WRITE_PRICE = 0xA010
DI_WRITE_SETTLE_DAY = 0xA011
DI_WRITE_READ_DAY = 0xA012
DI_WRITE_PURCHASE = 0xA013
DI_WRITE_TIME = 0xA015
DI_WRITE_SYNC_1 = 0xA016
DI_WRITE_VALVE = 0xA017
DI_WRITE_ADDRESS = 0xA018
DI_WRITE_FACTORY_ENABLE = 0xA019
DI_WRITE_CALIBRATE_ENTER = 0xA101
DI_WRITE_CALIBRATE_EXIT = 0xA102
DI_WRITE_COMM_PARAM = 0xA103
DI_WRITE_FREEZE_PARAM = 0xA104
DI_WRITE_ALARM_VOLUME = 0xA105
DI_WRITE_ALARM_AMOUNT = 0xA106
DI_WRITE_KEY = 0xA107
DI_WRITE_SYNC_2 = 0xA116

DI_NAMES = {
    DI_READ_METER_DATA_1: "读计量数据1",
    DI_READ_METER_DATA_2: "读计量数据2",
    DI_READ_PRICE: "读价格表",
    DI_READ_SETTLE_DAY: "读结算日",
    DI_READ_READ_DAY: "读抄表日",
    DI_READ_PURCHASE: "读购入金额",
    DI_READ_ADDRESS: "读地址",
    DI_WRITE_PRICE: "写价格表",
    DI_WRITE_SETTLE_DAY: "写结算日",
    DI_WRITE_READ_DAY: "写抄表日",
    DI_WRITE_PURCHASE: "写购入金额",
    DI_WRITE_TIME: "写标准时间",
    DI_WRITE_SYNC_1: "写机电同步数据1",
    DI_WRITE_VALVE: "写阀门控制",
    DI_WRITE_ADDRESS: "写地址",
    DI_WRITE_FACTORY_ENABLE: "出厂启用",
    DI_WRITE_CALIBRATE_ENTER: "进入检定模式",
    DI_WRITE_CALIBRATE_EXIT: "退出检定模式",
    DI_WRITE_COMM_PARAM: "写通信参数",
    DI_WRITE_FREEZE_PARAM: "写冻结参数",
    DI_WRITE_ALARM_VOLUME: "写报警剩余量参数",
    DI_WRITE_ALARM_AMOUNT: "写报警剩余金额参数",
    DI_WRITE_KEY: "修改密钥",
    DI_WRITE_SYNC_2: "写机电同步数据2",
}


def di_name(di: int) -> str:
    if di in DI_NAMES:
        return DI_NAMES[di]
    if 0xD120 <= di <= 0xD12B:
        return f"读历史计量数据1(X={di & 0x0F:X})"
    if 0xD200 <= di <= 0xD2FF:
        return f"读历史计量数据2(XX={di & 0xFF:02X}H)"
    if 0xD300 <= di <= 0xD3FF:
        return f"读定时冻结数据(XX={di & 0xFF:02X}H)"
    if 0xD400 <= di <= 0xD4FF:
        return f"读瞬时冻结数据(XX={di & 0xFF:02X}H)"
    return f"未知数据标识(0x{di:04X})"


def di_bytes(di: int) -> bytes:
    """数据标识的线上字节序：高字节在前。"""
    return bytes([(di >> 8) & 0xFF, di & 0xFF])


def parse_di(text: str) -> int:
    """解析用户输入的 DI：支持 901F / 0x901F / D12X / 中文名称。"""
    s = text.strip()
    for code, name in DI_NAMES.items():
        if s == name:
            return code
    up = s.upper().replace("0X", "")
    if len(up) == 4 and "X" in up:
        up = up.replace("X", "0")
    if len(up) == 3 and up.startswith("D") and up[1] == "1":
        up = up + "0"
    return int(up, 16)


# ---------------------------------------------------------------- 序列号/时间
SER_MAX = 0xFF
TIME_FMT = "%Y-%m-%d %H:%M:%S"

# ---------------------------------------------------------------- 单位代号（表 20）
UNITS = {
    0x01: "J", 0x02: "Wh", 0x03: "Wh×10", 0x04: "Wh×100",
    0x05: "kWh", 0x06: "kWh×10", 0x07: "kWh×100",
    0x08: "MWh", 0x09: "MWh×10", 0x0A: "MWh×100",
    0x0B: "kJ", 0x0C: "kJ×10", 0x0D: "kJ×100",
    0x0E: "MJ", 0x0F: "MJ×10", 0x10: "MJ×100",
    0x11: "GJ", 0x12: "GJ×10", 0x13: "GJ×100",
    0x14: "W", 0x15: "W×10", 0x16: "W×100",
    0x17: "kW", 0x18: "kW×10", 0x19: "kW×100",
    0x1A: "MW", 0x1B: "MW×10", 0x1C: "MW×100",
    0x29: "L", 0x2A: "L×10", 0x2B: "L×100",
    0x2C: "m³", 0x2D: "m³×10", 0x2E: "m³×100",
    0x32: "L/h", 0x33: "L/h×10", 0x34: "L/h×100",
    0x35: "m³/h", 0x36: "m³/h×10", 0x37: "m³/h×100",
    0x40: "J/h", 0x43: "kJ/h", 0x44: "kJ/h×10", 0x45: "kJ/h×100",
    0x46: "MJ/h", 0x47: "MJ/h×10", 0x48: "MJ/h×100",
    0x49: "GJ/h", 0x4A: "GJ/h×10", 0x4B: "GJ/h×100",
}

# 默认使用的单位代号（可通过 Meter 参数 unit_* 覆盖）
UNIT_M3 = 0x2C
UNIT_M3H = 0x35
UNIT_GJ = 0x11
UNIT_KW = 0x17

# ---------------------------------------------------------------- 阀门控制字
VALVE_OPEN = 0x55
VALVE_CLOSE = 0x99

# ---------------------------------------------------------------- 通信速率特征字（表 16）
BAUD_CODES = {
    0x01: 300, 0x02: 600, 0x04: 1200, 0x08: 2400, 0x10: 4800, 0x20: 9600,
}

# ---------------------------------------------------------------- 默认密钥（示例）
DEFAULT_KEY = "00112233445566778899AABBCCDDEEFF"

# ---------------------------------------------------------------- 默认地址/厂商代码
# 14 位十进制地址 = 4 位厂商代码 + 10 位表号：地址域 A0..A4 为表号（低地址在前），
# A5..A6 为厂商代码（A5 为低两位，A6 为高两位）。
DEFAULT_ADDRESS = "10010000000001"
DEFAULT_TYPE = 0x10