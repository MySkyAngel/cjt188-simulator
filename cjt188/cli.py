"""命令行入口：serve（从站模拟器）/ master（主站调试）/ demo（回环演示）。

用法：
  python -m cjt188 serve --tcp 127.0.0.1:18801
  python -m cjt188 serve --serial COM3 --baud 2400
  python -m cjt188 master read --host 127.0.0.1 --port 18801 --type 0x10 --addr 10010000000001 --di 901F
  python -m cjt188 demo
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import datetime

from . import __version__ as VERSION
from . import const as C
from .codec import format_hex, parse_hex
from .const import parse_di
from .master import (
    SerialClient,
    TcpClient,
    build_cipher_write_frame,
    build_read_frame,
    build_write_frame,
    describe_frame,
)
from .model import Meter
from .server import TcpServer, serve_serial
from .station import Station


# ================================================================ 参数辅助
def parse_type_arg(text) -> int:
    if isinstance(text, int):
        return text
    s = str(text).strip().lower()
    if s in C.TYPE_ALIASES:
        return C.TYPE_ALIASES[s]
    if s.startswith("0x"):
        return int(s, 16)
    return int(s, 16)


def make_clock(text):
    if not text:
        return None
    for fmt in (C.TIME_FMT, "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            dt = datetime.strptime(text, fmt)
            return lambda: dt
        except ValueError:
            continue
    raise SystemExit(f'时间格式错误: {text!r}，示例: "2026-12-22 15:00:00"')


def normalize_meter_cfg(cfg: dict) -> dict:
    cfg = dict(cfg)
    if "type" in cfg:
        cfg["type"] = parse_type_arg(cfg["type"])
    return cfg


def setup_logging(level: str, log_file: str | None) -> None:
    fmt = "%(asctime)s %(levelname)-7s %(message)s"
    kwargs = {"level": getattr(logging, level.upper(), logging.INFO), "format": fmt, "datefmt": "%H:%M:%S"}
    if log_file:
        kwargs["filename"] = log_file
        kwargs["encoding"] = "utf-8"
    logging.basicConfig(**kwargs)


def build_meters_from_args(args) -> tuple[list[Meter], int]:
    """返回 (仪表列表, 前导字节数)。"""
    if args.config:
        with open(args.config, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        clock = make_clock(args.time or cfg.get("time"))
        meters = [Meter(normalize_meter_cfg(m), clock=clock) for m in cfg.get("meters", [])]
        if not meters:
            raise SystemExit("配置文件里没有 meters 定义")
        preamble = args.preamble if args.preamble is not None else int(cfg.get("preamble", 4))
        return meters, preamble

    meter_cfg: dict = {
        "type": parse_type_arg(args.type or f"0x{C.DEFAULT_TYPE:02X}"),
        "address": args.address or C.DEFAULT_ADDRESS,
    }
    if args.name:
        meter_cfg["name"] = args.name
    if args.key:
        meter_cfg["key"] = args.key
    if args.no_cipher:
        meter_cfg["cipher"] = False
    values = {}
    if args.total is not None:
        values["total"] = args.total
        values["settle_total"] = args.total
    if args.settle_day is not None:
        values["settle_day"] = args.settle_day
    if args.battery_low:
        values["battery_low"] = True
    if args.valve_closed:
        values["valve_open"] = False
    if values:
        meter_cfg["values"] = values
    if args.rate is not None:
        meter_cfg["simulate"] = {"flow_m3h": args.rate}
    meter = Meter(meter_cfg, clock=make_clock(args.time))
    preamble = args.preamble if args.preamble is not None else 4
    return [meter], preamble


# ================================================================ serve
def cmd_serve(args) -> int:
    setup_logging(args.log_level, args.log_file)
    log = logging.getLogger("cjt188")
    meters, preamble = build_meters_from_args(args)
    station = Station(meters, preamble=preamble, logger=logging.getLogger("cjt188.station"))
    for line in station.describe_meters().splitlines():
        log.info("仪表: %s", line)
    log.info("应答前导字节: %d 个 FE；SM4 密钥 %s", preamble, "已配置")

    if args.serial:
        serve_serial(station, args.serial, args.baud, args.parity, logger=logging.getLogger("cjt188.serial"))
        return 0

    tcp = args.tcp or "127.0.0.1:18801"
    if ":" in tcp:
        host, _, port_text = tcp.rpartition(":")
        host = host or "127.0.0.1"
        port = int(port_text)
    else:
        host, port = "127.0.0.1", int(tcp)
    server = TcpServer(host, port, station, logger=logging.getLogger("cjt188.server"), reply_delay=args.reply_delay)
    server.serve_forever()
    return 0


# ================================================================ master
def _make_serial_client(args):
    return SerialClient(args.serial, args.baud, args.parity, timeout=args.timeout)


def _make_tcp_client(args):
    return TcpClient(args.host, args.port, timeout=args.timeout)


def _transact_and_print(args, frame: bytes) -> int:
    client = _make_serial_client(args) if args.serial else _make_tcp_client(args)
    with client:
        frames = client.transact(frame, timeout=args.timeout)
    print(f"TX {format_hex(bytes([0xFE, 0xFE]) + frame)}")
    if not frames:
        print("（超时：未收到从站应答）")
        return 1
    for f in frames:
        print(describe_frame(f, key=args.key))
    return 0


def cmd_master_read(args) -> int:
    mtype = parse_type_arg(args.type)
    di = parse_di(args.di)
    frame = build_read_frame(mtype, args.addr, di, ser=args.ser, cipher=args.cipher,
                             func=C.CTRL_READ_ADDR if args.read_address else C.CTRL_READ)
    return _transact_and_print(args, frame)


def cmd_master_write(args) -> int:
    mtype = parse_type_arg(args.type)
    di = parse_di(args.di)
    func = int(args.func_code, 16)
    payload = parse_hex(args.data) if args.data else b""
    if args.cipher:
        if not args.key:
            raise SystemExit("密文写必须通过 --key 提供 16 字节密钥（32 位十六进制）")
        frame = build_cipher_write_frame(mtype, args.addr, di, payload, args.key, ser=args.ser, func=func)
    else:
        frame = build_write_frame(mtype, args.addr, di, payload, ser=args.ser, func=func)
    return _transact_and_print(args, frame)


def cmd_master_raw(args) -> int:
    payload = parse_hex(args.hex_frame)
    if len(payload) >= 2 and payload[0] == 0xFE and payload[1] == 0xFE:
        payload = payload.lstrip(b"\xFE")
    return _transact_and_print(args, payload)


# ================================================================ demo
def cmd_demo(args) -> int:
    setup_logging("WARNING", None)
    clock = lambda: datetime(2026, 12, 22, 15, 4, 5)
    water = Meter({
        "type": 0x10, "address": "10010000000001", "name": "冷水表-1",
        "values": {"total": "1234.56", "settle_total": "1200.00", "instant_flow": "0.35",
                   "temperature": "18.50", "pressure": "210.00", "work_hours": "8760"},
    }, clock=clock)
    heat = Meter({
        "type": 0x22, "address": "10010000000002", "name": "热量表-2",
    }, clock=clock)
    station = Station([water, heat], preamble=4, logger=logging.getLogger("cjt188.station"))
    server = TcpServer("127.0.0.1", 0, station, logger=logging.getLogger("cjt188.server"))
    server.start()
    key = water.key.hex().upper()
    try:
        with TcpClient("127.0.0.1", server.port) as cli:
            cases = [
                ("① 冷水表：读计量数据1（901FH）", 0x10, "10010000000001",
                 build_read_frame(0x10, "10010000000001", 0x901F, ser=1), None),
                ("② 冷水表：读计量数据2（911FH）", 0x10, "10010000000001",
                 build_read_frame(0x10, "10010000000001", 0x911F, ser=2), None),
                ("③ 热量表：读计量数据2（911FH）", 0x22, "10010000000002",
                 build_read_frame(0x22, "10010000000002", 0x911F, ser=3), None),
                ("④ 冷水表：密文读计量数据1（09H，SM4-CBC）", 0x10, "10010000000001",
                 build_read_frame(0x10, "10010000000001", 0x901F, ser=4, cipher=True), key),
                ("⑤ 通配地址(AA..AA)：读地址（03H / 810AH）", 0x10, "AA" * 7,
                 build_read_frame(0x10, "AA" * 7, 0x810A, ser=5, func=C.CTRL_READ_ADDR), None),
                ("⑥ 冷水表：写标准时间（A015H）", 0x10, "10010000000001",
                 build_write_frame(0x10, "10010000000001", 0xA015, parse_hex("05 04 15 22 12 26 20"), ser=6), None),
                ("⑦ 冷水表：读结算日（8103H）", 0x10, "10010000000001",
                 build_read_frame(0x10, "10010000000001", 0x8103, ser=7), None),
            ]
            for title, mtype, addr, frame, k in cases:
                print(f"\n=== {title} ===")
                print(f"TX {format_hex(bytes([0xFE, 0xFE]) + frame)}")
                frames = cli.transact(frame)
                if not frames:
                    print("（超时：未收到应答）")
                    continue
                for f in frames:
                    print(describe_frame(f, key=k))
    finally:
        server.stop()
    return 0


# ================================================================ 解析器
def add_transport_args(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--host", default="127.0.0.1", help="从站 TCP 地址（默认 127.0.0.1）")
    sp.add_argument("--port", type=int, default=18801, help="从站 TCP 端口（默认 18801）")
    sp.add_argument("--serial", metavar="PORT", help="改用串口，例如 COM3")
    sp.add_argument("--baud", type=int, default=2400, help="串口波特率（默认 2400）")
    sp.add_argument("--parity", default="E", choices=["E", "N", "O"], help="串口校验位（默认 E）")
    sp.add_argument("--timeout", type=float, default=1.5, help="等待应答超时秒数（默认 1.5）")
    sp.add_argument("--type", default="0x10", help="仪表类型（十六进制或别名，默认 0x10）")
    sp.add_argument("--addr", default=C.DEFAULT_ADDRESS, help="14 位地址，或 14 个 A（通配）/14 个 9（广播）")
    sp.add_argument("--ser", type=int, default=0, help="序列号 SER（0~255）")
    sp.add_argument("--cipher", action="store_true", help="密文传输（控制码 D3=1）")
    sp.add_argument("--key", default=None, help="SM4 密钥（32 位十六进制）；密文写必填，密文读用于解密显示")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cjt188", description="CJ/T 188-2018 从站模拟器 / 主站调试工具")
    p.add_argument("--version", action="version", version=f"cjt188-simulator {VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    # ---------------- serve
    s = sub.add_parser("serve", help="启动从站模拟器（TCP 或串口）")
    s.add_argument("--tcp", metavar="HOST:PORT", help="TCP 监听地址，默认 127.0.0.1:18801")
    s.add_argument("--serial", metavar="PORT", help="串口名，例如 COM3（与 --tcp 二选一）")
    s.add_argument("--baud", type=int, default=2400, help="串口波特率（默认 2400）")
    s.add_argument("--parity", default="E", choices=["E", "N", "O"], help="串口校验位（默认 E 偶校验）")
    s.add_argument("--config", metavar="FILE", help="多表配置文件 JSON（见 config.example.json）")
    s.add_argument("--type", default=None, help="单个仪表：类型（十六进制或别名 cold/hot/heat/cool/gas）")
    s.add_argument("--address", default=None, help="单个仪表：14 位地址（4 位厂商代码 + 10 位表号）")
    s.add_argument("--name", default=None, help="单个仪表：名称")
    s.add_argument("--key", default=None, help="单个仪表：16 字节 SM4 密钥（32 位十六进制）")
    s.add_argument("--no-cipher", action="store_true", help="单个仪表：不支持密文传输")
    s.add_argument("--total", default=None, help="单个仪表：初始累积流量 m³")
    s.add_argument("--settle-day", type=int, default=None, help="单个仪表：结算日（1~31）")
    s.add_argument("--battery-low", action="store_true", help="单个仪表：置欠压状态位")
    s.add_argument("--valve-closed", action="store_true", help="单个仪表：初始阀关状态")
    s.add_argument("--rate", default=None, help="单个仪表：用量模拟流速 m³/h（默认 0 静态）")
    s.add_argument("--time", default=None, help='固定仪表时钟，如 "2026-12-22 15:00:00"（便于复现）')
    s.add_argument("--preamble", type=int, default=None, help="应答前导 FE 字节数 0~4（默认 4）")
    s.add_argument("--reply-delay", type=float, default=0.0, help="应答延时秒数（默认 0）")
    s.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    s.add_argument("--log-file", default=None, help="日志写入文件")
    s.set_defaults(func=cmd_serve)

    # ---------------- master
    m = sub.add_parser("master", help="主站调试客户端")
    msub = m.add_subparsers(dest="mcommand", required=True)

    r = msub.add_parser("read", help="发送读数据/读地址请求")
    add_transport_args(r)
    r.add_argument("--di", default="901F", help="数据标识：901F / D120 / 名称等（默认 901F）")
    r.add_argument("--read-address", action="store_true", help="使用读地址功能码 03H（DI 固定 810AH）")
    r.set_defaults(func=cmd_master_read)

    w = msub.add_parser("write", help="发送写数据/写地址/写机电同步请求")
    add_transport_args(w)
    w.add_argument("--di", required=True, help="数据标识，如 A015 / A017 / A018 / A016")
    w.add_argument("--data", default="", help="负载十六进制（DI、SER 之后的部分），如 55 或 990100")
    w.add_argument("--func", dest="func_code", default="04",
                   help="功能码：04 写数据(默认) / 15 写地址 / 16 写机电同步")
    w.set_defaults(func=cmd_master_write)

    raw = msub.add_parser("raw", help="发送一整帧原始十六进制报文")
    add_transport_args(raw)
    raw.add_argument("--hex", dest="hex_frame", required=True, help="完整请求帧十六进制（可带前导 FE）")
    raw.set_defaults(func=cmd_master_raw)

    # ---------------- demo
    d = sub.add_parser("demo", help="本机回环演示：启动临时从站并打印若干典型收发报文")
    d.set_defaults(func=cmd_demo)

    # ---------------- gui
    g = sub.add_parser("gui", help="启动桌面图形界面（tkinter 独立窗口，非 Web）")
    g.add_argument("--config", metavar="FILE", help="启动时加载的多表配置 JSON（见 config.example.json）")
    g.add_argument("--tcp", metavar="HOST:PORT", default="127.0.0.1:18801",
                   help="界面中 TCP 监听地址的默认值（默认 127.0.0.1:18801）")
    g.set_defaults(func=cmd_gui)

    return p


def cmd_gui(args) -> int:
    from .gui import run_gui
    return run_gui(config=args.config, tcp=args.tcp)


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    raise SystemExit(main())