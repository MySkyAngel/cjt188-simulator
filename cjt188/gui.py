"""CJ/T 188-2018 从站模拟器桌面图形界面（tkinter / ttk，纯本地窗口，不依赖 Web）。

启动方式：
    python -m cjt188 gui
    python -m cjt188 gui --config config.example.json
"""
from __future__ import annotations

import logging
import os
import queue
import sys
import tkinter as tk
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from tkinter import messagebox, ttk

from . import const as C
from .codec import format_address, format_hex, make_address, parse_address, parse_frame, parse_hex
from .master import build_cipher_write_frame, build_read_frame, build_write_frame, describe_frame
from .model import Meter
from .security import parse_key
from .server import SerialServer, TcpServer
from .station import Station

TYPE_CHOICES = [
    f"0x{code:02X} {name}" for code, name in C.METER_TYPES.items()
] + [f"0x{m:02X} {C.type_name(m)}" for m in (0x14, 0x31, 0x41)]

FLOW_FIELD_SPECS = [
    ("total", "当前累积流量 (m³)"),
    ("settle_total", "结算日累积流量 (m³)"),
    ("instant_flow", "瞬时流量 (m³/h)"),
    ("temperature", "温度 (℃)"),
    ("pressure", "压力 (kPa)"),
    ("work_hours", "累积工作时间 (h)"),
    ("settle_day", "结算日 (1~31)"),
    ("read_day", "抄表日 (1~31)"),
]
HEAT_FIELD_SPECS = [
    ("settle_heat", "结算日热量 (GJ)"),
    ("current_heat", "当前热量 (GJ)"),
    ("heat_power", "热功率 (kW)"),
    ("settle_cool", "结算日冷量 (GJ)"),
    ("current_cool", "当前冷量 (GJ)"),
    ("supply_temp", "供水温度 (℃)"),
    ("return_temp", "回水温度 (℃)"),
    ("supply_pressure", "供水压力 (kPa)"),
    ("return_pressure", "回水压力 (kPa)"),
]
FLOW_ONLY_FIELDS = {"settle_total", "temperature", "pressure"}
HEAT_ONLY_FIELDS = {key for key, _ in HEAT_FIELD_SPECS}
# 随用量模拟实时变化的字段（其余字段只在应用/载入时更新）
LIVE_VALUE_FIELDS = {"total", "instant_flow", "work_hours", "current_heat", "current_cool", "heat_power"}
# 显示时保留的小数位：累加会产生很长的小数，表单里按字段精度四舍五入显示
LIVE_DISPLAY_DECIMALS = {"current_heat": 6, "current_cool": 6, "heat_power": 4}

DI_READ_CHOICES = [
    "901F 读计量数据1",
    "911F 读计量数据2",
    "D120 读历史计量数据1(上1月)",
    "D200 读历史计量数据2(上1月)",
    "D300 读定时冻结数据(最近一次)",
    "D400 读瞬时冻结数据(最近一次)",
    "8102 读价格表",
    "8103 读结算日",
    "8104 读抄表日",
    "8105 读购入金额",
    "810A 读地址",
]
DI_WRITE_CHOICES = [
    f"{code:04X} {name}" for code, name in C.DI_NAMES.items() if code >= 0xA000
]


def _enable_dpi_awareness() -> None:
    """Windows 高分屏：在创建任何窗口 / Tk 解释器之前声明进程 DPI 感知，避免界面被系统按位图拉伸发虚。"""
    if os.name != "nt":
        return
    try:
        import ctypes
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)  # PROCESS_SYSTEM_DPI_AWARE
        except Exception:
            ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


_enable_dpi_awareness()


def _ensure_tcl_library() -> bool:
    """确保 tkinter 能启动 Tk。

    部分精简 / 嵌入式 Python 只有 tkinter 的扩展模块与 tcl86t/tk86t DLL，缺少 Tcl/Tk 的脚本库
    （init.tcl、tk.tcl 等），此时报 "Can't find a usable init.tcl"。这里先尝试默认启动；若因缺少
    脚本库失败，则自动改用随包携带在 cjt188/tcl/ 下的 tcl8.6 / tk8.6 脚本库。
    """
    env_ok = (
        os.path.isfile(os.path.join(os.environ.get("TCL_LIBRARY", ""), "init.tcl"))
        and os.path.isfile(os.path.join(os.environ.get("TK_LIBRARY", ""), "tk.tcl"))
    )
    if env_ok:
        return False
    bundled = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tcl")
    tcl_dir = os.path.join(bundled, "tcl8.6")
    tk_dir = os.path.join(bundled, "tk8.6")
    if not (os.path.isfile(os.path.join(tcl_dir, "init.tcl")) and os.path.isfile(os.path.join(tk_dir, "tk.tcl"))):
        return False
    try:
        probe = tk.Tk()
        probe.withdraw()
        probe.destroy()
        return False  # 当前 Python 自带的 Tcl/Tk 正常，无需回退
    except tk.TclError as exc:
        if "init.tcl" not in str(exc):
            raise
    os.environ["TCL_LIBRARY"] = tcl_dir
    os.environ["TK_LIBRARY"] = tk_dir
    return True


_ensure_tcl_library()


def _app_icon_path() -> str | None:
    """定位程序图标 app.ico：PyInstaller 打包后从解包目录取；源码运行从项目根目录取。"""
    candidates: list[str] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(os.path.join(meipass, "app.ico"))
        candidates.append(os.path.join(os.path.dirname(sys.executable), "app.ico"))
    candidates.append(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.ico"))
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _type_text(mtype: int) -> str:
    for t in C.METER_TYPES:
        if t == mtype:
            return f"0x{t:02X} {C.METER_TYPES[t]}"
    lo = mtype & 0xF0
    if lo in C.METER_TYPES and lo != 0x40:
        return f"0x{mtype:02X} {C.METER_TYPES[lo]}"
    if 0x40 <= mtype <= 0x4F:
        return f"0x{mtype:02X} 自定义仪表"
    return f"0x{mtype:02X} 未知类型"


class QueueLogHandler(logging.Handler):
    """把 logging 记录推入队列，由 Tk 主线程轮询显示（线程安全）。"""

    def __init__(self, q: "queue.Queue[str]"):
        super().__init__()
        self.q = q
        self.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S"))

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self.q.put_nowait(self.format(record))
        except Exception:
            pass


class MeterDialog(tk.Toplevel):
    """添加仪表对话框。"""

    def __init__(self, parent, initial: dict, on_ok, title: str = "添加仪表"):
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.on_ok = on_ok
        self.name_var = tk.StringVar(value=initial.get("name", "新仪表"))
        self.type_var = tk.StringVar(value=initial.get("type_text", TYPE_CHOICES[0]))
        self.addr_var = tk.StringVar(value=initial.get("address", C.DEFAULT_ADDRESS))
        self.key_var = tk.StringVar(value=initial.get("key", C.DEFAULT_KEY))
        self.cipher_var = tk.BooleanVar(value=initial.get("cipher", True))

        body = ttk.Frame(self, padding=14)
        body.pack(fill="both", expand=True)
        rows = [
            ("名称", ttk.Entry(body, textvariable=self.name_var, width=34)),
            ("仪表类型", ttk.Combobox(body, textvariable=self.type_var, values=TYPE_CHOICES,
                                     state="readonly", width=32)),
            ("地址（14 位：厂商代码+表号）", ttk.Entry(body, textvariable=self.addr_var, width=34)),
            ("SM4 密钥（32 位十六进制）", ttk.Entry(body, textvariable=self.key_var, width=34)),
        ]
        for r, (label, widget) in enumerate(rows):
            ttk.Label(body, text=label).grid(row=r, column=0, sticky="w", padx=(0, 10), pady=4)
            widget.grid(row=r, column=1, sticky="ew", pady=4)
        ttk.Checkbutton(body, text="支持密文传输（SM4-CBC）", variable=self.cipher_var).grid(
            row=4, column=1, sticky="w", pady=4)
        btns = ttk.Frame(body)
        btns.grid(row=5, column=0, columnspan=2, sticky="e", pady=(12, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side="right", padx=(8, 0))
        ttk.Button(btns, text="确定", command=self._ok).pack(side="right")

        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())
        self.update_idletasks()
        try:
            x = parent.winfo_rootx() + max(0, (parent.winfo_width() - self.winfo_width()) // 2)
            y = parent.winfo_rooty() + max(0, (parent.winfo_height() - self.winfo_height()) // 3)
            self.geometry(f"+{x}+{y}")
        except Exception:
            pass
        self.grab_set()
        self.focus_force()

    def _ok(self) -> None:
        text = self.type_var.get()
        try:
            mtype = int(text.split()[0], 16)
            parse_address(self.addr_var.get().strip())
            parse_key(self.key_var.get().strip())
        except Exception as exc:
            messagebox.showerror("参数错误", str(exc), parent=self)
            return
        cfg = {
            "name": self.name_var.get().strip() or "未命名仪表",
            "type": mtype,
            "address": self.addr_var.get().strip(),
            "key": self.key_var.get().strip().upper(),
            "cipher": bool(self.cipher_var.get()),
        }
        self.destroy()
        self.on_ok(cfg)


class SimulatorApp(tk.Tk):
    def __init__(self, meters: list[Meter] | None = None, preamble: int = 4, tcp: str = "127.0.0.1:18801"):
        super().__init__()
        # 高分屏缩放因子（96 DPI = 1.0）：所有以像素给出的尺寸乘以该因子，使 DPI 感知模式下的布局比例与 100% 缩放一致
        try:
            self._scale = max(1.0, float(self.winfo_fpixels("1i")) / 96.0)
        except Exception:
            self._scale = 1.0
        self.title("CJ/T 188-2018 从站模拟器")
        self._apply_window_icon()
        self.minsize(self._px(1080), self._px(700))

        self._log_queue: "queue.Queue[str]" = queue.Queue()
        self._log_handler = QueueLogHandler(self._log_queue)
        self._log_handler.setLevel(logging.INFO)
        self._gui_logger = logging.getLogger("cjt188")
        self._gui_logger.setLevel(logging.INFO)
        self._gui_logger.addHandler(self._log_handler)

        if not meters:
            meters = [
                Meter({"name": "1号楼冷水表-01", "type": 0x10, "address": "10010000000001"}),
                Meter({"name": "2号楼热量表-01", "type": 0x22, "address": "10010000000002"}),
            ]
        self.station = Station(meters, preamble=preamble, logger=logging.getLogger("cjt188.station"))
        self.server = None
        self.running = False
        self._current_idx = 0
        self._suppress_select = False
        self._log_after = None
        self._clock_after = None
        self._form_snapshot: dict[str, str] = {}
        self._service_widgets: dict[tk.Widget, str] = {}

        self._init_styles()
        self._build_service_bar()
        self._build_main_area()
        self._build_log_tab()
        self._refresh_meter_tree(select=0)
        self._on_meter_select()
        self._poll_logs()
        self._tick_clock()
        # 窗口居中（略偏上）
        self.update_idletasks()
        w, h = self._px(1260), self._px(820)
        x = max(0, (self.winfo_screenwidth() - w) // 2)
        y = max(0, (self.winfo_screenheight() - h) // 3)
        self.geometry(f"{w}x{h}+{x}+{y}")
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _px(self, n: float) -> int:
        """把 96 DPI 设计稿下的像素值换算为当前屏幕像素。"""
        return int(round(n * getattr(self, "_scale", 1.0)))

    def _apply_window_icon(self) -> None:
        """把 app.ico 设为窗口/任务栏图标（覆盖 Tk 默认的羽毛图标）；default 同时作用于后续弹出的对话框。"""
        path = _app_icon_path()
        if not path:
            return
        try:
            self.iconbitmap(path)
        except tk.TclError:
            pass
        try:
            self.iconbitmap(default=path)
        except tk.TclError:
            pass

    # ================================================================ 样式
    def _init_styles(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 10, "bold"))
        style.configure("Hint.TLabel", foreground="#666666")
        style.configure("Status.TLabel", font=("Microsoft YaHei UI", 9, "bold"))
        style.configure("Treeview", rowheight=self._px(24))
        style.configure("TNotebook.Tab", padding=(self._px(14), self._px(6)))

    # ================================================================ 顶部：服务控制
    def _build_service_bar(self) -> None:
        bar = ttk.LabelFrame(self, text="服务控制", padding=(10, 6))
        bar.pack(side="top", fill="x", padx=10, pady=(10, 4))
        bar.columnconfigure(99, weight=1)

        # 第 0 行：传输参数
        mode_box = ttk.Frame(bar)
        mode_box.grid(row=0, column=0, sticky="w", padx=(0, 14))
        ttk.Label(mode_box, text="传输方式：").pack(side="left")
        self.transport_var = tk.StringVar(value="tcp")
        rb_tcp = ttk.Radiobutton(mode_box, text="TCP", value="tcp", variable=self.transport_var,
                                 command=self._on_transport_change)
        rb_ser = ttk.Radiobutton(mode_box, text="串口", value="serial", variable=self.transport_var,
                                 command=self._on_transport_change)
        rb_tcp.pack(side="left")
        rb_ser.pack(side="left", padx=(4, 0))
        self._register_service_widget(rb_tcp, "normal")
        self._register_service_widget(rb_ser, "normal")

        self.tcp_frame = ttk.Frame(bar)
        self.tcp_frame.grid(row=0, column=1, sticky="w", padx=(0, 14))
        ttk.Label(self.tcp_frame, text="监听地址").pack(side="left")
        self.host_var = tk.StringVar(value="127.0.0.1")
        self.port_var = tk.StringVar(value="18801")
        host_entry = ttk.Entry(self.tcp_frame, textvariable=self.host_var, width=13)
        host_entry.pack(side="left", padx=(4, 8))
        ttk.Label(self.tcp_frame, text="端口").pack(side="left")
        port_entry = ttk.Entry(self.tcp_frame, textvariable=self.port_var, width=6)
        port_entry.pack(side="left", padx=(4, 0))
        self._register_service_widget(host_entry, "normal")
        self._register_service_widget(port_entry, "normal")

        self.serial_frame = ttk.Frame(bar)
        self.serial_frame.grid(row=0, column=2, sticky="w", padx=(0, 14))
        ttk.Label(self.serial_frame, text="串口").pack(side="left")
        self.serial_port_var = tk.StringVar(value="COM3")
        self.serial_combo = ttk.Combobox(self.serial_frame, textvariable=self.serial_port_var,
                                         values=self._list_serial_ports(), width=10)
        self.serial_combo.pack(side="left", padx=(4, 8))
        ttk.Label(self.serial_frame, text="波特率").pack(side="left")
        self.baud_var = tk.StringVar(value="2400")
        self.baud_combo = ttk.Combobox(self.serial_frame, textvariable=self.baud_var, width=7,
                                       values=["300", "600", "1200", "2400", "4800", "9600"])
        self.baud_combo.pack(side="left", padx=(4, 8))
        ttk.Label(self.serial_frame, text="校验").pack(side="left")
        self.parity_var = tk.StringVar(value="E 偶校验")
        self.parity_combo = ttk.Combobox(self.serial_frame, textvariable=self.parity_var, width=9,
                                         state="readonly", values=["E 偶校验", "N 无校验", "O 奇校验"])
        self.parity_combo.pack(side="left", padx=(4, 0))
        self.serial_frame.grid_remove()
        self._register_service_widget(self.serial_combo, "normal")
        self._register_service_widget(self.baud_combo, "normal")
        self._register_service_widget(self.parity_combo, "readonly")

        # 第 1 行：通用选项 + 启动按钮 + 状态
        opt = ttk.Frame(bar)
        opt.grid(row=1, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Label(opt, text="应答前导 FE 字节数").pack(side="left")
        self.preamble_var = tk.StringVar(value=str(self.station.preamble))
        pre_spin = ttk.Spinbox(opt, from_=0, to=4, textvariable=self.preamble_var, width=4)
        pre_spin.pack(side="left", padx=(6, 14))
        ttk.Label(opt, text="应答延时 (ms)").pack(side="left")
        self.delay_var = tk.StringVar(value="0")
        delay_entry = ttk.Entry(opt, textvariable=self.delay_var, width=5)
        delay_entry.pack(side="left", padx=(6, 14))
        self._register_service_widget(pre_spin, "normal")
        self._register_service_widget(delay_entry, "normal")

        self.service_btn = ttk.Button(opt, text="启动服务", command=self._toggle_service, width=12)
        self.service_btn.pack(side="left", padx=(4, 14))
        self.status_var = tk.StringVar(value="● 已停止")
        self.status_label = ttk.Label(opt, textvariable=self.status_var, style="Status.TLabel", foreground="#b00020")
        self.status_label.pack(side="left")

    def _register_service_widget(self, widget: tk.Widget, normal_state: str) -> None:
        self._service_widgets[widget] = normal_state

    def _set_service_widgets_enabled(self, enabled: bool) -> None:
        for w, st in self._service_widgets.items():
            try:
                w.configure(state=st if enabled else "disabled")
            except tk.TclError:
                pass

    @staticmethod
    def _list_serial_ports() -> list[str]:
        ports = []
        try:
            from serial.tools import list_ports  # type: ignore
            ports = [p.device for p in list_ports.comports()]
        except Exception:
            pass
        for default in ("COM1", "COM2", "COM3", "/dev/ttyUSB0"):
            if default not in ports:
                ports.append(default)
        return ports

    def _on_transport_change(self) -> None:
        if self.transport_var.get() == "tcp":
            self.serial_frame.grid_remove()
            self.tcp_frame.grid()
        else:
            self.tcp_frame.grid_remove()
            self.serial_frame.grid()

    # ================================================================ 主区域
    def _build_main_area(self) -> None:
        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True, padx=10, pady=(4, 10))

        # ---------- 左侧：仪表列表 ----------
        left = ttk.LabelFrame(paned, text="仪表列表（一主多从）", padding=8)
        paned.add(left, weight=0)

        cols = ("name", "type", "addr", "cipher")
        self.meter_tree = ttk.Treeview(left, columns=cols, show="headings", height=8, selectmode="browse")
        headers = {c: (text, self._px(width)) for c, (text, width) in
                   {"name": ("名称", 118), "type": ("类型", 150), "addr": ("地址", 116), "cipher": ("密文", 48)}.items()}
        for c, (text, width) in headers.items():
            self.meter_tree.heading(c, text=text, anchor="w")
            self.meter_tree.column(c, width=width, minwidth=width, anchor="w", stretch=False)
        vsb = ttk.Scrollbar(left, orient="vertical", command=self.meter_tree.yview)
        self.meter_tree.configure(yscrollcommand=vsb.set)
        self.meter_tree.pack(side="top", fill="both", expand=True)
        self.meter_tree.bind("<<TreeviewSelect>>", self._on_meter_tree_select)

        btns = ttk.Frame(left)
        btns.pack(side="top", fill="x", pady=(8, 0))
        ttk.Button(btns, text="添加仪表", command=self._add_meter).pack(side="left")
        ttk.Button(btns, text="编辑选中", command=self._edit_meter).pack(side="left", padx=(6, 0))
        ttk.Button(btns, text="删除选中", command=self._delete_meter).pack(side="left", padx=(6, 0))

        tip = ttk.Label(
            left, style="Hint.TLabel", justify="left", wraplength=self._px(398),
            text="提示：选中左侧仪表后，在右侧“仪表数据”中修改数值并点击“应用修改”；\n"
                 "“主站调试”可在本机直接构造请求帧并查看逐字段解析结果。",
        )
        tip.pack(side="top", fill="x", pady=(10, 0))

        # ---------- 右侧：功能页签 ----------
        self.notebook = ttk.Notebook(paned)
        paned.add(self.notebook, weight=1)
        self._build_data_tab()
        self._build_debug_tab()

    # ---------------------------------------------------------------- 页签：仪表数据
    def _build_data_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="仪表数据")
        tab.columnconfigure(0, weight=1)
        tab.columnconfigure(1, weight=1)

        self.data_title_var = tk.StringVar(value="未选择仪表")
        ttk.Label(tab, textvariable=self.data_title_var, style="Title.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))

        self.data_vars: dict[str, tk.StringVar] = {}
        self.data_inputs: dict[str, ttk.Widget] = {}

        flow_box = ttk.LabelFrame(tab, text="计量数据", padding=10)
        flow_box.grid(row=1, column=0, sticky="nsew", padx=(0, 8), pady=(0, 8))
        for i, (key, label) in enumerate(FLOW_FIELD_SPECS):
            ttk.Label(flow_box, text=label).grid(row=i, column=0, sticky="w", padx=(0, 12), pady=3)
            var = tk.StringVar()
            if key in ("settle_day", "read_day"):
                w = ttk.Spinbox(flow_box, from_=1, to=31, textvariable=var, width=12)
            else:
                w = ttk.Entry(flow_box, textvariable=var, width=16)
            w.grid(row=i, column=1, sticky="w", pady=3)
            self.data_vars[key] = var
            self.data_inputs[key] = w

        self.heat_frame = ttk.LabelFrame(tab, text="热量表数据（仅热量表 0x20~0x2F）", padding=10)
        self.heat_frame.grid(row=2, column=0, sticky="nsew", padx=(0, 8))
        for i, (key, label) in enumerate(HEAT_FIELD_SPECS):
            ttk.Label(self.heat_frame, text=label).grid(row=i, column=0, sticky="w", padx=(0, 12), pady=3)
            var = tk.StringVar()
            w = ttk.Entry(self.heat_frame, textvariable=var, width=16)
            w.grid(row=i, column=1, sticky="w", pady=3)
            self.data_vars[key] = var
            self.data_inputs[key] = w

        # 右列：状态与模拟
        state_box = ttk.LabelFrame(tab, text="状态与用量模拟", padding=10)
        state_box.grid(row=1, column=1, sticky="nsew", pady=(0, 8))
        state_box.columnconfigure(1, weight=1)
        self.flag_vars = {
            "valve_open": tk.BooleanVar(value=True),
            "valve_fault": tk.BooleanVar(value=False),
            "battery_low": tk.BooleanVar(value=False),
        }
        ttk.Checkbutton(state_box, text="阀门开启（取消勾选 = 阀关，ST.D0=1）",
                        variable=self.flag_vars["valve_open"]).grid(row=0, column=0, columnspan=2, sticky="w", pady=3)
        ttk.Checkbutton(state_box, text="阀门故障（ST.D1=1）",
                        variable=self.flag_vars["valve_fault"]).grid(row=1, column=0, columnspan=2, sticky="w", pady=3)
        ttk.Checkbutton(state_box, text="电池欠压（ST.D2=1）",
                        variable=self.flag_vars["battery_low"]).grid(row=2, column=0, columnspan=2, sticky="w", pady=3)

        ttk.Label(state_box, text="厂商状态位 D3~D7 (0~31)").grid(row=3, column=0, sticky="w", pady=3)
        self.status_bits_var = tk.StringVar(value="0")
        ttk.Entry(state_box, textvariable=self.status_bits_var, width=8).grid(row=3, column=1, sticky="w", pady=3)

        ttk.Label(state_box, text="用量模拟流速 (m³/h)").grid(row=4, column=0, sticky="w", pady=3)
        self.sim_var = tk.StringVar(value="0")
        ttk.Entry(state_box, textvariable=self.sim_var, width=8).grid(row=4, column=1, sticky="w", pady=3)

        ttk.Label(state_box, text="时间倍速 (×，1 = 实时)").grid(row=5, column=0, sticky="w", pady=3)
        self.speed_var = tk.StringVar(value="1")
        ttk.Combobox(state_box, textvariable=self.speed_var, width=8,
                     values=["1", "10", "60", "600", "3600"]).grid(row=5, column=1, sticky="w", pady=3)

        self.rate_hint_var = tk.StringVar(value="修改后点「应用修改」生效")
        ttk.Label(state_box, textvariable=self.rate_hint_var, style="Hint.TLabel", justify="left",
                  wraplength=self._px(360)).grid(row=6, column=0, columnspan=2, sticky="w", pady=(2, 2))
        ttk.Label(state_box, text="每秒累加 = 流速(m³/h) ÷ 3600 × 倍速；\n实时(×1)时 1 m³/h ≈ 每秒 0.000278 m³（每小时 1 m³），"
                                  "测试想快点看变化可调大倍速；热量表同步累加热量",
                  style="Hint.TLabel", justify="left", wraplength=self._px(360)).grid(
            row=7, column=0, columnspan=2, sticky="w", pady=(0, 6))
        self.sim_var.trace_add("write", lambda *_a: self._update_rate_hint())
        self.speed_var.trace_add("write", lambda *_a: self._update_rate_hint())

        self.info_var = tk.StringVar(value="")
        ttk.Label(state_box, textvariable=self.info_var, style="Hint.TLabel", justify="left",
                  wraplength=self._px(360)).grid(row=8, column=0, columnspan=2, sticky="w")

        op_box = ttk.LabelFrame(tab, text="操作", padding=10)
        op_box.grid(row=2, column=1, sticky="nsew")
        row1 = ttk.Frame(op_box)
        row1.pack(fill="x")
        ttk.Button(row1, text="应用修改", command=self._apply_form).pack(side="left")
        ttk.Button(row1, text="重新载入", command=self._on_meter_select).pack(side="left", padx=(8, 0))
        self.clock_var = tk.StringVar(value="仪表时钟：—")
        ttk.Label(op_box, textvariable=self.clock_var, style="Hint.TLabel").pack(anchor="w", pady=(10, 2))
        ttk.Label(op_box, style="Hint.TLabel", justify="left", wraplength=self._px(380),
                  text="说明：仪表的类型、地址、密钥、密文开关可通过左侧“编辑选中”修改；"
                       "结算日 / 抄表日可在此直接修改。").pack(anchor="w")

    # ---------------------------------------------------------------- 页签：主站调试
    def _build_debug_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="主站调试")
        tab.columnconfigure(1, weight=1)
        tab.rowconfigure(3, weight=1)

        r0 = ttk.Frame(tab)
        r0.grid(row=0, column=0, columnspan=2, sticky="ew")
        ttk.Label(r0, text="目标仪表").pack(side="left")
        self.dbg_meter_var = tk.StringVar()
        self.dbg_meter_combo = ttk.Combobox(r0, textvariable=self.dbg_meter_var, state="readonly", width=42)
        self.dbg_meter_combo.pack(side="left", padx=(6, 14))
        self.dbg_meter_combo.bind("<<ComboboxSelected>>", self._on_dbg_meter_change)
        ttk.Label(r0, text="数据标识 DI").pack(side="left")
        self.dbg_di_var = tk.StringVar(value=DI_READ_CHOICES[0])
        self.dbg_di_combo = ttk.Combobox(r0, textvariable=self.dbg_di_var, values=DI_READ_CHOICES + DI_WRITE_CHOICES,
                                         width=34)
        self.dbg_di_combo.pack(side="left", padx=(6, 14))
        ttk.Label(r0, text="SER").pack(side="left")
        self.dbg_ser_var = tk.StringVar(value="0")
        ttk.Spinbox(r0, from_=0, to=255, textvariable=self.dbg_ser_var, width=4).pack(side="left", padx=(4, 0))

        r1 = ttk.Frame(tab)
        r1.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        self.dbg_cipher_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(r1, text="密文传输（控制码 D3=1）", variable=self.dbg_cipher_var).pack(side="left")
        ttk.Label(r1, text="      密钥").pack(side="left")
        self.dbg_key_var = tk.StringVar(value=C.DEFAULT_KEY)
        ttk.Entry(r1, textvariable=self.dbg_key_var, width=36).pack(side="left", padx=(4, 14))
        ttk.Label(r1, text="写负载 hex（DI、SER 之后）").pack(side="left")
        self.dbg_payload_var = tk.StringVar(value="")
        ttk.Entry(r1, textvariable=self.dbg_payload_var, width=26).pack(side="left", padx=(4, 0))

        r2 = ttk.Frame(tab)
        r2.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(8, 6))
        ttk.Button(r2, text="读数据 (01H)", command=lambda: self._dbg_read(False)).pack(side="left")
        ttk.Button(r2, text="写数据 (04H)", command=lambda: self._dbg_write(C.CTRL_WRITE)).pack(side="left", padx=(6, 0))
        ttk.Button(r2, text="读地址 (03H)", command=lambda: self._dbg_read(True)).pack(side="left", padx=(6, 0))
        ttk.Button(r2, text="读结算日", command=lambda: self._dbg_quick_read(0x8103)).pack(side="left", padx=(6, 0))
        ttk.Button(r2, text="关阀 (A017=99)", command=lambda: self._dbg_quick_write(0xA017, "99")).pack(side="left", padx=(6, 0))
        ttk.Button(r2, text="开阀 (A017=55)", command=lambda: self._dbg_quick_write(0xA017, "55")).pack(side="left", padx=(6, 0))
        ttk.Button(r2, text="清空输出", command=self._clear_debug).pack(side="right")

        out_box = ttk.Frame(tab)
        out_box.grid(row=3, column=0, columnspan=2, sticky="nsew")
        out_box.rowconfigure(0, weight=1)
        out_box.columnconfigure(0, weight=1)
        self.debug_text = tk.Text(out_box, wrap="word", font=("Consolas", 10), state="disabled",
                                  bg="#1e1e1e", fg="#dcdcdc", insertbackground="#dcdcdc")
        dvsb = ttk.Scrollbar(out_box, orient="vertical", command=self.debug_text.yview)
        self.debug_text.configure(yscrollcommand=dvsb.set)
        self.debug_text.grid(row=0, column=0, sticky="nsew")
        dvsb.grid(row=0, column=1, sticky="ns")
        ttk.Label(tab, style="Hint.TLabel",
                  text="此处为本机回环调试：请求帧直接交给当前从站站台处理，不经过 TCP/串口，也不需要先“启动服务”。").grid(
            row=4, column=0, columnspan=2, sticky="w", pady=(6, 0))

    # ---------------------------------------------------------------- 页签：报文日志
    def _build_log_tab(self) -> None:
        tab = ttk.Frame(self.notebook, padding=10)
        self.notebook.add(tab, text="报文日志")
        bar = ttk.Frame(tab)
        bar.pack(fill="x")
        self.log_scroll_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(bar, text="自动滚动到最新", variable=self.log_scroll_var).pack(side="left")
        ttk.Button(bar, text="清空日志", command=self._clear_log).pack(side="left", padx=(10, 0))
        ttk.Label(bar, text="记录 TCP/串口服务收到的每一帧 RX / TX 十六进制与连接事件",
                  style="Hint.TLabel").pack(side="left", padx=(10, 0))

        body = ttk.Frame(tab)
        body.pack(fill="both", expand=True, pady=(8, 0))
        body.rowconfigure(0, weight=1)
        body.columnconfigure(0, weight=1)
        self.log_text = tk.Text(body, wrap="none", font=("Consolas", 9), state="disabled",
                                bg="#151515", fg="#cccccc", insertbackground="#cccccc")
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.log_text.yview)
        hsb = ttk.Scrollbar(body, orient="horizontal", command=self.log_text.xview)
        self.log_text.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.log_text.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

    # ================================================================ 仪表列表
    def _refresh_meter_tree(self, select: int | None = None) -> None:
        if select is None:
            select = self._current_idx
        meters = self.station.meters
        self._suppress_select = True
        try:
            self.meter_tree.delete(*self.meter_tree.get_children())
            for i, m in enumerate(meters):
                self.meter_tree.insert("", "end", iid=str(i), values=(
                    m.name, _type_text(m.mtype), format_address(m.address),
                    "支持" if m.cipher else "不支持",
                ))
            if meters:
                select = max(0, min(int(select), len(meters) - 1))
                self.meter_tree.selection_set(str(select))
                self.meter_tree.focus(str(select))
                self._current_idx = select
            else:
                self._current_idx = 0
        finally:
            self._suppress_select = False
        labels = [f"{m.name} [{_type_text(m.mtype)}] {format_address(m.address)}" for m in meters]
        self.dbg_meter_combo.configure(values=labels)
        if meters and self.dbg_meter_var.get() not in labels:
            idx = self._current_idx if self._current_idx < len(labels) else 0
            self.dbg_meter_var.set(labels[idx])
        elif meters:
            self.dbg_meter_var.set(labels[min(self._current_idx, len(labels) - 1)])

    def _on_meter_tree_select(self, _event=None) -> None:
        if self._suppress_select:
            return
        sel = self.meter_tree.selection()
        if not sel:
            return
        self._current_idx = int(sel[0])
        self._on_meter_select()

    def _on_meter_select(self, _event=None) -> None:
        m = self._selected_meter()
        if m is None:
            self.data_title_var.set("未选择仪表")
            return
        self._load_meter_to_form()
        labels = self.dbg_meter_combo.cget("values")
        if labels and self._current_idx < len(labels):
            self._suppress_select = True
            self.dbg_meter_var.set(labels[self._current_idx])
            self._suppress_select = False
        self.dbg_key_var.set(m.key.hex().upper())

    def _selected_meter(self) -> Meter | None:
        if 0 <= self._current_idx < len(self.station.meters):
            return self.station.meters[self._current_idx]
        return None

    def _add_meter(self) -> None:
        initial = {
            "name": f"新仪表-{len(self.station.meters) + 1:02d}",
            "type_text": TYPE_CHOICES[0],
            "address": self._next_address(),
            "key": C.DEFAULT_KEY,
            "cipher": True,
        }
        MeterDialog(self, initial, on_ok=self._add_meter_ok)

    def _add_meter_ok(self, cfg: dict) -> None:
        try:
            meter = Meter(cfg)
        except Exception as exc:
            messagebox.showerror("添加失败", str(exc), parent=self)
            return
        self.station.meters.append(meter)
        idx = len(self.station.meters) - 1
        self._refresh_meter_tree(select=idx)
        self._current_idx = idx
        self._on_meter_select()
        logging.getLogger("cjt188.gui").info("已添加仪表：%s（%s，地址 %s）", meter.name, _type_text(meter.mtype),
                                             format_address(meter.address))

    def _edit_meter(self) -> None:
        m = self._selected_meter()
        if m is None:
            return
        initial = {
            "name": m.name,
            "type_text": _type_text(m.mtype),
            "address": format_address(m.address),
            "key": m.key.hex().upper(),
            "cipher": bool(m.cipher),
        }
        MeterDialog(self, initial, on_ok=self._edit_meter_ok, title="编辑仪表")

    def _edit_meter_ok(self, cfg: dict) -> None:
        m = self._selected_meter()
        if m is None:
            return
        m.name = cfg["name"]
        m.mtype = cfg["type"]
        m.kind = C.meter_kind(m.mtype)
        m.address = parse_address(cfg["address"])
        m.key = parse_key(cfg["key"])
        m.cipher = bool(cfg["cipher"])
        self._refresh_meter_tree(select=self._current_idx)
        self._on_meter_select()
        logging.getLogger("cjt188.gui").info("已修改仪表：%s（%s，地址 %s）", m.name, _type_text(m.mtype),
                                             format_address(m.address))

    def _delete_meter(self) -> None:
        m = self._selected_meter()
        if m is None:
            return
        if len(self.station.meters) <= 1:
            messagebox.showwarning("无法删除", "至少保留一块仪表。", parent=self)
            return
        if not messagebox.askyesno("删除仪表", f"确定删除“{m.name}”？", parent=self):
            return
        del self.station.meters[self._current_idx]
        idx = min(self._current_idx, len(self.station.meters) - 1)
        self._refresh_meter_tree(select=idx)
        self._on_meter_select()
        logging.getLogger("cjt188.gui").info("已删除仪表：%s", m.name)

    def _next_address(self) -> str:
        used = {format_address(m.address) for m in self.station.meters}
        for n in range(1, 1000):
            addr = make_address(f"{n:010d}", "1001")
            if addr not in used:
                return addr
        return make_address("0000000999", "1001")

    # ================================================================ 仪表数据表单
    @staticmethod
    def _fmt_num(value) -> str:
        if isinstance(value, Decimal):
            s = format(value.normalize(), "f")
            return "0" if s in ("-0", "") else s
        return str(value)

    @classmethod
    def _fmt_field_value(cls, key: str, value) -> str:
        """表单显示用格式：累加产生的小数按字段精度四舍五入，避免输入框里出现长串尾数。"""
        if isinstance(value, Decimal):
            decimals = LIVE_DISPLAY_DECIMALS.get(key, 4)
            q = value.quantize(Decimal(1).scaleb(-decimals), rounding=ROUND_HALF_UP)
            return cls._fmt_num(q)
        return str(value)

    def _load_meter_to_form(self) -> None:
        m = self._selected_meter()
        if m is None:
            return
        heat = m.kind == "heat"
        self.data_title_var.set(f"{m.name}　|　{_type_text(m.mtype)}　|　地址 {format_address(m.address)}")
        if heat:
            self.heat_frame.grid()
        else:
            self.heat_frame.grid_remove()
        for key, var in self.data_vars.items():
            applicable = True
            if key in HEAT_ONLY_FIELDS:
                applicable = heat
            elif key in FLOW_ONLY_FIELDS:
                applicable = not heat
            if applicable:
                var.set(self._fmt_field_value(key, getattr(m, key)))
            else:
                var.set("—")
            self.data_inputs[key].configure(state="normal" if applicable else "disabled")
        self._form_snapshot = {key: var.get() for key, var in self.data_vars.items()}
        self.flag_vars["valve_open"].set(bool(m.valve_open))
        self.flag_vars["valve_fault"].set(bool(m.valve_fault))
        self.flag_vars["battery_low"].set(bool(m.battery_low))
        self.status_bits_var.set(str(m.vendor_status))
        self.sim_var.set(self._fmt_num(m.simulate_flow))
        self.speed_var.set(self._fmt_num(m.simulate_speed))
        self._update_rate_hint()
        self.info_var.set(
            f"类型分组：{'热量表（heat）' if heat else '流量类（flow）'}　密文：{'支持' if m.cipher else '不支持'}　"
            f"密钥：{m.key.hex().upper()}\n"
            f"出厂启用：{'是' if m.factory_enabled else '否'}　检定模式：{'是' if m.calibration_mode else '否'}"
        )
        self._update_clock_label()

    def _update_rate_hint(self) -> None:
        """实时显示当前「流速 × 倍速」折算出的每秒 / 每小时累加量。"""
        try:
            flow = Decimal(self.sim_var.get().strip() or "0")
            speed = Decimal(self.speed_var.get().strip() or "1")
        except (InvalidOperation, AttributeError):
            self.rate_hint_var.set("当前等效：流速 / 倍速请输入数字")
            return
        if flow <= 0:
            self.rate_hint_var.set("当前等效：未开启（流速为 0，静态模拟）")
            return
        if speed <= 0:
            self.rate_hint_var.set("当前等效：倍速应大于 0")
            return
        per_sec = (flow * speed / Decimal(3600)).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
        per_hour = flow * speed
        self.rate_hint_var.set(
            f"当前等效：每秒 +{self._fmt_num(per_sec)} m³（每小时 +{self._fmt_num(per_hour)} m³）"
        )

    def _update_clock_label(self) -> None:
        m = self._selected_meter()
        if m is None:
            self.clock_var.set("仪表时钟：—")
        else:
            self.clock_var.set(f"仪表时钟：{m.now().strftime(C.TIME_FMT)}")

    def _apply_form(self) -> None:
        m = self._selected_meter()
        if m is None:
            return
        heat = m.kind == "heat"
        try:
            for key, var in self.data_vars.items():
                if key in HEAT_ONLY_FIELDS and not heat:
                    continue
                if key in FLOW_ONLY_FIELDS and heat:
                    continue
                text = var.get().strip()
                if not text:
                    raise ValueError("存在空字段")
                if key in ("settle_day", "read_day"):
                    val = int(text)
                    if not 1 <= val <= 31:
                        raise ValueError("结算日 / 抄表日应为 1~31 的整数")
                    setattr(m, key, val)
                else:
                    val = Decimal(text)
                    if val < 0:
                        raise ValueError("数值不能为负数")
                    setattr(m, key, val)
            m.valve_open = bool(self.flag_vars["valve_open"].get())
            m.valve_fault = bool(self.flag_vars["valve_fault"].get())
            m.battery_low = bool(self.flag_vars["battery_low"].get())
            vs = int(self.status_bits_var.get().strip() or "0")
            if not 0 <= vs <= 31:
                raise ValueError("厂商状态位应为 0~31")
            m.vendor_status = vs
            sim = Decimal(self.sim_var.get().strip() or "0")
            if sim < 0:
                raise ValueError("用量模拟流速不能为负数")
            speed = Decimal(self.speed_var.get().strip() or "1")
            if speed <= 0:
                raise ValueError("时间倍速应大于 0（1 = 实时）")
            m.simulate_flow = sim
            m.simulate_speed = speed
            m._last_tick = m.now()
        except (InvalidOperation, ValueError) as exc:
            messagebox.showerror("参数错误", f"请检查输入：{exc}", parent=self)
            return
        self._load_meter_to_form()
        self._refresh_meter_tree(select=self._current_idx)
        logging.getLogger("cjt188.gui").info("已应用修改：%s（累积流量 %s m³，模拟流速 %s m³/h，时间倍速 ×%s）",
                                             m.name, self._fmt_num(m.total), self._fmt_num(m.simulate_flow),
                                             self._fmt_num(m.simulate_speed))

    # ================================================================ 服务启停
    def _toggle_service(self) -> None:
        if self.running:
            self._stop_service()
        else:
            self._start_service()

    def _start_service(self) -> None:
        try:
            preamble = int(self.preamble_var.get().strip())
            if not 0 <= preamble <= 4:
                raise ValueError("前导 FE 字节数应为 0~4")
            delay_ms = float(self.delay_var.get().strip() or "0")
            if delay_ms < 0:
                raise ValueError("应答延时不能为负数")
            self.station.preamble = preamble

            if self.transport_var.get() == "tcp":
                host = self.host_var.get().strip() or "127.0.0.1"
                port = int(self.port_var.get().strip())
                if not 0 < port <= 65535:
                    raise ValueError("端口应在 1~65535 之间")
                server = TcpServer(host, port, self.station,
                                   logger=logging.getLogger("cjt188.server"), reply_delay=delay_ms / 1000.0)
                server.start()
                desc = f"TCP {host}:{server.port}"
            else:
                ser_port = self.serial_port_var.get().strip()
                if not ser_port:
                    raise ValueError("请填写或选择串口名，如 COM3")
                baud = int(self.baud_var.get().strip())
                parity = self.parity_var.get().strip()[0].upper()
                server = SerialServer(ser_port, self.station, baud=baud, parity=parity,
                                      logger=logging.getLogger("cjt188.serial"))
                server.start()
                desc = f"串口 {ser_port} {baud}bps 8{parity}1"
            self.server = server
            self.running = True
        except Exception as exc:
            self.server = None
            self.running = False
            messagebox.showerror("启动服务失败", str(exc), parent=self)
            self._update_service_status(False, "")
            return
        self._update_service_status(True, desc)

    def _stop_service(self) -> None:
        if self.server is not None:
            try:
                self.server.stop()
            except Exception:
                pass
        self.server = None
        self.running = False
        self._update_service_status(False, "")

    def _update_service_status(self, running: bool, desc: str) -> None:
        self._set_service_widgets_enabled(not running)
        if running:
            self.service_btn.configure(text="停止服务")
            self.status_var.set(f"● 运行中 — {desc}")
            self.status_label.configure(foreground="#1a7f37")
        else:
            self.service_btn.configure(text="启动服务")
            self.status_var.set("● 已停止")
            self.status_label.configure(foreground="#b00020")

    # ================================================================ 主站调试
    def _dbg_meter(self) -> Meter | None:
        values = self.dbg_meter_combo.cget("values")
        try:
            idx = list(values).index(self.dbg_meter_var.get())
        except ValueError:
            idx = self._current_idx
        if 0 <= idx < len(self.station.meters):
            return self.station.meters[idx]
        messagebox.showinfo("提示", "请先选择目标仪表。", parent=self)
        return None

    def _on_dbg_meter_change(self, _event=None) -> None:
        m = self._dbg_meter()
        if m is not None:
            self.dbg_key_var.set(m.key.hex().upper())

    def _selected_di(self) -> int:
        text = self.dbg_di_var.get().strip()
        token = text.split()[0]
        if "X" in token.upper():
            token = token.upper().replace("X", "0")
        return int(token, 16)

    def _dbg_ser(self) -> int:
        ser = int(self.dbg_ser_var.get().strip() or "0")
        if not 0 <= ser <= 255:
            raise ValueError("SER 应为 0~255")
        return ser

    def _dbg_read(self, read_address: bool = False) -> None:
        m = self._dbg_meter()
        if m is None:
            return
        try:
            ser = self._dbg_ser()
            di = C.DI_READ_ADDRESS if read_address else self._selected_di()
            cipher = bool(self.dbg_cipher_var.get())
            frame = build_read_frame(m.mtype, m.address, di, ser=ser, cipher=cipher,
                                     func=C.CTRL_READ_ADDR if read_address else C.CTRL_READ)
        except Exception as exc:
            messagebox.showerror("参数错误", str(exc), parent=self)
            return
        self._loopback(frame, self.dbg_key_var.get().strip() if cipher else None)

    def _dbg_quick_read(self, di: int) -> None:
        m = self._dbg_meter()
        if m is None:
            return
        try:
            ser = self._dbg_ser()
            cipher = bool(self.dbg_cipher_var.get())
            frame = build_read_frame(m.mtype, m.address, di, ser=ser, cipher=cipher)
        except Exception as exc:
            messagebox.showerror("参数错误", str(exc), parent=self)
            return
        self._loopback(frame, self.dbg_key_var.get().strip() if cipher else None)

    def _dbg_write(self, func: int = C.CTRL_WRITE, di: int | None = None, payload_hex: str | None = None) -> None:
        m = self._dbg_meter()
        if m is None:
            return
        try:
            ser = self._dbg_ser()
            if di is None:
                di = self._selected_di()
            if payload_hex is None:
                payload_hex = self.dbg_payload_var.get().strip()
            payload = parse_hex(payload_hex) if payload_hex else b""
            cipher = bool(self.dbg_cipher_var.get())
            if cipher:
                key = self.dbg_key_var.get().strip()
                if not key:
                    raise ValueError("密文写需要在“密钥”中填写 16 字节 SM4 密钥")
                frame = build_cipher_write_frame(m.mtype, m.address, di, payload, key, ser=ser, func=func)
            else:
                frame = build_write_frame(m.mtype, m.address, di, payload, ser=ser, func=func)
        except Exception as exc:
            messagebox.showerror("参数错误", str(exc), parent=self)
            return
        self._loopback(frame, self.dbg_key_var.get().strip() if cipher else None)

    def _dbg_quick_write(self, di: int, payload_hex: str) -> None:
        self._dbg_write(C.CTRL_WRITE, di=di, payload_hex=payload_hex)

    def _loopback(self, frame: bytes, key_hex: str | None) -> None:
        self._append_debug(f"TX {format_hex(bytes([0xFE, 0xFE]) + frame)}")
        try:
            resp = self.station.handle_frame(parse_frame(frame))
        except Exception as exc:
            self._append_debug(f"  ! 请求处理异常: {exc}\n")
            return
        if resp is None:
            self._append_debug("  （从站未应答：地址/类型不匹配、广播或无需应答）\n")
            return
        raw = bytes(resp).lstrip(b"\xFE")
        try:
            self._append_debug(describe_frame(parse_frame(raw), key=key_hex or None) + "\n")
        except Exception as exc:
            self._append_debug(f"  ! 应答解析失败: {exc}  原始={format_hex(resp)}\n")
        self._refresh_meter_tree(select=self._current_idx)
        if self._selected_meter() is not None:
            self._update_clock_label()
        # 写操作可能改变仪表数据：同步刷新表单显示（不改动未保存的输入则直接重载）
        if self._selected_meter() is not None and frame[9] & 0x7F == C.CTRL_WRITE:
            self._load_meter_to_form()

    def _append_debug(self, text: str) -> None:
        self.debug_text.configure(state="normal")
        self.debug_text.insert("end", text + ("" if text.endswith("\n") else "\n"))
        self.debug_text.see("end")
        self.debug_text.configure(state="disabled")

    def _clear_debug(self) -> None:
        self.debug_text.configure(state="normal")
        self.debug_text.delete("1.0", "end")
        self.debug_text.configure(state="disabled")

    # ================================================================ 日志
    def _append_log(self, line: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", line + "\n")
        try:
            lines = int(self.log_text.index("end-1c").split(".")[0])
            if lines > 2000:
                self.log_text.delete("1.0", f"{lines - 2000}.0")
        except tk.TclError:
            pass
        if self.log_scroll_var.get():
            self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _poll_logs(self) -> None:
        drained = 0
        while drained < 200:
            try:
                line = self._log_queue.get_nowait()
            except queue.Empty:
                break
            self._append_log(line)
            drained += 1
        self._log_after = self.after(120, self._poll_logs)

    def _tick_clock(self) -> None:
        """周期任务（每 500 ms）：驱动全部仪表的用量模拟累加，并刷新当前仪表的时钟与实时数值。"""
        if self._clock_after:
            try:
                self.after_cancel(self._clock_after)
            except Exception:
                pass
        for meter in list(self.station.meters):
            try:
                meter.tick()
            except Exception:
                pass
        self._update_clock_label()
        self._refresh_live_fields()
        self._clock_after = self.after(500, self._tick_clock)

    def _refresh_live_fields(self) -> None:
        """把因用量模拟而变化的字段刷新到表单；用户已手动改动（与快照不一致）的输入框不覆盖。"""
        m = self._selected_meter()
        if m is None:
            return
        heat = m.kind == "heat"
        for key in LIVE_VALUE_FIELDS:
            var = self.data_vars.get(key)
            if var is None:
                continue
            if key in HEAT_ONLY_FIELDS and not heat:
                continue
            if self._form_snapshot.get(key) != var.get():
                continue
            text = self._fmt_field_value(key, getattr(m, key))
            if text != var.get():
                var.set(text)
                self._form_snapshot[key] = text

    # ================================================================ 退出
    def _on_close(self) -> None:
        try:
            if self.running:
                self._stop_service()
        finally:
            for attr in ("_log_after", "_clock_after"):
                aid = getattr(self, attr, None)
                if aid:
                    try:
                        self.after_cancel(aid)
                    except Exception:
                        pass
                    setattr(self, attr, None)
            try:
                self._gui_logger.removeHandler(self._log_handler)
            except Exception:
                pass
            self.destroy()


# ==================================================================== 入口
def run_gui(config: str | None = None, tcp: str = "127.0.0.1:18801") -> int:
    # 高分屏清晰显示：已在模块加载时调用 _enable_dpi_awareness()
    meters = None
    preamble = 4
    if config:
        import json
        from .cli import normalize_meter_cfg
        with open(config, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
        meters = [Meter(normalize_meter_cfg(m)) for m in cfg.get("meters", [])]
        preamble = int(cfg.get("preamble", 4))

    app = SimulatorApp(meters=meters, preamble=preamble, tcp=tcp)
    if tcp and ":" in tcp:
        host, _, port = tcp.rpartition(":")
        if host:
            app.host_var.set(host)
        if port.isdigit():
            app.port_var.set(port)
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_gui())