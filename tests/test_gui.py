"""桌面 GUI（tkinter）冒烟测试：构建窗口、表单应用、主站回环调试、TCP 启停。"""
import socket
import time
import unittest
from datetime import timedelta
from decimal import Decimal

try:
    import tkinter as tk
except Exception:  # pragma: no cover
    tk = None

from cjt188.codec import format_address
from cjt188.master import TcpClient, build_read_frame
from cjt188.model import Meter


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipIf(tk is None, "当前环境无 tkinter")
class GuiSmokeTest(unittest.TestCase):
    def setUp(self):
        from cjt188.gui import SimulatorApp
        self.meters = [
            Meter({"name": "冷水表", "type": 0x10, "address": "10010000000001"}),
            Meter({"name": "热量表", "type": 0x22, "address": "10010000000002"}),
        ]
        try:
            self.app = SimulatorApp(meters=self.meters)
        except tk.TclError as exc:  # 无显示环境
            self.skipTest(f"无法创建 Tk 窗口: {exc}")
        self.app.withdraw()
        self.app.update()

    def tearDown(self):
        app = getattr(self, "app", None)
        if app is not None:
            try:
                app._on_close()
            except tk.TclError:
                pass

    def test_initial_tree_and_selection(self):
        tree = self.app.meter_tree
        self.assertEqual(len(tree.get_children()), 2)
        self.assertEqual(tree.item("0", "values")[2], "10010000000001")
        self.assertEqual(self.app._selected_meter().name, "冷水表")
        # 冷水表：热量表字段被禁用并隐藏
        self.assertEqual(str(self.app.heat_frame.winfo_manager()), "")
        self.assertEqual(str(self.app.data_inputs["temperature"].cget("state")), "normal")
        self.assertEqual(str(self.app.data_inputs["settle_heat"].cget("state")), "disabled")

    def test_select_heat_meter(self):
        self.app.meter_tree.selection_set("1")
        self.app._on_meter_tree_select()
        self.assertEqual(self.app._selected_meter().name, "热量表")
        self.assertNotEqual(str(self.app.heat_frame.winfo_manager()), "")
        self.assertEqual(str(self.app.data_inputs["settle_heat"].cget("state")), "normal")
        self.assertEqual(str(self.app.data_inputs["temperature"].cget("state")), "disabled")

    def test_apply_form_updates_meter(self):
        app = self.app
        app.data_vars["total"].set("2000.5")
        app.data_vars["instant_flow"].set("0.8")
        app.data_vars["settle_day"].set("15")
        app.flag_vars["valve_open"].set(False)
        app.flag_vars["battery_low"].set(True)
        app.status_bits_var.set("3")
        app.sim_var.set("0.1")
        app._apply_form()
        m = app._selected_meter()
        self.assertEqual(m.total, Decimal("2000.5"))
        self.assertEqual(m.instant_flow, Decimal("0.8"))
        self.assertEqual(m.settle_day, 15)
        self.assertFalse(m.valve_open)
        self.assertTrue(m.battery_low)
        self.assertEqual(m.vendor_status, 3)
        self.assertEqual(m.simulate_flow, Decimal("0.1"))
        # 状态字节：阀关(D0=1) + 欠压(D2=1) + 厂商位 3<<3
        st = m.status_bytes()
        self.assertEqual(st[0], 0x01 | 0x04 | (3 << 3))

    def test_apply_form_rejects_bad_input(self):
        app = self.app
        app.data_vars["total"].set("abc")
        import tkinter.messagebox as mb
        orig = mb.showerror
        mb.showerror = lambda *a, **k: None
        try:
            app._apply_form()
        finally:
            mb.showerror = orig
        self.assertEqual(app._selected_meter().total, Decimal("1234.56"))

    def test_debug_loopback_read_and_write(self):
        app = self.app
        app._dbg_read(False)
        out = app.debug_text.get("1.0", "end")
        self.assertIn("TX FE FE 68", out)
        self.assertIn("[从站应答]", out)
        self.assertIn("901FH", out)
        # 写阀门关闭：直接回环
        app._dbg_quick_write(0xA017, "99")
        self.assertFalse(app._selected_meter().valve_open)
        out = app.debug_text.get("1.0", "end")
        self.assertIn("A017", out)

    def test_debug_cipher_read(self):
        app = self.app
        app.dbg_cipher_var.set(True)
        app.dbg_key_var.set(app._selected_meter().key.hex().upper())
        app._dbg_read(False)
        out = app.debug_text.get("1.0", "end")
        self.assertIn("SM4-CBC 解密", out)

    def test_add_and_delete_meter(self):
        app = self.app
        app._add_meter_ok({"name": "燃气表", "type": 0x30, "address": "10010000000009",
                           "key": "00112233445566778899AABBCCDDEEFF", "cipher": False})
        self.assertEqual(len(app.station.meters), 3)
        self.assertEqual(app._selected_meter().name, "燃气表")
        self.assertEqual(len(app.meter_tree.get_children()), 3)
        app._delete_meter() if False else None
        # 直接删除（绕过确认框）
        import tkinter.messagebox as mb
        orig = mb.askyesno
        mb.askyesno = lambda *a, **k: True
        try:
            app._delete_meter()
        finally:
            mb.askyesno = orig
        self.assertEqual(len(app.station.meters), 2)

    def test_edit_meter(self):
        app = self.app
        app._edit_meter_ok({"name": "冷水表-改", "type": 0x22, "address": "10010000000008",
                            "key": "11223344556677889900AABBCCDDEEFF", "cipher": False})
        m = app.station.meters[0]
        self.assertEqual(m.name, "冷水表-改")
        self.assertEqual(m.mtype, 0x22)
        self.assertEqual(m.kind, "heat")
        self.assertEqual(format_address(m.address), "10010000000008")
        self.assertFalse(m.cipher)
        self.assertEqual(m.key.hex().upper(), "11223344556677889900AABBCCDDEEFF")
        self.assertEqual(app.meter_tree.item("0", "values")[0], "冷水表-改")
        # 改回冷水表
        app._edit_meter_ok({"name": "冷水表", "type": 0x10, "address": "10010000000001",
                            "key": "00112233445566778899AABBCCDDEEFF", "cipher": True})
        self.assertEqual(app.station.meters[0].kind, "flow")

    def test_tcp_service_start_and_transact(self):
        app = self.app
        port = _free_port()
        app.port_var.set(str(port))
        app._start_service()
        self.assertTrue(app.running)
        self.assertIn("TCP", app.status_var.get())
        try:
            m = app.station.meters[0]
            with TcpClient("127.0.0.1", port, timeout=2.0) as client:
                frames = client.transact(build_read_frame(m.mtype, m.address, 0x901F, ser=1))
            self.assertEqual(len(frames), 1)
            self.assertEqual(frames[0].di, 0x901F)
            # 轮询日志队列，确认 RX/TX 进入界面日志
            deadline = time.time() + 2.0
            text = ""
            while time.time() < deadline:
                app.update()
                text = app.log_text.get("1.0", "end")
                if "RX" in text and "TX" in text:
                    break
                time.sleep(0.05)
            self.assertIn("RX", text)
            self.assertIn("TX", text)
        finally:
            app._stop_service()
        self.assertFalse(app.running)
        self.assertIn("已停止", app.status_var.get())
        self.assertEqual(app.host_var.get(), "127.0.0.1")
        self.assertEqual(str(app.service_btn.cget("text")), "启动服务")

    def test_transport_switch(self):
        app = self.app
        app.transport_var.set("serial")
        app._on_transport_change()
        self.assertEqual(str(app.tcp_frame.winfo_manager()), "")
        self.assertNotEqual(str(app.serial_frame.winfo_manager()), "")
        app.transport_var.set("tcp")
        app._on_transport_change()
        self.assertNotEqual(str(app.tcp_frame.winfo_manager()), "")
        self.assertEqual(str(app.serial_frame.winfo_manager()), "")

    def test_live_simulation_accumulates_and_refreshes_form(self):
        """用量模拟：GUI 定时器驱动累加，并把新数值刷新到表单（无需等待主站请求）。"""
        app = self.app
        app.sim_var.set("3.6")          # 3.6 m³/h = 0.001 m³/s
        app._apply_form()
        m = app._selected_meter()
        self.assertEqual(m.simulate_flow, Decimal("3.6"))
        before_total = m.total
        before_hours = m.work_hours
        # 模拟已经过去了 10 秒（不真正 sleep）
        m._last_tick = m.now() - timedelta(seconds=10)
        app._tick_clock()
        self.assertAlmostEqual(float(m.total - before_total), 0.01, places=6)
        self.assertAlmostEqual(float(m.work_hours - before_hours), 10 / 3600, places=6)
        self.assertEqual(str(app.data_vars["instant_flow"].get()), "3.6")
        self.assertEqual(app.data_vars["total"].get(), app._fmt_field_value("total", m.total))
        # 表单显示的是四舍五入后的短数字，而不是长尾小数
        self.assertLessEqual(len(app.data_vars["total"].get().split(".")[-1]), 4)

    def test_live_refresh_keeps_user_editing(self):
        """定时刷新不覆盖用户正在编辑（尚未应用）的字段。"""
        app = self.app
        app.sim_var.set("3.6")
        app._apply_form()
        m = app._selected_meter()
        app.data_vars["total"].set("88888")
        m._last_tick = m.now() - timedelta(seconds=10)
        app._tick_clock()
        self.assertGreater(m.total, Decimal("1234.56"))
        self.assertEqual(app.data_vars["total"].get(), "88888")
        # 未改动的字段仍然被刷新
        self.assertEqual(app.data_vars["work_hours"].get(), app._fmt_field_value("work_hours", m.work_hours))

    def test_heat_meter_live_simulation_updates_heat_fields(self):
        app = self.app
        app.meter_tree.selection_set("1")
        app._on_meter_tree_select()
        app.sim_var.set("3.6")
        app._apply_form()
        m = app._selected_meter()
        before_heat = m.current_heat
        m._last_tick = m.now() - timedelta(seconds=60)
        app._tick_clock()
        self.assertGreater(m.current_heat, before_heat)
        self.assertEqual(app.data_vars["current_heat"].get(), app._fmt_field_value("current_heat", m.current_heat))

    def test_rate_hint_and_time_speed(self):
        """时间倍速：每秒增量 = 流速 ÷ 3600 × 倍速；流速/倍速变化时提示文字同步更新。"""
        app = self.app
        app.sim_var.set("1")
        app.speed_var.set("1")
        self.assertIn("每秒 +0.000278 m³", app.rate_hint_var.get())
        self.assertIn("每小时 +1 m³", app.rate_hint_var.get())
        app.speed_var.set("3600")
        self.assertIn("每秒 +1 m³", app.rate_hint_var.get())
        app.sim_var.set("0")
        self.assertIn("未开启", app.rate_hint_var.get())
        # 应用倍速：10 秒实时 → 模拟时间 10 s × 3600 = 10 h → 1 m³/h 累加 10 m³
        app.sim_var.set("1")
        app.speed_var.set("3600")
        app._apply_form()
        m = app._selected_meter()
        self.assertEqual(m.simulate_speed, Decimal("3600"))
        before = m.total
        m._last_tick = m.now() - timedelta(seconds=10)
        app._tick_clock()
        self.assertAlmostEqual(float(m.total - before), 10.0, places=4)
        self.assertAlmostEqual(float(m.work_hours - Decimal("8760")), 10 / 3600 * 3600, places=4)

    def test_invalid_speed_rejected(self):
        app = self.app
        app.speed_var.set("0")
        import tkinter.messagebox as mb
        orig = mb.showerror
        mb.showerror = lambda *a, **k: None
        try:
            app._apply_form()
        finally:
            mb.showerror = orig
        self.assertEqual(app._selected_meter().simulate_speed, Decimal("1"))

    def test_window_icon_is_applied(self):
        import ctypes
        import os
        from cjt188.gui import _app_icon_path
        path = _app_icon_path()
        self.assertIsNotNone(path)
        self.assertTrue(os.path.isfile(path))
        self.assertTrue(path.lower().endswith("app.ico"))
        # Windows：窗口已挂上自定义图标（WM_GETICON 返回非空 HICON）
        hwnd = int(self.app.wm_frame(), 16)
        u = ctypes.windll.user32
        u.SendMessageW.restype = ctypes.c_void_p
        u.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
        self.assertTrue(u.SendMessageW(hwnd, 0x007F, 0, 0))  # ICON_SMALL
        self.assertTrue(u.SendMessageW(hwnd, 0x007F, 1, 0))  # ICON_BIG


if __name__ == "__main__":
    unittest.main()