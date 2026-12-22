"""传输层：TCP 服务端（便于与虚拟串口/采集网关/测试工具对接）与串口服务端（RS-485）。"""
from __future__ import annotations

import logging
import socket
import threading
import time

from .codec import FrameStream, format_hex
from .station import Station


class TcpServer:
    """多客户端 TCP 服务：每个连接独立拆帧，收到的完整帧交给 Station 处理并回写应答。"""

    def __init__(self, host: str, port: int, station: Station,
                 logger: logging.Logger | None = None, reply_delay: float = 0.0):
        self.host = host
        self.port = port
        self.station = station
        self.log = logger or logging.getLogger("cjt188.server")
        self.reply_delay = max(0.0, reply_delay)
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()

    def bind(self) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(16)
        sock.settimeout(0.2)
        self._sock = sock
        self.port = sock.getsockname()[1]
        return self.port

    def start(self) -> int:
        """后台线程启动，返回实际监听端口。"""
        if self._sock is None:
            self.bind()
        self._thread = threading.Thread(target=self._accept_loop, name="cjt188-tcp", daemon=True)
        self._thread.start()
        self.log.info("CJ/T 188 从站模拟器 TCP 服务已启动: %s:%d", self.host, self.port)
        return self.port

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                conn, peer = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._client_loop, args=(conn, peer), daemon=True)
            t.start()

    def _client_loop(self, conn: socket.socket, peer) -> None:
        stream = FrameStream(on_error=lambda raw, exc: self.log.warning("丢弃非法帧 %s (%s)", format_hex(raw), exc))
        conn.settimeout(0.3)
        with self._clients_lock:
            self._clients.add(conn)
        self.log.info("客户端接入 %s:%s", peer[0], peer[1])
        try:
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not chunk:
                    break
                for frame in stream.feed(chunk):
                    resp = self.station.handle_frame(frame)
                    if resp:
                        if self.reply_delay:
                            time.sleep(self.reply_delay)
                        try:
                            conn.sendall(resp)
                        except OSError:
                            return
        finally:
            with self._clients_lock:
                self._clients.discard(conn)
            try:
                conn.close()
            except OSError:
                pass
            self.log.info("客户端断开 %s:%s", peer[0], peer[1])

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        with self._clients_lock:
            for c in list(self._clients):
                try:
                    c.close()
                except OSError:
                    pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)

    def serve_forever(self) -> None:
        if self._sock is None:
            self.bind()
        self.start()
        try:
            while not self._stop.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.log.info("收到中断，正在停止 TCP 服务…")
        finally:
            self.stop()


class SerialServer:
    """串口（RS-485）从站服务：8 数据位、偶校验（默认）、1 停止位，可在后台线程启动/停止。"""

    def __init__(self, port: str, station: Station, baud: int = 2400, parity: str = "E",
                 logger: logging.Logger | None = None):
        self.port = port
        self.station = station
        self.baud = baud
        self.parity = parity.upper()
        if self.parity not in ("E", "N", "O"):
            raise ValueError("校验位只能是 E(偶校验) / N(无校验) / O(奇校验)")
        self.log = logger or logging.getLogger("cjt188.serial")
        self._stop = threading.Event()
        self._ser = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        try:
            import serial  # type: ignore
        except ImportError as exc:  # pragma: no cover - 取决于运行环境
            raise RuntimeError("串口模式需要安装 pyserial：python -m pip install pyserial") from exc
        self._ser = serial.Serial(port=self.port, baudrate=self.baud, bytesize=8,
                                  parity=self.parity, stopbits=1, timeout=0.1)
        self._thread = threading.Thread(target=self._loop, name="cjt188-serial", daemon=True)
        self._thread.start()
        self.log.info("CJ/T 188 从站模拟器串口服务已启动: %s %dbps 8%s1", self.port, self.baud, self.parity)

    def _loop(self) -> None:
        ser = self._ser
        stream = FrameStream(on_error=lambda raw, exc: self.log.warning("丢弃非法帧 %s (%s)", format_hex(raw), exc))
        try:
            while not self._stop.is_set():
                try:
                    chunk = ser.read(ser.in_waiting or 1)
                except Exception as exc:  # 串口被拔出等
                    if not self._stop.is_set():
                        self.log.warning("串口读取异常: %s", exc)
                    break
                if not chunk:
                    continue
                for frame in stream.feed(chunk):
                    resp = self.station.handle_frame(frame)
                    if resp:
                        try:
                            ser.write(resp)
                            ser.flush()
                        except Exception as exc:
                            self.log.warning("串口写入异常: %s", exc)
                            return
        finally:
            try:
                ser.close()
            except Exception:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            if self._ser is not None:
                self._ser.close()
        except Exception:
            pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)


def serve_serial(station: Station, port: str, baud: int = 2400, parity: str = "E",
                 logger: logging.Logger | None = None) -> None:
    """串口（RS-485）从站服务（阻塞运行，Ctrl+C 退出）。"""
    log = logger or logging.getLogger("cjt188.serial")
    try:
        server = SerialServer(port, station, baud, parity, logger=log)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    try:
        server.start()
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        log.info("收到中断，正在关闭串口…")
    finally:
        server.stop()