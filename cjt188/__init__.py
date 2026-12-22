"""CJ/T 188-2018 户用计量仪表（冷水水表/热量表/燃气表）从站模拟器。"""
from __future__ import annotations

__version__ = "1.1.0"

from .codec import (  # noqa: F401
    Frame,
    FrameError,
    FrameStream,
    build_frame,
    checksum,
    format_address,
    parse_address,
    parse_frame,
)
from .model import Meter  # noqa: F401
from .station import Station  # noqa: F401

__all__ = [
    "__version__",
    "Frame",
    "FrameError",
    "FrameStream",
    "build_frame",
    "checksum",
    "format_address",
    "parse_address",
    "parse_frame",
    "Meter",
    "Station",
]