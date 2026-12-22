"""打包入口：PyInstaller 生成单个 exe 时使用，等价于 `python -m cjt188 gui [参数...]`。"""
import sys

from cjt188.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["gui", *sys.argv[1:]]))