@echo off
chcp 65001 >nul
rem 重新打包单文件 exe：dist\cjt188-simulator.exe（需要已安装 pyinstaller：python -m pip install pyinstaller）
cd /d "%~dp0"

rem PyInstaller 需要能发现可用的 Tcl/Tk；本项目的 cjt188\tcl 自带 8.6.15 脚本库
set "TCL_LIBRARY=%~dp0cjt188\tcl\tcl8.6"
set "TK_LIBRARY=%~dp0cjt188\tcl\tk8.6"

python -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name cjt188-simulator --icon app.ico ^
  --add-data "app.ico;." ^
  --hidden-import serial.tools.list_ports ^
  --hidden-import serial.tools.list_ports_windows ^
  gui_entry.py
if errorlevel 1 pause