"""LanScanner 启动器（菜单版打包入口）。

双击 exe 显示菜单：1 启动服务 / 2 修改地址端口 / 3 退出。
选启动时读取 netping.conf 注入环境变量，再启动服务，确保用最新配置。
替代旧版直接启动服务的 run.py 入口。
"""
from __future__ import annotations

import os
import sys
from pathlib import Path


def _conf_path() -> Path:
    """netping.conf 位置：打包模式在 exe 旁边，源码模式在项目根。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent / "netping.conf"
    return Path(__file__).resolve().parent.parent / "netping.conf"


def _read_conf() -> tuple[str, str]:
    host, port = "127.0.0.1", "8000"
    conf = _conf_path()
    if conf.is_file():
        for line in conf.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            k, v = k.strip(), v.strip()
            if k == "NETPING_HOST":
                host = v
            elif k == "NETPING_PORT":
                port = v
    return host, port


def _load_conf_to_env() -> None:
    """读 netping.conf 注入环境变量（已存在的环境变量优先）。"""
    conf = _conf_path()
    if not conf.is_file():
        return
    for line in conf.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if key and key not in os.environ:
            os.environ[key] = val


def _config_flow() -> bool:
    """配置面板：交互改 host/port，写 netping.conf。返回是否立即启动。"""
    host, port = _read_conf()
    print()
    print("=" * 50)
    print("  修改访问地址与端口")
    print("=" * 50)
    print()
    print(f"当前配置:")
    print(f"  访问地址: {host}")
    print(f"  访问端口: {port}")
    print()
    print("说明:")
    print("  127.0.0.1  仅本机访问")
    print("  0.0.0.0    允许局域网其他机器访问 (需开放防火墙)")
    print()
    new_host = input(f"输入访问地址 (回车保留当前 [{host}]): ").strip() or host
    new_port = input(f"输入访问端口 (回车保留当前 [{port}]): ").strip() or port
    if not new_port.isdigit() or not (1 <= int(new_port) <= 65535):
        print()
        print("  [错误] 端口必须为 1-65535 的数字")
        input("按回车返回菜单...")
        return False
    conf = _conf_path()
    conf.write_text(
        f"NETPING_HOST={new_host}\nNETPING_PORT={new_port}\n",
        encoding="utf-8",
    )
    print()
    print(f"  配置已保存到 {conf.name}")
    print(f"  新地址: {new_host}")
    print(f"  新端口: {new_port}")
    yn = input("\n立即启动服务? (回车=是, 其他=否): ").strip().lower()
    return yn in ("", "y", "yes")


def _start_service() -> None:
    """读取配置并启动服务。每次调用前重新注入环境变量，确保用最新配置。"""
    _load_conf_to_env()
    from app.main import main
    main()


def _menu() -> None:
    while True:
        print()
        print("=" * 50)
        print("  局域网扫描与 IP 冲突检测工具")
        print("=" * 50)
        print()
        print("  1) 启动服务 (默认, 直接回车)")
        print("  2) 修改访问地址 / 端口")
        print("  3) 退出")
        print()
        choice = input("请选择 [1]: ").strip() or "1"
        if choice == "1":
            _start_service()
            break
        elif choice == "2":
            if _config_flow():
                _start_service()
                break
        elif choice == "3":
            break
        else:
            print()
            print("  无效选择")


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    try:
        _menu()
    except KeyboardInterrupt:
        print("\n  已取消")
