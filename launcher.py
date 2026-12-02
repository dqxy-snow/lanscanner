"""LanScanner 启动器（菜单版打包入口）。

双击 exe 显示菜单：1 启动服务 / 2 修改地址端口 / 3 退出 / 4 安装或修复 Npcap。
选启动时读取 netping.conf 注入环境变量，再启动服务，确保用最新配置。
替代旧版直接启动服务的 run.py 入口。
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Optional


def _app_dir() -> Path:
    """程序所在目录：打包模式是 exe 旁边，源码模式是项目根。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _conf_path() -> Path:
    """netping.conf 位置：打包模式在 exe 旁边，源码模式在项目根。"""
    return _app_dir() / "netping.conf"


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


def _bundled_dir() -> Optional[Path]:
    """打包时用 --add-binary 内嵌资源所在的临时解压目录。

    只有「离线版」才会把 Npcap 安装包打进来；标准版这里拿到的是空目录，
    找不到安装包就走自动下载，行为不受影响。
    """
    if not getattr(sys, "frozen", False):
        return None
    meipass = getattr(sys, "_MEIPASS", None)
    return Path(meipass) if meipass else None


def find_npcap_installer(base_dir: Optional[Path] = None) -> Optional[Path]:
    """按优先级找官方 Npcap 安装包（不匹配卸载程序）。

    查找顺序：打包内嵌目录 → exe 同目录 → tools/ 子目录。
    内嵌目录优先，这样离线版不依赖外部文件；同时保留后两者，
    用户想换成新版本安装包时把文件放到 exe 旁边即可覆盖。
    """
    folders = []
    bundled = _bundled_dir()
    if bundled is not None:
        folders.append(bundled)
    base = base_dir or _app_dir()
    folders.extend([base, base / "tools"])

    candidates = []
    for folder in folders:
        if not folder.is_dir():
            continue
        try:
            for item in folder.iterdir():
                name = item.name.lower()
                if (item.is_file() and name.startswith("npcap")
                        and name.endswith(".exe")
                        and "uninstall" not in name):
                    candidates.append(item)
        except OSError:
            continue
    if not candidates:
        return None
    # 内嵌目录排前面，避免被同目录的旧版本抢走
    bundled_set = {p for p in candidates
                   if bundled is not None and bundled in p.parents}
    rest = [p for p in candidates if p not in bundled_set]
    rest.sort(key=lambda path: path.name.lower(), reverse=True)
    ordered = sorted(bundled_set, key=lambda path: path.name.lower(), reverse=True) + rest
    return ordered[0]


def _npcap_ready() -> bool:
    """检查 Npcap 二层能力；检查本身失败时不阻塞启动。"""
    if sys.platform != "win32":
        return True
    try:
        from app.core import arp
        return bool(arp.scapy_ready())
    except Exception:
        return True


def _http_get(url: str, timeout: int = 25) -> bytes:
    """带代理回退的 HTTP 下载：先按系统代理，失败后直连。"""
    import urllib.error
    import urllib.request

    headers = {"User-Agent": "LanScanner/1.1 (+https://github.com/dqxy-snow/lanscanner)"}
    last_exc = None
    for opener in (
        urllib.request.build_opener(),
        urllib.request.build_opener(urllib.request.ProxyHandler({})),
    ):
        try:
            req = urllib.request.Request(url, headers=headers)
            with opener.open(req, timeout=timeout) as resp:
                return resp.read()
        except Exception as exc:  # 代理坏掉时换直连再试一次
            last_exc = exc
    raise last_exc  # type: ignore[misc]


def latest_npcap_url() -> tuple[Optional[str], Optional[str]]:
    """从官网首页解析当前最新的 Npcap 安装包地址。

    返回 (下载地址, 版本号)。官网下载页是静态 HTML，链接形如
    https://npcap.com/dist/npcap-1.90.exe，直接抓页面比写死版本号可靠。
    """
    try:
        html = _http_get("https://npcap.com/", timeout=20).decode("utf-8", "ignore")
    except Exception:
        return None, None
    versions = re.findall(r"npcap-(\d+\.\d+(?:\.\d+)?)\.exe", html)
    if not versions:
        return None, None

    def key(v: str) -> tuple:
        return tuple(int(x) for x in v.split("."))

    best = max(set(versions), key=key)
    return f"https://npcap.com/dist/npcap-{best}.exe", best


def _download_file(url: str, dest: Path) -> bool:
    """分块下载并显示进度；校验是否为 PE 文件。"""
    import urllib.request

    print(f"  正在下载: {url}")
    tmp = dest.with_suffix(".part")
    try:
        headers = {"User-Agent": "LanScanner/1.1"}
        last_percent = -1
        for opener in (
            urllib.request.build_opener(),
            urllib.request.build_opener(urllib.request.ProxyHandler({})),
        ):
            try:
                req = urllib.request.Request(url, headers=headers)
                with opener.open(req, timeout=30) as resp, open(tmp, "wb") as fh:
                    total = int(resp.headers.get("Content-Length") or 0)
                    done = 0
                    while True:
                        chunk = resp.read(64 * 1024)
                        if not chunk:
                            break
                        fh.write(chunk)
                        done += len(chunk)
                        if total:
                            percent = done * 100 // total
                            if percent >= last_percent + 10:
                                last_percent = percent
                                print(f"    {percent}%  ({done // 1024} KB / {total // 1024} KB)")
                break
            except Exception as exc:
                print(f"    下载失败({type(exc).__name__})，尝试直连重试...")
                last_percent = -1
                try:
                    tmp.unlink()
                except OSError:
                    pass
        else:
            return False

        if not tmp.exists() or tmp.stat().st_size < 400 * 1024:
            print("    下载内容过小，可能失败")
            return False
        with open(tmp, "rb") as fh:
            if fh.read(2) != b"MZ":
                print("    下载内容不是可执行文件，可能被网络劫持")
                return False
        if dest.exists():
            dest.unlink()
        tmp.rename(dest)
        print(f"  已保存: {dest}")
        return True
    except Exception as exc:
        print(f"  下载出错: {type(exc).__name__}: {exc}")
        try:
            tmp.unlink()
        except OSError:
            pass
        return False


def _run_npcap_installer(installer: Path) -> bool:
    """启动官方安装程序（GUI），等待用户完成。"""
    run_path = installer
    bundled = _bundled_dir()
    if bundled is not None and bundled in installer.parents:
        # 内嵌版：先拷到系统临时目录再执行，避免 onefile 解压目录被提前清理
        import shutil
        import tempfile
        try:
            target = Path(tempfile.gettempdir()) / installer.name
            shutil.copy2(installer, target)
            run_path = target
        except OSError:
            run_path = installer

    print()
    print(f"  安装包: {run_path}")
    print("  将启动官方安装程序，请勾选 WinPcap API-compatible Mode。")
    try:
        proc = subprocess.Popen(
            [str(run_path), "/winpcap_mode=yes"],
            cwd=str(run_path.parent),
        )
    except Exception as exc:
        print(f"  启动安装程序失败: {exc}")
        return False
    code = proc.wait()
    print()
    if code == 0:
        print("  Npcap 安装程序已结束。")
        print("  请重新打开本程序；若仍提示未检测到，请重启电脑后再试。")
        return True
    print(f"  安装程序退出码 {code}，可能已取消或安装失败。")
    return False


def _npcap_check_flow(manual: bool = False) -> bool:
    """检测并引导安装 Npcap。返回 True 表示需要退出并重新打开程序。"""
    if sys.platform != "win32":
        return False
    ready = _npcap_ready()
    if ready and not manual:
        return False

    print()
    print("=" * 50)
    print("  Npcap 检测")
    print("=" * 50)
    if ready:
        print("  当前 Npcap 二层能力正常；继续可用于修复安装。")
    else:
        print("  未检测到可用的 Npcap 二层驱动。")
        print("  IP 冲突检测和禁 ping 设备发现会降级，其他功能不受影响。")

    installer = find_npcap_installer()
    if installer:
        print(f"  发现本地安装包: {installer.name}")
        answer = input("  现在安装 Npcap? (回车=是, n=跳过): ").strip().lower()
        if answer not in ("n", "no", "否"):
            if _run_npcap_installer(installer):
                input("  按回车退出，然后重新打开本程序...")
                return True
        return False

    # 本地没有安装包：直接自动下载，省掉「去官网找链接、下载、再拷回来」这一圈
    print("  本地未找到 Npcap 安装包。")
    answer = input("  从官网自动下载并安装? (回车=是, n=跳过继续降级运行): ").strip().lower()
    if answer in ("n", "no", "否"):
        print("  已跳过。降级模式下设备发现与 MAC 识别正常，仅冲突检测能力减弱。")
        return False

    url, version = latest_npcap_url()
    if not url:
        print("  无法获取下载地址（可能未联网或官网改版）。")
        print("  手动下载: https://npcap.com/#download")
        print(f"  下载后放到: {_app_dir()}")
        input("  按回车继续（降级模式）...")
        return False

    dest = _app_dir() / f"npcap-{version}.exe"
    if not _download_file(url, dest):
        print("  自动下载失败。")
        print("  手动下载: https://npcap.com/#download")
        print(f"  下载后放到: {_app_dir()}")
        input("  按回车继续（降级模式）...")
        return False

    if _run_npcap_installer(dest):
        input("  按回车退出，然后重新打开本程序以启用完整能力...")
        return True
    return False


def _menu() -> None:
    if _npcap_check_flow():
        return
    while True:
        print()
        print("=" * 50)
        print("  局域网扫描与 IP 冲突检测工具")
        print("=" * 50)
        print()
        print("  1) 启动服务 (默认, 直接回车)")
        print("  2) 修改访问地址 / 端口")
        print("  3) 退出")
        print("  4) 安装 / 修复 Npcap")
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
        elif choice == "4":
            if _npcap_check_flow(manual=True):
                return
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
