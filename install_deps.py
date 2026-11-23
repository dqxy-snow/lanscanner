"""依赖安装自检脚本。

由 安装依赖.bat 调用。职责：
1. 打印当前 Python 解释器的真实情况（路径、版本、位数、是否伪安装）
2. 逐项检查 venv / pip / 磁盘空间
3. 创建 venv 并安装依赖，**全程透传子进程输出**，失败时打印完整原因
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / "venv"
VENV_PY = VENV_DIR / "Scripts" / "python.exe"
REQUIREMENTS = ROOT / "requirements.txt"

MIRROR_HINT = (
    "   国内镜像加速：\n"
    "     venv\\Scripts\\python.exe -m pip install -r requirements.txt "
    "-i https://pypi.tuna.tsinghua.edu.cn/simple"
)


def line() -> None:
    print("  " + "-" * 62)


def head(title: str) -> None:
    print()
    print(f"  {title}")
    line()


def fail(title: str, detail: str = "", hints: list[str] | None = None) -> int:
    print()
    print(f"  [FAILED] {title}")
    if detail:
        for row in detail.splitlines():
            print(f"    {row}")
    if hints:
        print()
        print("  可能的原因与处理办法：")
        for index, hint in enumerate(hints, 1):
            print(f"    {index}. {hint}")
    print()
    return 1


def check_python() -> int:
    head("1/4  检查 Python 解释器")

    exe = Path(sys.executable)
    bits = 64 if sys.maxsize > 2**32 else 32
    print(f"  路径 : {exe}")
    print(f"  版本 : {sys.version.split()[0]}")
    print(f"  架构 : {bits} 位")

    if sys.version_info < (3, 10):
        return fail(
            f"Python 版本过低（{sys.version.split()[0]}）",
            hints=["本工具需要 Python 3.10 及以上，请升级后重试。"],
        )

    if "windowsapps" in str(exe).lower():
        return fail(
            "检测到 Microsoft Store 的伪 Python 安装",
            "这个路径位于 WindowsApps 目录，只是跳转商店的占位程序，无法创建虚拟环境。",
            [
                "从 python.org 下载官方安装包重新安装；",
                '安装时务必勾选 "Add python.exe to PATH"；',
                "安装后在「设置 → 应用 → 应用执行别名」里关闭 python 和 python3 的别名；",
                "然后重新运行本脚本。",
            ],
        )

    print("  状态 : 可用")
    return 0


def check_disk() -> int:
    head("2/4  检查磁盘空间")
    try:
        usage = shutil.disk_usage(str(ROOT))
    except OSError as exc:
        print(f"  无法读取磁盘信息：{exc}")
        return 0
    free_mb = usage.free // (1024 * 1024)
    print(f"  项目所在盘剩余 : {free_mb} MB")
    if free_mb < 400:
        return fail(
            f"磁盘空间不足（剩余 {free_mb} MB）",
            hints=["虚拟环境加依赖约需 200~300 MB，请清理空间后重试。"],
        )
    print("  状态 : 充足")
    return 0


def check_existing() -> None:
    if VENV_DIR.exists():
        print()
        print(f"  提示 : 已存在 venv 目录（{VENV_DIR}）")
        if VENV_PY.exists():
            print("         将直接复用，并重新安装/更新依赖。")
        else:
            print("         但其中缺少 python.exe，可能上次创建中断，本次会重建。")


def create_venv() -> int:
    head("3/4  创建虚拟环境")

    if VENV_PY.exists():
        print(f"  复用已有环境 : {VENV_PY}")
        return 0

    if VENV_DIR.exists():
        print("  清理不完整的 venv 目录…")
        try:
            shutil.rmtree(VENV_DIR)
        except OSError as exc:
            return fail(
                "无法删除损坏的 venv 目录",
                str(exc),
                [
                    "可能有进程正在占用 venv（例如残留的 python.exe），关闭后重试；",
                    f"或手动删除目录：{VENV_DIR}",
                ],
            )

    print(f"  执行 : {sys.executable} -m venv {VENV_DIR}")
    print()
    result = subprocess.run(
        [sys.executable, "-m", "venv", str(VENV_DIR)],
        cwd=str(ROOT),
    )
    print()

    if result.returncode != 0 or not VENV_PY.exists():
        detail = f"退出码 {result.returncode}（上面的报错就是真实原因）"
        return fail(
            "创建虚拟环境失败",
            detail,
            [
                "Python 安装时取消了 pip / venv 组件：重新运行官方安装包，选 Modify 勾上 pip 和 venv；",
                "杀毒软件或公司终端管控软件拦截了 exe 生成：把本项目目录加入白名单，或用管理员身份运行本脚本；",
                "项目路径含特殊字符或位于 OneDrive 同步目录：把整个文件夹移到本地磁盘（如 D:\\网络ping工具）再试；",
                f"手动测试：{sys.executable} -m venv test_env ，看它输出什么错误。",
            ],
        )

    print(f"  成功 : {VENV_PY}")
    return 0


def install_deps() -> int:
    head("4/4  安装依赖")

    if not REQUIREMENTS.exists():
        return fail(f"找不到依赖清单：{REQUIREMENTS}")

    print("  升级 pip …")
    subprocess.run([str(VENV_PY), "-m", "pip", "install", "--upgrade",
                    "pip", "--disable-pip-version-check"], cwd=str(ROOT))
    print()
    print("  安装 requirements.txt …")
    result = subprocess.run(
        [str(VENV_PY), "-m", "pip", "install", "-r", str(REQUIREMENTS),
         "--disable-pip-version-check"],
        cwd=str(ROOT),
    )

    if result.returncode != 0:
        return fail(
            "依赖安装失败",
            f"pip 退出码 {result.returncode}",
            [MIRROR_HINT, "检查网络或代理设置；公司网络常需配置代理才能访问 pypi.org。"],
        )

    verify = subprocess.run(
        [str(VENV_PY), "-c",
         "import fastapi, uvicorn, scapy; print('fastapi', fastapi.__version__); "
         "print('uvicorn', uvicorn.__version__); print('scapy', scapy.__version__)"],
        cwd=str(ROOT), capture_output=True, text=True,
    )
    if verify.returncode != 0:
        return fail("依赖已安装但导入失败", verify.stderr.strip()[:600],
                    ["重新运行本脚本；若持续失败，把上面的错误发我。"])

    print()
    for row in verify.stdout.strip().splitlines():
        print(f"  {row}")
    return 0


def main() -> int:
    check_only = "--check" in sys.argv

    print()
    print("  " + "=" * 62)
    print("   局域网扫描工具 · 依赖安装" + ("（仅检查模式）" if check_only else ""))
    print("  " + "=" * 62)
    print(f"  项目目录 : {ROOT}")

    for step in (check_python, check_disk):
        code = step()
        if code:
            return code

    if check_only:
        print()
        print("  检查通过。去掉 --check 参数即可正式安装。")
        print()
        return 0

    check_existing()

    code = create_venv()
    if code:
        return code

    code = install_deps()
    if code:
        return code

    print()
    print("  " + "=" * 62)
    print("   安装完成，现在可以双击「启动工具.bat」使用")
    print("  " + "=" * 62)
    print()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n  已取消")
        sys.exit(130)
    except Exception:
        print("\n  [FAILED] 脚本自身异常：")
        import traceback
        traceback.print_exc()
        sys.exit(1)
