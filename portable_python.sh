#!/bin/bash
# 下载便携 Python 3.11 到项目 .python/ 目录 (不污染系统, 不需 root)
# 用于系统 python < 3.8 且不想装系统包的环境
# 装完后 ./启动工具.sh 会自动识别 .python/bin/python3
set -o pipefail
cd "$(dirname "$0")"

PY_DIR=".python"
PY_BIN="$PY_DIR/bin/python3"
TAG="20261110"
PYVER="3.11.18"

# 已装则跳过
if [ -x "$PY_BIN" ]; then
    echo "便携 Python 已存在: $($PY_BIN --version 2>&1)"
    echo "  位置: $PY_BIN"
    echo "  直接运行 ./启动工具.sh 即可"
    exit 0
fi

ARCH=$(uname -m)
case "$ARCH" in
    x86_64)        PYARCH="x86_64" ;;
    aarch64|arm64) PYARCH="aarch64" ;;
    *) echo "[错误] 不支持的架构: $ARCH (仅支持 x86_64 / aarch64)"; exit 1 ;;
esac

# 文件名: cpython-3.11.18+20261110-x86_64-unknown-linux-gnu-install_only.tar.gz
# URL 中 + 编码为 %2B
ENC="cpython-${PYVER}%2B${TAG}-${PYARCH}-unknown-linux-gnu-install_only.tar.gz"
OFFICIAL="https://github.com/astral-sh/python-build-standalone/releases/download/${TAG}/${ENC}"
MIRROR="https://ghproxy.com/${OFFICIAL}"

echo "================================================"
echo "  下载便携 Python ${PYVER} (${PYARCH})"
echo "================================================"
echo
echo "  目标: $PY_DIR (仅在项目内, 不污染系统)"
echo "  大小: 约 60MB, 需联网"
echo

mkdir -p "$PY_DIR"

if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    echo "[错误] 需要 curl 或 wget, 请先安装其一"
    rm -rf "$PY_DIR"
    exit 1
fi

download() {
    local url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fSL "$url" | tar xz -C "$PY_DIR" --strip-components=1
    else
        wget -qO- "$url" | tar xz -C "$PY_DIR" --strip-components=1
    fi
}

echo "[下载] 尝试镜像源 (ghproxy)..."
if ! download "$MIRROR" 2>/dev/null; then
    echo "[下载] 镜像失败, 尝试官方源..."
    if ! download "$OFFICIAL" 2>/dev/null; then
        echo
        echo "[错误] 下载失败, 请检查网络"
        echo "  或手动下载并解压:"
        echo "    $OFFICIAL"
        echo "    tar xzf <下载的文件> -C $PY_DIR --strip-components=1"
        rm -rf "$PY_DIR"
        exit 1
    fi
fi

if [ ! -x "$PY_BIN" ]; then
    echo "[错误] 解压后未找到 $PY_BIN, 检查 $PY_DIR 内容:"
    ls -la "$PY_DIR" 2>/dev/null
    exit 1
fi

echo
echo "[完成] $($PY_BIN --version 2>&1)"
echo "  位置: $PY_BIN"
echo
echo "  现在运行 ./启动工具.sh 会自动使用这个 Python"
