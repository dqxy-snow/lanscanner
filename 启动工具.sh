#!/bin/bash
# 局域网扫描与 IP 冲突检测工具 - Linux 启动
# 运行后自动检测端口占用: 被占则提示修改地址与端口, 没占直接启动并显示访问地址
# 兼容 CentOS/RHEL/Rocky/Ubuntu/Debian/openSUSE/Alpine
cd "$(dirname "$0")"

# 检查项目文件是否齐全 (只拷脚本会缺这些)
if [ ! -f "requirements.txt" ] || [ ! -d "app" ]; then
    echo "[错误] 当前目录缺少项目文件"
    echo "  目录: $(pwd)"
    echo "  需要 requirements.txt 和 app/ 目录, 但未找到"
    echo "  请把整个项目文件夹拷到本机, 在项目根目录内运行:"
    echo "    sudo ./启动工具.sh"
    echo "  (不能只拷 启动工具.sh 一个文件)"
    exit 1
fi

CONF="netping.conf"
VENV="venv"
VENV_PY="$VENV/bin/python"

# ---------- 读取当前配置 ----------
read_conf() {
    HOST="127.0.0.1"; PORT="8000"
    if [ -f "$CONF" ]; then
        while IFS='=' read -r k v; do
            [ -z "$k" ] && continue
            case "$k" in
                NETPING_HOST) HOST="$v" ;;
                NETPING_PORT) PORT="$v" ;;
            esac
        done < "$CONF"
    fi
}

# ---------- 保存配置 ----------
save_conf() {
    cat > "$CONF" <<EOF
NETPING_HOST=$HOST
NETPING_PORT=$PORT
EOF
}

# ---------- 端口占用检测 ----------
check_port() {
    if command -v ss >/dev/null 2>&1; then
        ss -ltn 2>/dev/null | grep -qE ":$1\b"
    elif command -v netstat >/dev/null 2>&1; then
        netstat -ltn 2>/dev/null | grep -qE ":$1\b"
    else
        return 1
    fi
}

echo "================================================"
echo "  局域网扫描与 IP 冲突检测工具 - Linux 启动"
echo "================================================"
echo

read_conf

# ---------- root 检测 (ICMP/ARP 需要 root) ----------
if [ "$(id -u)" -ne 0 ]; then
    echo "[提示] ICMP/ARP 需要 root 权限, 自动 sudo 提权..."
    if command -v sudo >/dev/null 2>&1; then
        exec sudo -E bash "$0"
    else
        echo "[错误] 未找到 sudo, 请用 root 运行: sudo ./$0"
        exit 1
    fi
fi

# ---------- 端口占用自动检测 ----------
if check_port "$PORT"; then
    echo "[占用] 端口 $PORT 已被占用, 需要修改访问地址与端口"
    echo
    read -p "访问地址 (回车保留当前 [$HOST]): " NEW_HOST
    HOST="${NEW_HOST:-$HOST}"
    while true; do
        read -p "访问端口 (1-65535): " NEW_PORT
        if [[ "$NEW_PORT" =~ ^[0-9]+$ ]] && [ "$NEW_PORT" -ge 1 ] && [ "$NEW_PORT" -le 65535 ]; then
            if check_port "$NEW_PORT"; then
                echo "  端口 $NEW_PORT 也被占用, 请换一个"
                continue
            fi
            PORT="$NEW_PORT"
            break
        else
            echo "  端口必须为 1-65535 的数字"
        fi
    done
    save_conf
    echo
    echo "  已保存: $HOST:$PORT"
    echo
else
    echo "[检测] 端口 $PORT 可用"
    echo
fi

# Linux 下: 默认绑 0.0.0.0 监听所有网卡 (局域网可访问), 用网卡 IP 显示访问地址
# 不自动开浏览器 (服务器通常无图形界面, 手动输入地址访问)
DISPLAY_IP="$HOST"
if [ "$HOST" = "127.0.0.1" ]; then
    export NETPING_HOST="0.0.0.0"
    DISPLAY_IP=$(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | head -1 | cut -d/ -f1)
    [ -z "$DISPLAY_IP" ] && DISPLAY_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    [ -z "$DISPLAY_IP" ] && DISPLAY_IP="<本机网卡IP>"
fi
export NETPING_OPEN_BROWSER="0"

echo "================================================"
echo "  访问地址: http://$DISPLAY_IP:$PORT"
if [ "$HOST" = "127.0.0.1" ]; then
    echo "  (已绑定 0.0.0.0, 局域网可用上面的网卡 IP 访问)"
fi
echo "  手动在浏览器输入地址访问, 按 Ctrl+C 停止服务"
echo "================================================"
echo

# ---------- Python 3.8+ 检测 ----------
# 依次尝试带版本号的命令 + 项目内便携 Python (Rocky8 常见 python3=3.6 但 python3.9 已装)
PY=""
for c in python3.12 python3.11 python3.10 python3.9 python3.8 python3 python .python/bin/python3; do
    if [ -x "$c" ]; then :; elif command -v "$c" >/dev/null 2>&1; then :; else continue; fi
    if "$c" -c 'import sys;sys.exit(0 if sys.version_info>=(3,8) else 1)' 2>/dev/null; then
        PY="$c"; break
    fi
done
if [ -z "$PY" ]; then
    echo "[错误] 未找到 Python 3.8+"
    echo
    echo "  已检测到的 Python:"
    for c in python3.12 python3.11 python3.10 python3.9 python3.8 python3 python .python/bin/python3; do
        if [ -x "$c" ] || command -v "$c" >/dev/null 2>&1; then
            echo "    $c -> $($c --version 2>&1)"
        fi
    done
    echo
    echo "  不改系统配置的解决办法:"
    echo "    1. 若已装高版本, 脚本自动识别 python3.9 / python3.10 / python3.11 / python3.12"
    echo "    2. 系统只有 python3=3.6 时, 跑便携版 (下载到项目内, 不污染系统):"
    echo "         bash portable_python.sh"
    echo "       装完再运行本脚本, 会自动使用 .python/bin/python3"
    exit 1
fi
echo "[1/3] Python: $($PY --version 2>&1)  ($PY)"

# ---------- 决定用哪个 Python 跑 ----------
RUN_PY=""
# 优先: 系统 Python 已装依赖则直接用 (不建 venv)
if "$PY" -c "import fastapi, uvicorn, scapy" >/dev/null 2>&1; then
    echo "[2/3] 系统 Python 已具备依赖, 直接启动 (不建虚拟环境)"
    RUN_PY="$PY"
else
    # 建 venv
    if [ ! -f "$VENV_PY" ]; then
        echo "[2/3] 创建虚拟环境..."
        if ! $PY -c "import venv" >/dev/null 2>&1; then
            echo "  venv 模块缺失, 尝试安装..."
            if   command -v apt-get >/dev/null 2>&1; then apt-get install -y python3-venv 2>/dev/null || true
            elif command -v dnf     >/dev/null 2>&1; then dnf     install -y python3-virtualenv 2>/dev/null || true
            elif command -v yum     >/dev/null 2>&1; then yum     install -y python3-virtualenv 2>/dev/null || true
            elif command -v zypper  >/dev/null 2>&1; then zypper  install -y python3-virtualenv 2>/dev/null || true
            fi
        fi
        if ! $PY -m venv "$VENV" >/dev/null 2>&1; then
            echo "  venv 创建失败, 尝试 virtualenv..."
            $PY -m pip install --quiet virtualenv 2>/dev/null || true
            $PY -m virtualenv "$VENV" || { echo "  [错误] 虚拟环境创建失败"; exit 1; }
        fi
    fi
    echo "      虚拟环境: $VENV_PY"
    RUN_PY="$VENV_PY"

    # 装依赖: 用 import 实际检测是否装上 (不依赖 pip 管道退出码, 避免误报就绪)
    need_install() { ! "$VENV_PY" -c "import fastapi, uvicorn, scapy" >/dev/null 2>&1; }
    if need_install; then
        echo "      安装依赖 (首次约 1-3 分钟, 失败显示真实报错)..."
        "$VENV_PY" -m pip install --upgrade pip 2>&1 | tail -2
        "$VENV_PY" -m pip install -r requirements.txt 2>&1 | tail -15
    fi
    if need_install; then
        echo "  --- 官方源未装上, 切清华镜像 ---"
        "$VENV_PY" -m pip install -r requirements.txt \
            -i https://pypi.tuna.tsinghua.edu.cn/simple 2>&1 | tail -15
    fi
    if need_install; then
        echo "  --- venv 装不上, 试系统 Python --user 模式 ---"
        "$PY" -m pip install --user -r requirements.txt \
            -i https://pypi.tuna.tsinghua.edu.cn/simple 2>&1 | tail -15
        if "$PY" -c "import fastapi, uvicorn, scapy" >/dev/null 2>&1; then
            RUN_PY="$PY"
        fi
    fi
    # 最终检测: 必须能 import 才算就绪
    if ! "$RUN_PY" -c "import fastapi, uvicorn, scapy" >/dev/null 2>&1; then
        echo
        echo "[错误] 依赖未能装上 (上方为 pip 真实输出)"
        echo "  常见原因:"
        echo "    - 网络不通: 本机无法访问 pypi, 需离线 whl 包或内网镜像"
        echo "    - SSL 证书: 旧 pip, 加 --trusted-host pypi.tuna.tsinghua.edu.cn"
        echo "    - 如系统 Python 已装 fastapi/uvicorn/scapy, 脚本会自动跳过安装"
        exit 1
    fi
fi
echo "[3/3] 依赖就绪 ($RUN_PY)"

# 启动前确认 app.main 可导入 (防止只在项目外拷了脚本)
if ! "$RUN_PY" -c "import app.main" >/dev/null 2>&1; then
    echo
    echo "[错误] 无法导入 app.main"
    echo "  当前目录: $(pwd)"
    echo "  app/ 目录不存在或位置不对, 请在项目根目录运行本脚本"
    echo "  (整个项目文件夹要完整拷到本机, 不能只拷 启动工具.sh)"
    exit 1
fi

# ---------- 防火墙放行检测 (回车即开启, 免手敲命令) ----------
open_firewall() {
    local port=$1
    # firewalld (CentOS/RHEL/Rocky/Fedora)
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        if firewall-cmd --query-port=$port/tcp >/dev/null 2>&1; then return 0; fi
        echo
        read -p "防火墙未放行端口 $port, 是否开启? (回车=yes, 其他=跳过): " YN
        case "${YN:-y}" in
            y|Y|yes|YES)
                firewall-cmd --permanent --add-port=$port/tcp >/dev/null 2>&1
                firewall-cmd --reload >/dev/null 2>&1
                if firewall-cmd --query-port=$port/tcp >/dev/null 2>&1; then
                    echo "  已放行端口 $port/tcp"
                else
                    echo "  [警告] 放行失败, 请手动执行:"
                    echo "    firewall-cmd --permanent --add-port=$port/tcp && firewall-cmd --reload"
                fi
                ;;
            *) echo "  跳过防火墙配置 (局域网可能无法访问)" ;;
        esac
        return 0
    fi
    # ufw (Ubuntu/Debian)
    if command -v ufw >/dev/null 2>&1 && ufw status >/dev/null 2>&1; then
        ufw status 2>/dev/null | grep -q "$port" && return 0
        echo
        read -p "ufw 防火墙未放行端口 $port, 是否开启? (回车=yes): " YN
        case "${YN:-y}" in
            y|Y|yes) ufw allow $port/tcp >/dev/null 2>&1 && echo "  已放行 $port/tcp" || echo "  放行失败" ;;
        esac
        return 0
    fi
    # 无 firewalld/ufw (裸 iptables 或无防火墙), 跳过
    return 0
}
open_firewall "$PORT"

# 后台运行: 不占用当前终端, 显示成功后释放窗口
LOG_FILE="lanscanner.log"
echo
echo "[启动] 服务转到后台运行..."
nohup "$RUN_PY" -m app.main > "$LOG_FILE" 2>&1 &
APP_PID=$!
echo "$APP_PID" > lanscanner.pid
sleep 2
if kill -0 "$APP_PID" 2>/dev/null; then
    echo
    echo "[成功] 服务已在后台运行"
    echo "  PID:  $APP_PID"
    echo "  日志: $LOG_FILE  (tail -f $LOG_FILE 实时查看输出)"
    echo "  停止: kill $APP_PID   (或 kill \$(cat lanscanner.pid))"
    echo
else
    echo
    echo "[错误] 服务启动失败, 日志最后 20 行:"
    tail -20 "$LOG_FILE" 2>/dev/null
    rm -f lanscanner.pid
    exit 1
fi
