# 局域网扫描与 IP 冲突检测工具

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-lightgrey.svg)](#二快速开始)
[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB.svg)](https://www.python.org/)

面向运维现场的局域网地址扫描工具：输入一个网段，几秒内看清**谁在线、谁离线、谁是网关、哪个 IP 有冲突**。

浏览器界面 + 本地后端，双击 `LanScanner.exe` 即可使用，无需安装数据库、不上传任何数据。

> **开源协议 MIT**：欢迎自由使用、修改、分发，甚至商用，只需保留版权声明。二次开发见[第九节](#九开源协议与二次开发)。

---

## 一、能力清单

| 能力 | 说明 |
|---|---|
| 网段发现 | 支持 `192.168.1.0/24`、`192.168.1.1-254`、`192.168.1.1-192.168.1.254`、多段逗号分隔、单个 IP |
| 在线判定 | ARP 广播 + ICMP 并发 + 系统 ARP 缓存三通道合并，每行标注判定方式 |
| 网关识别 | 同网段读本机路由表；跨网段用路由追踪 + 地址特征推断，可手动指定 |
| IP 冲突检测 | 多轮 ARP 比对，同一 IP 出现 2 个以上不同 MAC 即判定冲突并列出全部 MAC |
| MAC 与厂商 | 内置 IEEE 官方 OUI 库（40366 条），识别锐捷/华为/海康/Intel/VMware 等 |
| 主机名反查 | NetBIOS（UDP 137）+ mDNS（UDP 5353） |
| 长 Ping 质量测试 | 对地址/网段持续探测，统计丢包、抖动、延迟分布与连续丢包，给出综合评级 |
| 端口探测 | 输入 IP + 端口测 TCP 连通性，判断服务是否开放（不需要 root） |
| 端口矩阵 | 多目标 × 多端口表格化探测，一眼看出哪些设备开了哪些服务 |
| 路由追踪 | 逐跳显示路径、延迟与请求超时，定位从第几跳开始变慢 |
| 历史对比 | 每次扫描自动保存快照（SQLite，最近 50 次），对比新增/下线/变化的设备 |
| 定时巡检 | 按间隔自动扫描，设备上线/下线推送到企业微信、钉钉 Webhook |
| 结果导出 | 扫描 / 长 Ping / 端口探测 / 端口矩阵 / 历史差异均支持 CSV（UTF-8 BOM，Excel/WPS 不乱码） |
| 大规模扫描 | 支持到 /16（65534 个地址），分页浏览、实时进度、可随时取消 |

---

## 二、快速开始

### 方式一：免安装 exe（换电脑首选）

**下载地址**：<https://github.com/dqxy-snow/lanscanner/releases/latest>

在 Releases 页面下载 `LanScanner.exe`，拷到目标机器，双击即可（会弹 UAC，选「是」）。

双击后出现菜单：`1) 启动服务（回车）  2) 修改地址/端口  3) 退出  4) 安装 / 修复 Npcap`。选 1 启动并自动打开浏览器，选 2 改 IP/端口（改完可立即启动）。

- **不需要安装 Python**，也不需要任何依赖，单个文件约 16 MB
- 首启动约 3~8 秒（单文件需解压），之后菜单秒出
- **建议给管理员权限**：ICMP 原始套接字和 Npcap 抓包都需要管理员，普通权限会降级为系统 ping，MAC 与冲突检测能力减弱
- 配置写在 exe 旁边的 `netping.conf`，可菜单改也可手编
- 若杀毒软件报警：exe 用 UPX 压缩过体积，部分杀软会误判加壳，加入白名单即可

#### 没装 Npcap 会怎样（Windows）

Npcap 是 Windows 上的抓包驱动，**只有 IP 冲突检测和二层广播这类能力需要它**。工具在缺少 Npcap 时会自动降级，功能仍然可用：

| 能力 | 装了 Npcap | 没装 Npcap |
|---|---|---|
| 网段扫描 / 在线判定 | ✅ | ✅ 不变 |
| MAC 地址与厂商识别 | ✅ | ✅ 不变（走系统 ARP 缓存 + SendARP） |
| **禁 ping 设备发现** | ✅ ARP 广播 | ✅ 仍能发现（ICMP 会逼出 ARP 应答，再从系统缓存捞回） |
| **IP 冲突检测** | ✅ 广播级，可靠 | ⚠️ 降级为多轮 SendARP 比对，可能漏判「同时应答」的情况 |
| 主机名反查 / 端口探测 / 路由追踪 / 历史 / 巡检 | ✅ | ✅ 全部不受影响 |

界面上会常驻一条黄色提示条说明当前处于降级状态，装好后重启程序即消失。

#### Npcap 自动安装（推荐，一步到位）

程序会检测 Npcap，缺失时**直接从官网下载并安装**，不需要你自己去找安装包：

1. 双击 `LanScanner.exe`（会弹 UAC，选「是」）
2. 检测到缺少 Npcap 时，提示「从官网自动下载并安装?」，**直接回车**
3. 程序解析 npcap.com 上的最新版本、下载到 exe 同目录、校验文件后启动官方安装程序
4. 安装界面里勾选 **WinPcap API-compatible Mode**（默认已勾，保持即可）
5. 装完按回车，重新打开 `LanScanner.exe` 即启用完整能力

想跳过也可以：提示时输入 `n`，直接以降级模式使用。菜单 `4) 安装 / 修复 Npcap` 可随时重新触发。

如果目标机器不能上网：手动从 <https://npcap.com/#download> 下载 `npcap-1.xx.exe`，放到 `LanScanner.exe` 同一目录（或 `tools\` 子目录），再双击 exe 即可检测到本地安装包。

> **许可提示**：Npcap 免费版不允许随本工具再分发，且有 5 台安装上限；公司多机部署请确认 Npcap OEM 授权。因此本工具不含安装包，只做「检测 → 按需从官网下载 → 调用官方安装程序」，安装包也不要提交到仓库或公开 Release。

### 方式二：源码启动（本机已有 Python 3.10+）

```bash
pip install -r requirements.txt
python -m app.main
```

默认监听 `http://127.0.0.1:8000`，端口被占用时自动顺延到 8001、8002…。改地址端口用环境变量或 `netping.conf`（见下文）。

### 方式三：Linux 启动（任意发行版）

```bash
chmod +x 启动工具.sh        # 赋予执行权限（可选，也可 bash 启动工具.sh）
sudo ./启动工具.sh
```

`启动工具.sh` 兼容 CentOS/RHEL/Rocky/Ubuntu/Debian/openSUSE/Alpine：
- 自动识别 `python3`（≥3.8），缺 `venv` 模块时按发行版调 `apt/dnf/yum/zypper` 补装
- 依赖安装失败自动切清华镜像
- **必须 root**：ICMP 原始套接字和 ARP 扫描需要 root，未提权时自动用 `sudo` 重启自身
- **端口占用自动检测**：运行后用 `ss`/`netstat` 检查端口，被占用自动提示修改访问地址与端口，改完写入 `netping.conf` 持久化；没占用直接启动并显示访问地址，无需子命令

> Linux 下 ARP 扫描走 scapy 原生 raw socket（不需要 Npcap），MAC 从 `/proc/net/arp` 与 `sysfs` 读取，路由追踪用 `traceroute`。功能与 Windows 版对齐。

### 修改访问地址与端口

启动脚本已集成配置功能，无需单独的配置程序：

| 系统 | 操作 | 说明 |
|---|---|---|
| Windows | 双击 `LanScanner.exe`，选 `2` | 改完可立即启动 |
| Linux | 运行 `./启动工具.sh`，端口被占时自动提示修改 | 没占用想单独改可手编 `netping.conf` |

```
当前配置:
  访问地址: 127.0.0.1
  访问端口: 8000
输入访问地址 (回车保留当前 [127.0.0.1]): 0.0.0.0
输入访问端口 (回车保留当前 [8000]): 9000
立即启动服务? (回车=是, 其他=否):
```

- `127.0.0.1` 仅本机访问；`0.0.0.0` 允许局域网其他机器访问（需开放防火墙）
- `netping.conf` 是纯文本 `KEY=VALUE`，也可直接手动编辑
- 优先级：**环境变量 > netping.conf > 默认值**，习惯用环境变量部署的不受影响

### 启动不了怎么排查

**exe 方式**：基本不会失败。双击后浏览器没反应时，先手动访问 `http://127.0.0.1:8000`；
若仍无响应，多半是杀毒软件拦截了 exe，把它加入白名单再试。

**源码方式**：用命令行跑，错误信息会留在窗口里：

```bash
python -m app.main
```

| 报错 | 含义与处理 |
|---|---|
| `No module named fastapi/uvicorn/scapy` | 先 `pip install -r requirements.txt` |
| `Permission denied` / ICMP 不可用 | 用管理员权限运行 |
| 服务起来了但浏览器没弹 | 手动打开 `http://127.0.0.1:8000` |

**依赖安装失败**：直接运行 `install_deps.py`，它会把 `python -m venv` 的真实报错
**原样打印**出来（不再吞掉）。只想快速检查环境、不做任何修改时运行：

```
python install_deps.py --check
```

它会检查 Python 版本/位数/是否 Store 伪安装、磁盘空间，并给出对应处理建议。

### 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `NETPING_HOST` | `127.0.0.1` | 监听地址 |
| `NETPING_PORT` | `8000` | 监听端口 |
| `NETPING_CONCURRENCY` | `256` | 默认并发数 |
| `NETPING_TIMEOUT` | `1.0` | 默认探测超时（秒） |
| `NETPING_ARP_ROUNDS` | `3` | 默认 ARP 轮数 |
| `NETPING_OPEN_BROWSER` | `1` | 启动后是否自动开浏览器 |

---

## 三、界面使用

1. **选网卡**：下拉框会列出全部 IPv4 网卡，虚拟网卡（VMware / VirtualBox / TAP / Wintun）标为「虚拟」，默认选中带默认网关的物理网卡。
2. **填网段**：可直接点「本机网段」自动带入；下方实时显示地址数量与预计耗时。
3. **高级参数**（按需展开）：
   - 并发数：默认 256。局域网无压力，网络设备较弱时降到 64。
   - 超时：默认 1 秒。跨网段或高延迟环境调到 1.5~2。
   - ARP 轮数：默认 3 轮，冲突检测需要多轮比对，降到 1 会失去冲突判定能力。
4. **开始扫描**：进度条分阶段推进（ARP → ICMP → 补 MAC → 反查主机名）。
5. **看结果**：顶部统计卡片 + 网关信息条 + 地址利用率条；表格可按「全部/在线/离线/冲突/网关」筛选，支持按 IP、MAC、主机名、厂商搜索。横向滚动时 IP 列和「操作」列固定，不会看丢。
6. **行内快捷操作**：每条结果右侧有 `Ping / 端口 / 路由 / 复制`，一键把该 IP 带到长 Ping、端口探测、路由追踪页，或复制 IP+MAC。不会自动开跑，确认参数后再点开始。
7. **深色模式**：右上角月亮/太阳按钮切换，选择会记住并跟随下次打开；无特殊需要时保持默认浅色即可。
8. **快捷键**：目标网段输入框按 `Enter` 直接开始扫描；扫描页按 `/` 聚焦搜索框，`Esc` 清空搜索。
9. **导出**：点「导出 CSV」下载完整结果（含离线地址）。端口矩阵、历史对比页也有各自的 CSV 导出；路由追踪支持一键复制文本结果。
10. **历史不重复写快照**：通过 `?job=<任务号>` 回看已完成扫描时，只展示结果，不会再次写入历史对比。

---

## 四、长 Ping 与质量测试

快速扫描回答「在不在」，长 Ping 回答「稳不稳」。点顶部「长 Ping · 质量测试」标签切换。

### 操作

1. **填目标**：支持多种写法混填，一行一个或用逗号/空格分隔，**可以跨网段、可以不连续**：

   ```
   192.168.190.1
   192.168.110.1, 192.168.110.254
   192.168.190.0/24
   10.0.0.1-10
   ```

   每个地址独立累计统计，互不影响；结果表可分别看每一个的质量。
   从 Excel 复制一列 IP 直接粘进输入框即可（换行、制表符都能识别）。

2. **选间隔**：默认 1 秒。排查抖动建议 0.5 秒；长时间观察建议 2~5 秒
3. **选时长**：30 秒 ~ 10 分钟，或「手动停止」
4. 点「开始长 Ping」，过程中可随时停止，结束后导出 CSV

### 指标含义

| 指标 | 说明 | 怎么看 |
|---|---|---|
| 丢包率 | 未收到应答的比例 | 内网应接近 0；>1% 就该排查 |
| 抖动 jitter | 相邻两次 RTT 差值的平均绝对值 | <5ms 稳定；>30ms 视频/通话会卡 |
| 最小/平均/最大 | RTT 分布 | 最大远高于平均说明有拥塞或重传 |
| 标准差 | RTT 离散程度 | 与抖动配合判断波动是否持续 |
| 连续丢包 | 最长连续多少次没响应 | **比总丢包率更能反映链路闪断** |
| 趋势 | 最近 32 次探测的柱状图 | 高低起伏明显即为不稳定 |

### 评级规则

| 评级 | 条件 |
|---|---|
| 优秀 | 丢包 0%，抖动 ≤5ms，平均延迟 ≤60ms |
| 良好 | 丢包 <1%，抖动 ≤15ms |
| 一般 | 丢包 <3%，抖动 ≤30ms |
| 较差 | 丢包 <10% |
| 差 | 丢包 ≥10% |
| 不通 | 全程无响应 |

### 统计口径（重要）

对**网段**做长 Ping 时，大部分地址本来就没有设备，所以：

- 「不通」= 全程无响应的地址数，单独列出
- 「平均丢包 / 平均延迟 / 综合评级」**只统计有响应的目标**

否则一个只有 4 台设备的 /24 会被算成 98% 丢包、评级「差」，完全失去参考意义。

### 限制

- 目标上限 256 个。大网段先用快速扫描定位在线设备，再对重点地址做长 Ping
- 需要管理员权限（ICMP 原始套接字），无权限会直接报错，不会静默降级成假数据
- 发包间隔最小 0.5 秒；超时自动收紧到间隔的 90%，避免轮次堆积

### 端口探测（TCP 连通性）

回答「服务是否开放」。ICMP ping 只能测主机在线，测不出端口；端口探测做 TCP 连接，直接判断端口开放/关闭，**不需要管理员权限**。

- 输入地址（IP 或域名，可带 `:端口`）+ 端口号（逗号/空格分隔，支持 `1-1024` 范围，单次最多 200 个）
- 状态：**开放**（端口在监听）、**关闭**（连接被拒绝）、**超时**（可能被防火墙丢弃）、**域名错误**、**失败**
- 显示每个端口的连接耗时，可按状态筛选、导出 CSV
- 接口：`POST /api/portcheck`，参数 `{host, ports, timeout}`

## 五、判定规则（怎么读结果）

| 状态 | 含义 | 判定依据 |
|---|---|---|
| 在线 | 地址有人在用 | ARP 有应答，或 ICMP 回包 |
| 离线 | 本次未响应该地址 | ARP 与 ICMP 均无应答 |
| 冲突 | 同一 IP 被多个设备占用 | 多轮 ARP 中收到 ≥2 个不同 MAC |
| 网关 | 本机默认网关 | 本机路由表 `0.0.0.0` 的下一跳 |

「探测方式」一列说明该条结论的来源：

- `arp` —— ARP 广播应答，最可靠，禁 ping 的设备也能发现
- `icmp` —— ICMP 回包
- `arp缓存` —— 本机 ARP 缓存已有记录（可能过期，仅作参考）
- `SendARP` —— 通过 Windows SendARP 补拿的 MAC
- `local` —— 本机自身

---

## 六、已知限制（重要）

1. **ARP 只能覆盖本机广播域**
   ARP 是二层广播，路由器不会转发。若本机是 `192.168.110.215/24`，则只有 `192.168.110.0/24` 内的地址能拿到 MAC 并做冲突检测；扫 `/16` 时其余 255 个网段只能靠 ICMP 判断通断，**没有 MAC，也测不出冲突**。界面会在「备注」列标注「跨网段，MAC 需从路由器 ARP 表获取」。

2. **/16 全量扫描耗时**
   吞吐受「并发数 × 超时」限制。254 个地址约 1 秒，65534 个地址在并发 256、超时 1 秒下约 4~5 分钟。建议先用较小范围试跑，确认参数合适再放大。

3. **冲突检测需要 Npcap + 管理员权限**
   Npcap 已安装且以管理员身份运行时，走原生 ARP 探测；否则自动降级为 ICMP，界面顶部会显示「ARP 不可用」或「降级 ping」，此时无冲突判定能力。

4. **虚拟网关可能被误判**
   VRRP / HSRP 双网关、无线漫游、负载均衡虚拟 IP 在抓包视角下会出现多个 MAC。若冲突列表里两个 MAC 都是网络设备厂商，优先怀疑虚拟网关冗余而非地址冲突。

5. **禁 ping 且不在本网段的设备会显示离线**
   跨网段的设备若开了防火墙禁 ICMP，本工具无法发现（需要路由器 ARP 表或 SNMP，本版未实现）。

6. **主机名反查命中率取决于环境**
   纯 TCP/IP 网络（未启用 NetBIOS、无 mDNS 服务）会全部显示为空，这是正常的，不影响在线与冲突判定。

7. **跨网段网关可能识别不出**
   网关卡片会标注识别来源，四种情况：

   | 来源 | 置信度 | 说明 |
   |---|---|---|
   | 本机路由表 | 高 | 扫的就是本机所在网段，默认网关即答案 |
   | 路由追踪 | 高 | tracert 路径中最后落在目标网段内的跳 |
   | 地址特征推断 | **低** | 只在常见网关地址（.1/.254）里挑，需人工确认 |
   | 手动指定 | 高 | 在「目标网关」里填写，优先级最高 |

   路由追踪依赖中间设备回 ICMP TTL 超时。很多企业网络的网关会关闭这个响应，此时
   `tracert` 只能看到「本机网关 → 请求超时 → 目标」，中间那台网关被隐藏，无法自动定位。
   **这种网络下唯一可靠的做法是在「目标网关（可选）」里手动填写**。
   想让工具自动识别，需要走 SNMP 读路由器 ARP/路由表（需设备凭据，第二版可做）。

---

## 七、技术实现要点

### 三段式探测引擎

| 引擎 | 技术 | 实测性能 |
|---|---|---|
| ARP 广播 | scapy + Npcap，多轮 `sendp` + 监听收集 | /24 三合约 4~5 秒 |
| ICMP 并发 | 原生 `SOCK_RAW` 单套接字 + 独立收包线程 + asyncio 并发窗口 | /24 约 1.1 秒（并发 256） |
| MAC 补全 | Windows `SendARP`（iphlpapi） | 在线地址单次约 10ms |

三个实现细节值得记录：

1. **ICMP 收包不能用 `loop.sock_recvfrom`**
   Windows 下 asyncio 的 select 对 raw socket 支持不良，实测并发 256 时 0 命中。改为独立线程阻塞 `recvfrom` + `loop.call_soon_threadsafe` 回调后恢复正常。

2. **Windows 的 raw ICMP 回包带 IP 头**
   首字节 `0x45` 会被误认为 ICMP 类型 69，必须按 IHL 跳过 20 字节再解析。

3. **选抓包网卡不能用本机 IP**
   `conf.route.route(本机IP)` 会命中本地路由，返回 `\Device\NPF_Loopback`，在该接口广播 ARP 永远收不到应答。必须用网关或同网段邻居地址来解析，代码里已做回环接口过滤。

### 文件结构

```
网络ping工具/
├── LanScanner.exe           # 免安装单文件版（20 MB，双击即用，首选分发方式）
├── npcap-*.exe              # 可选：官方 Npcap 安装包，放同目录可一键安装（不随仓库分发）
├── 启动工具.sh              # Linux 启动（自动检测端口/装依赖/启动，兼容多发行版）
├── launcher.py             # PyInstaller 打包入口（菜单版：启动/配置/退出）
├── netping.conf             # 配置文件（脚本生成，也可手编，KEY=VALUE）
├── install_deps.py          # 环境自检 + 依赖安装（加 --check 仅检查）
├── run.py                   # PyInstaller 打包入口（包外导入，保证相对导入可用）
├── app/
│   ├── main.py              # 服务入口、静态资源挂载、自动开浏览器
│   ├── config.py            # 环境变量配置与校验
│   ├── api/
│   │   ├── routes.py        # 扫描接口（进度/分页/导出）
│   │   ├── longping.py      # 长 Ping 接口
│   │   ├── portcheck.py     # 单目标端口探测
│   │   ├── portmatrix.py    # 多目标端口矩阵
│   │   ├── traceroute.py    # 路由追踪
│   │   ├── history.py       # 历史快照与差异
│   │   └── patrol.py        # 定时巡检与 Webhook 告警
│   └── core/
│       ├── netinfo.py       # 网卡、掩码、网关（Windows IP Helper API，零依赖）
│       ├── icmp.py          # 原生 ICMP 引擎（扫描与长 Ping 共用）
│       ├── arp.py           # ARP 探测 + 冲突判定 + SendARP
│       ├── gateway.py       # 目标网段网关识别（路由追踪 + 特征推断）
│       ├── hostname.py      # NetBIOS / mDNS 反查
│       ├── oui.py           # MAC 厂商识别
│       ├── oui_data.py      # IEEE OUI 数据（压缩内嵌，自动生成）
│       ├── scanner.py       # 扫描编排、统计、分页查询
│       ├── longping.py      # 长 Ping 统计与质量评级
│       ├── traceroute.py    # tracert / traceroute 解析
│       └── history.py       # SQLite 快照持久化与差异计算
├── web/                     # 前端（原生 JS，无构建步骤）
└── requirements.txt
```

### 重新打包 exe

```bash
pip install pyinstaller
python -m PyInstaller --noconfirm --onefile --uac-admin --name LanScanner ^
  --add-data "<项目绝对路径>\web;web" ^
  --hidden-import uvicorn.logging --hidden-import uvicorn.loops.auto ^
  --hidden-import uvicorn.protocols.http.auto ^
  --hidden-import uvicorn.protocols.websockets.auto ^
  --hidden-import uvicorn.lifespan.on ^
  --hidden-import scapy.layers.l2 --hidden-import scapy.layers.inet ^
  --hidden-import scapy.arch.windows --hidden-import app.main ^
  --paths . launcher.py
```

打包入口是 `launcher.py`（菜单版：1 启动 / 2 改端口 / 3 退出 / 4 安装或修复 Npcap），不是旧版 `run.py`（直接启动）。两个易错点：`--add-data` 的 `web` 必须用**绝对路径**，不要相对于 `--specpath`（否则报 `Unable to find web`）；`--hidden-import app.main` 兜底 launcher 里函数内的动态导入。

### 构建离线单文件版（内嵌 Npcap，仅限自用）

标准版靠联网自动下载 Npcap。如果目标机器不能上网、又希望"只拷一个文件"，可以构建内嵌安装包的离线版：

```bash
python -m PyInstaller --noconfirm --onefile --uac-admin --name LanScanner-offline ^
  --add-data "<项目绝对路径>\web;web" ^
  --add-binary "<项目绝对路径>\npcap-1.90.exe;." ^
  --hidden-import app.main --paths . launcher.py
```

`--add-binary "...;."` 把安装包放到包内根目录，程序启动时会优先从内嵌目录查找，找不到才回退到「exe 同目录 → tools/ → 联网下载」。产物约 18 MB（比标准版多 1.3 MB）。

> ⚠️ **许可提醒**：Npcap 免费版明确禁止再分发。内嵌安装包的离线版**只能自己或组织内部使用，不要上传到 GitHub Releases、网盘或发给外部人员**。要对外分发，请用标准版（让用户自己从官网下载），或购买 Npcap OEM 授权。

### 接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/info` | 网卡列表、主网卡、能力检测、默认参数 |
| POST | `/api/scan` | 创建并启动扫描 |
| GET | `/api/scan/{id}` | 进度快照（阶段、进度、统计、网关） |
| GET | `/api/scan/{id}/hosts` | 分页查询（status / keyword / page / size） |
| POST | `/api/scan/{id}/cancel` | 取消扫描 |
| GET | `/api/scan/{id}/export.csv` | 导出 CSV |
| POST | `/api/longping` | 创建长 Ping 任务 |
| GET | `/api/longping/{id}` | 长 Ping 进度与汇总 |
| GET | `/api/longping/{id}/targets` | 目标明细（sort / page / size） |
| POST | `/api/longping/{id}/stop` | 停止长 Ping |
| GET | `/api/longping/{id}/export.csv` | 导出质量报告 |
| POST | `/api/portcheck` | 单目标端口探测任务 |
| GET | `/api/portcheck/{id}` | 端口探测进度与结果 |
| POST | `/api/portmatrix` | 多目标 × 多端口矩阵任务 |
| GET | `/api/portmatrix/{id}` | 矩阵进度与结果 |
| POST | `/api/traceroute` | 创建路由追踪任务 |
| GET | `/api/traceroute/{id}` | 追踪进度与逐跳结果 |
| POST | `/api/history` | 将扫描任务保存为历史快照 |
| GET | `/api/history` | 快照列表 |
| GET | `/api/history/diff` | 对比两个快照（base / target） |
| GET / POST | `/api/patrol/status` · `/config` · `/start` · `/stop` | 定时巡检状态、配置与启停 |
| GET | `/api/scans` | 当前扫描任务列表（刷新恢复用） |
| GET | `/api/health` | 健康检查 |

---

## 八、常见问题

**Q：结果显示网关在线但我 ping 不通它？**
网关禁 ICMP 很常见，但 ARP 一定会有应答，所以工具仍判为在线——这正是用 ARP 而不是只 ping 的价值。

**Q：为什么扫出来的离线地址这么多？**
先确认网段填对了、网卡选对了。若跨网段扫描，路由器可能未配置该网段路由，全部不通也属正常。

**Q：能查出「谁私接了一个和我一样的 IP」吗？**
可以。冲突行会标红并列出两个 MAC，配合厂商列通常能直接定位到设备类型。

**Q：扫描提示「ARP 探测异常：监听器启动超时 / winpcap is not installed」？**

这是**二层 ARP 能力不可用时的降级提示，不是扫描失败**。此时在线/离线仍由 ICMP 判断，
MAC 改由 Windows SendARP 补全；但同一 IP 出现多个 MAC 的**冲突检测不可用或可能不完整**。

常见原因与处理：

1. **没装 Npcap**：从 <https://npcap.com> 安装，安装时务必勾选
   **Install Npcap in WinPcap API-compatible Mode**；装 Wireshark 时如果跳过了 Npcap，也需要补装。
2. **Npcap 服务异常/被拦截**：检查服务是否运行，安全软件 / EDR 是否拦截 Npcap 驱动。
3. **权限不足**：用管理员权限运行；`LanScanner.exe` 已带自动提权，确认 UAC 选了「是」。
4. **网卡不对**：虚拟网卡、VPN、部分无线网卡可能无法抓包，换物理有线网卡再试。

如果目标机器不允许安装 Npcap，保持降级模式即可：扫描、长 Ping、端口探测、路由追踪都不受影响，
只是不要依赖「冲突」列。新版界面会在右上角直接显示「ARP 降级」，扫描前就能看出来。

新版启动时还会自动检测：把官方 `npcap-1.xx.exe` 放到 `LanScanner.exe` 同目录，重新打开程序，
按提示回车即可启动安装（也可以从菜单选 `4) 安装 / 修复 Npcap`）。

**Q：会不会影响生产网络？**
工具只做被动应答收集与轻量 ARP/ICMP 探测，不发送任何配置命令。但大段扫描仍会产生广播风暴风险，生产环境建议在业务低峰期、并适当降低并发。

---

## 九、开源协议与二次开发

### 协议

本项目采用 **MIT License**，全文见 [LICENSE](LICENSE)。简单说，你可以：

| 允许 | 说明 |
|---|---|
| ✅ 自由使用 | 公司内部、个人、商用都可以，无需付费、无需申请 |
| ✅ 自由修改 | 改代码、删功能、加功能，不用告诉作者 |
| ✅ 自由分发 | 原样或改过的版本都可以再发布、打包、上架 |
| ✅ 商用 | 集成进自己的产品或对外提供服务 |
| ✅ 私有化 | 改完可以闭源，不必开源你的修改 |

**唯一要求**：保留原作者的版权声明和协议文本（把 `LICENSE` 文件留在副本里即可）。

> 前提：使用本工具扫描、探测的网络必须是你**有权管理或已获得授权**的网络。未经授权扫描他人网络在多数国家和地区属于违法行为，相关责任由使用者自行承担。

### 二次开发

**环境准备**

```bash
git clone https://github.com/dqxy-snow/lanscanner.git
cd lanscanner
python -m venv venv
# Windows
venv\Scripts\activate
# Linux
source venv/bin/activate

pip install -r requirements.txt
python -m app.main          # 开发模式直接跑，改动即时生效
```

**代码结构**

| 目录 | 职责 |
|---|---|
| `app/main.py` | FastAPI 入口，挂载所有路由与静态文件 |
| `app/config.py` | 配置读取：环境变量 > `netping.conf` > 默认值 |
| `app/api/` | HTTP 接口层，一个文件一组功能（扫描 / 长 Ping / 端口 / 追踪 / 历史 / 巡检） |
| `app/core/` | 纯逻辑层，不含 Web 依赖（ARP、ICMP、网关、扫描任务、历史库等） |
| `web/` | 原生 HTML/CSS/JS 前端，无构建步骤，改完刷新即生效 |

**加一个新功能页的标准流程**

1. `app/core/xxx.py` 写核心逻辑（耗时操作设计成 job 模式：创建任务 → 后台跑 → 可查询进度）
2. `app/api/xxx.py` 暴露接口，并在 `app/main.py` 里 `include_router`
3. `web/index.html` 加 `<button data-mode="xxx">` 和 `<main id="view-xxx">`
4. `web/xxx.js` 写前端逻辑，在 `web/longping.js` 的 `switchMode` 里注册该页面
5. 重新打包 exe（见下方命令），前端改动必须重新打包才会进 exe

**重新打包 exe**

```bash
pip install pyinstaller
python -m PyInstaller --noconfirm --onefile --uac-admin --name LanScanner ^
  --add-data "web;web" ^
  --hidden-import app.main --hidden-import app.api.portcheck ^
  --hidden-import app.api.traceroute --hidden-import app.api.portmatrix ^
  --hidden-import app.api.history --hidden-import app.api.patrol ^
  --paths . launcher.py
```

两个易错点：`--add-data` 的 `web` 路径必须能被解析到（用绝对路径最稳，相对 `--specpath` 会报 `Unable to find`）；打包入口必须是 `launcher.py`，不再是 `app/main.py`，否则包内相对导入会失败。

**欢迎贡献**

发现 bug 或有改进想法，直接开 Issue 或提 Pull Request。如果加了新功能，建议同步更新本 README 的「能力清单」一节。
