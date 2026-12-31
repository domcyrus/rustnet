<p align="center"><a href="USAGE.md">English</a> | <strong>简体中文</strong> | <a href="USAGE.ja.md">日本語</a></p>

# 使用指南

> **文档版本：** `main` 分支上的本指南描述开发中的代码，可能包含尚未发布的功能。使用 v1.8.0 时，请参阅 [v1.8.0 使用指南](https://github.com/domcyrus/rustnet/blob/v1.8.0/USAGE.zh-CN.md)。运行 `rustnet --version` 查看已安装的版本，运行 `rustnet --help` 查看该版本支持的选项。

本文档涵盖 RustNet 的详细使用说明，包括命令行选项、键盘控制、过滤、排序以及理解连接生命周期。

## 目录

- [终端视图](#compact-terminals)
- [流量图](#traffic-charts)
- [运行 RustNet](#running-rustnet)
- [命令行选项](#command-line-options)
- [无界面模式](#headless-mode)
- [键盘控制](#keyboard-controls)
- [鼠标控制](#mouse-controls)
- [过滤](#filtering)
- [排序](#sorting)
- [进程分组](#process-grouping)
- [网络统计面板](#network-statistics-panel)
- [进程活动](#process-activity)
- [主机套接字清单](#host-socket-inventory)
- [被动 DNS 分析](#passive-dns-analytics)
- [世界地图](#world-map)
- [接口统计](#interface-statistics)
- [连接生命周期与视觉指示器](#connection-lifecycle--visual-indicators)
- [日志](#logging)

## 运行 RustNet<a id="running-rustnet"></a>

在大多数系统上，数据包捕获需要提升的特权。详细的权限配置说明参见 [INSTALL.zh-CN.md](INSTALL.zh-CN.md)。

**快速开始：**

```bash
# 在类 Unix 系统上使用 sudo 运行
sudo rustnet

# 或授予 Linux capabilities 以无需 sudo 运行（详情参见 INSTALL.zh-CN.md）
# Linux 示例（现代内核 5.8+）：
sudo setcap 'cap_net_raw,cap_bpf,cap_perfmon+eip' /path/to/rustnet
rustnet
```

在 Windows 上，请先安装 Npcap，然后从 PowerShell 或命令提示符运行 `rustnet.exe`。
抓包所需的权限取决于 Npcap 的安装设置。参见 [Windows 安装步骤](INSTALL.zh-CN.md#windows-msi-installation)。

**基本使用示例：**

```bash
# 使用默认设置运行
# macOS：使用 PKTAP 获取进程元数据
# Linux/其他：自动检测活动接口
rustnet

# 指定网络接口
rustnet -i eth0
rustnet --interface wlan0

# Linux：同时监控所有接口
rustnet -i any

# 过滤掉 localhost 连接（默认已过滤）
rustnet --no-localhost

# 显示 localhost 连接（覆盖默认过滤）
rustnet --show-localhost

# 设置 UI 或无界面快照的刷新间隔（毫秒）
rustnet -r 500
rustnet --refresh-interval 2000

# 禁用深度包检测
rustnet --no-dpi

# 选择颜色主题（muted、vivid、catppuccin-mocha、tokyo-night、gruvbox、nord）
rustnet --theme tokyo-night

# 禁用反向 DNS 查找（默认启用）
rustnet --no-resolve-dns

# 使用指定级别启用日志（选项：error、warn、info、debug、trace）
rustnet -l debug
rustnet --log-level info

# 查看帮助和所有选项
rustnet --help
```

## 命令行选项<a id="command-line-options"></a>

```
Usage: rustnet [OPTIONS]

Options:
  -i, --interface <INTERFACE>            要监控的网络接口
      --no-localhost                     过滤掉 localhost 连接（默认：已过滤）
      --show-localhost                   显示 localhost 连接（覆盖默认过滤）
      --headless                         不启动交互式终端 UI
      --list-interfaces                  以 JSON 列出抓包接口并退出，不启动抓包
      --doctor                           检查抓包权限、进程归属、沙箱和配置状态后退出（尚未发布，仅 main 分支）
      --doctor-format <FORMAT>           环境诊断输出格式：text（默认）或 json
                                         [默认：text]
      --stop-on-stdin-close              当控制端 stdin 管道关闭时停止无界面抓包
      --include-historic                 在无界面快照中包含保留的已关闭连接
      --headless-details <LEVEL>         无界面详细级别：basic 或 full（协议、健康状态与网络元数据）
                                         [默认：basic]
      --capture-accounting               在无界面输出中统计累计抓包与进程归属覆盖率
      --duration <SECONDS>               在指定秒数后停止无界面监控
      --output <FORMAT>                  无界面输出格式：jsonl（快照）、jsonl-delta（增量）或
                                         json（最终快照）
      --filter <QUERY>                   使用共享的连接过滤语法筛选无界面输出
  -r, --refresh-interval <MILLISECONDS>  UI 和无界面快照的刷新间隔，单位为毫秒
                                         [默认：500]
      --no-dpi                           禁用深度包检测
      --no-resolve-dns                   禁用反向 DNS 查找（默认启用）
      --show-ptr-lookups                 显示 PTR 查找连接（默认隐藏）
  -l, --log-level <LEVEL>                设置日志级别（如果未提供，则不启用日志）
      --json-log <FILE>                  将连接事件以 JSON 格式记录到指定文件
      --pcap-export <FILE>               将捕获的数据包导出到 PCAP 文件供 Wireshark 分析
      --pcapng-export <FILE>             将捕获的数据包导出为带注释的 PCAPNG 文件供 Wireshark 分析
      --no-color                         禁用 UI 中的所有颜色（同时尊重 NO_COLOR 环境变量）
      --theme <PRESET>                   颜色主题：muted（默认）、vivid、catppuccin-mocha、
                                         tokyo-night、gruvbox、nord。优先于配置文件
                                         （~/.config/rustnet/config.toml）中设置的主题
      --rate-unit <UNIT>                 流量速率显示单位：bytes（默认：B/s、KiB/s、MiB/s）
                                         或 bits（十进制 SI：bps、kbps、Mbps、Gbps）。
                                         优先于配置文件（~/.config/rustnet/config.toml）中的 [view] rate_unit
      --geoip-country <PATH>             GeoLite2-Country.mmdb 或 IP2Location LITE DB1 MMDB 的路径
      --geoip-asn <PATH>                 GeoLite2-ASN.mmdb 或 IP2Location LITE ASN MMDB 的路径
      --geoip-city <PATH>                GeoLite2-City.mmdb 或 IP2Location LITE DB11 MMDB 的路径
      --no-geoip                         完全禁用 GeoIP 查询
  -f, --bpf-filter <FILTER>              用于数据包捕获的 BPF 过滤器表达式
      --no-sandbox                       禁用当前平台的沙箱
      --sandbox-strict                   要求完整沙箱强制执行，否则退出
      --no-uid-drop                      初始化后保持 root 运行，不降权到
                                         SUDO_UID/SUDO_GID（或 nobody）（仅限 Linux、macOS 和 FreeBSD）
  -h, --help                             打印帮助
  -V, --version                          打印版本
```

> 未指定路径时，RustNet 会自动发现 GeoLite2 数据库。自动发现 [IP2Location LITE](INSTALL.zh-CN.md#ip2location-lite-databases) **尚未发布（仅 `main` 分支）**。

使用可选 `kubernetes` feature 编译的版本（包括官方 Docker 镜像）还会提供 `--kubernetes <MODE>`。详见下文的 [`--kubernetes`](#--kubernetes-mode-optional-feature)。

### 环境诊断（`--doctor`）

> **尚未发布（仅 `main` 分支）。**

运行 `rustnet --doctor` 可在不启动实时抓包的情况下，检查当前主机的抓包权限、接口选择、进程归属方式（`eBPF`/`PKTAP`/`ETW`/`sockstat`）、平台沙箱（包括 `--sandbox-strict`）、`config.toml` 以及可选的 GeoIP 数据库状态：

```bash
# 人类可读的环境报告
rustnet --doctor

# 机器可读的 JSON 报告（适用于脚本或问题反馈）
rustnet --doctor --doctor-format json

# 针对指定接口或选项组合进行检查
rustnet --doctor -i eth0
```

`--doctor` 与 `--headless`、`--list-interfaces` 互斥，遵循 `--no-color` 与 `NO_COLOR`，且不会修改系统权限或启动实时抓包。

退出码 0 表示抓包已就绪，1 表示存在阻塞项。在 Windows 上，Npcap 可以列出当前用户无权打开的适配器。如果其他检查通过，退出码为 2，JSON 中的 `ready` 为 `false`，抓包权限状态为 `unverified`。在该适配器上启动抓包即可确认权限。

### 无界面模式<a id="headless-mode"></a>

> **自 v1.7.0 起可用。**

RustNet 默认启动交互式 TUI。如果 stdin 或 stdout 不是终端，程序会在开始抓包前拒绝启动交互模式。脚本、管道、调度器和服务必须显式使用 `--headless`。

```bash
# 流式输出快照，直到收到中断
rustnet --headless

# 运行 60 秒后停止，并输出一份最终快照
rustnet --headless --duration 60 --output json

# 仅流式输出匹配的连接
rustnet --headless --filter 'process:curl app:https'
```

自 v1.8.0 起，扩展输出需要显式启用。`--headless-details full` 在每条连接上增加协议、
健康状态、网络、账户名称和生命周期字段，并额外输出顶层 `findings` 诊断报告（包含
`summary` 计数以及按五分钟窗口和当前过滤条件评估的结构化 `items` 与有界
`observations`）。默认的 `--headless-details basic` 保持基础 schema，省略
`findings` 与扩展连接字段。`--capture-accounting` 独立启用 `stats.capture_accounting` 下的
累计抓包、已跟踪和进程归属帧字节统计；未启用时该字段不存在。这两个选项均要求
`--headless`。统计每个处理批次发布一次，重置 UI 计数不会清除累计值。归属以数据包
处理时的信息为准，不会追溯修改。完整详情遵循现有 DNS/DPI 设置，可能增加 CPU
使用率和输出大小。
在 Unix 上，账户名称在后台解析。查询尚未完成、不可用或达到容量限制时，使用数字 ID，
终态记录也不例外，因此目录服务不会延迟关闭。后续快照可用解析出的名称替换这些 ID。
查询队列和账户缓存均有容量上限。

无界面模式的参数如下：

- **`--headless`**：不设置终端，并确保 stdout 仅包含机器可读记录。诊断信息会写入 stderr 或已配置的日志文件。
- **`--duration <SECONDS>`**：在指定的正整数秒数后停止。如果省略，监控会持续到收到支持的关闭信号。JSONL 在发现输出管道已关闭时也会停止。无界面模式在 Unix 上支持 SIGINT、SIGTERM 和 SIGHUP，在 Windows 上支持 Ctrl+C 和 Ctrl+Break。
- **`--output jsonl|jsonl-delta|json`**：选择输出形式。JSONL 是默认格式，以每行一个 JSON 对象的方式写出带版本号的最新值快照。当输出产生背压时，队列中的旧快照会被最新快照替换；使用方可通过不连续的 `runtime.snapshot_generation` 值检测到跳过的快照。由时长或信号触发关闭后，JSONL 还会写出一条最终终止记录，其中包含终止原因和关闭结果。`jsonl-delta`（自 v1.8.0 起可用）显式启用 schema 版本 2 的增量更新（见下文）。JSON 会等待监控停止，然后仅写出一条带版本号的最终记录。
- **`--filter <QUERY>`**：使用与 TUI 相同的连接过滤语法，包括 `port:`、`src:`、`dst:`、`sni:`、`process:`、`state:` 和 `proto:` 等字段，以及 `/pattern/` 正则表达式。

#### 无界面自动化（自 v1.8.0 起可用）

`--list-interfaces` 返回抓包接口的 JSON 数组，包含 `name`、可为空的
`description` 和 `addresses`，不会打开抓包。该选项不需要 `--headless`；
Windows 枚举接口仍需要 Npcap 运行时。

控制器启动抓包时使用 `--headless --stop-on-stdin-close` 并保持 stdin 打开。
EOF 或读取失败会请求正常关闭并输出终态记录。`--include-historic` 在引擎的
保留限制内包含已关闭连接。这两个选项均要求 `--headless`。

完整元数据和抓包统计支持 `jsonl`、`json` 与 `jsonl-delta`。增量记录替换完整
连接对象，包括延迟元数据和变化的生命周期倒计时。未变化的历史连接在现有缓存
限制内复用编码 JSON。在 Linux 上，后续 procfs 访问被拒绝时，可复用启动时记录的
可执行文件路径。复用前必须核验 PID、进程启动时间和套接字身份；无法验证或已变化
的身份不会采用。

#### Schema 约定

默认 `jsonl` 和 `json` 输出格式版本为 `schema_version = 1`。每条记录都是快照对象，顶层字段为 `schema_version`、`type`、`timestamp`、`runtime`、`sandbox`、`stats`、`tcp_attempts`、`filter`、`connection_count` 和 `connections`（启用 `--headless-details full` 时还会包含可选的新增 `findings` 对象）。最终终止记录会将 `runtime.status` 设为 `stopping`、`stopped` 或 `stopped_with_errors`，并包含 `runtime.termination_reason` 和 `runtime.shutdown`。连接记录涵盖端点、进程归属、流量、各协议计时、GeoIP，以及可选的 Kubernetes 元数据。`rtt` 对象以毫秒为单位提供当前值、初始值、平滑 TCP 值，以及 DNS、LLMNR、NetBIOS、ICMP echo、STUN 和 NTP 计时。可选的增强与计时字段在被发现前保持为 null；关闭期间排空的连接可能在进程、GeoIP 或 Kubernetes 增强完成前就出现在最终记录中。使用方必须根据 `schema_version` 选择解析逻辑，并允许出现新增的未知字段。

自 v1.8.0 起，RustNet 会复用未变化的无界面历史连接记录的 JSON 编码。缓存最多保留 10,000 条记录和 16 MiB 的连接 JSON 编码，以及对应的投影字段和管理数据。它会比较所有导出的连接字段，因此延迟到达的元数据和最终计数仍会更新。在 `jsonl` 和 `json` 模式下，每条输出记录仍然是版本 1 的完整快照；快照构建开销和输出大小仍会随可见连接数量增长。

连接 `id` 是不透明标识符，连接转为历史记录后保持不变，并区分之后复用同一端点的连接。流量速率字段为 `traffic.outgoing_bytes_per_second` 和 `traffic.incoming_bytes_per_second`，单位均为字节每秒。如果工作线程超过关闭期限，终止状态保持为 `stopping`，`runtime.shutdown.timed_out_workers` 会报告其数量。此时记录可能仍是最后发布的快照，而非完全排空后的状态；进程以非零状态退出。

如果 JSONL 管道的下游提前关闭，例如使用 `head`，会产生 broken pipe。RustNet 会将其视为成功的停止请求，关闭所有工作线程，并且不会尝试向已经关闭的管道写入最终终止记录。抓包初始化失败或之后发生抓包故障时，程序会以非零状态退出。`--duration`、`--output` 和 `--filter` 必须与 `--headless` 一起使用。

`stats.packets_captured` 和 `stats.bytes_captured` 是从启动开始的累计计数，不受连接保留策略、`--filter` 或 TUI 清空操作影响。libpcap 交付的每个数据包都会在归属判断、处理队列丢包、解析或连接跟踪限制之前计入。字节数使用 libpcap 报告的 snaplen 截断前原始包长，包含捕获链路类型的头部，既不是应用负载字节数，也不是精确的物理线路用量。捕获接口和 `--bpf-filter` 决定覆盖范围；交付前丢失或绕过捕获的数据包不计入，在多个接口上重复观察到的数据包会分别计数。这些总量不区分流入、流出或客户端。字段以新增方式扩展 schema 版本 1，旧版本输出可能没有这些字段。外部导出器可将其映射为 Prometheus counter，将重启视为计数重置，并检查快照新鲜度和捕获丢包。捕获运行期间，各计数值独立采样。

#### 增量 JSONL（自 v1.8.0 起可用）

`--headless --output jsonl-delta` 显式启用 **schema 版本 2**。默认 `jsonl` 和 `json` 仍使用版本 1。使用方切换前必须支持以下规则：

- **快照：**`type: "snapshot"` 替换全部状态。`connections` 包含所有选中的连接，`base_sequence` 为 null，`removed_connection_ids` 为空。首次、关闭时，以及距上次完整快照 60 条记录后或满 30 秒后的下一次输出时，发送完整快照，以先到者为准。
- **增量：**原子应用 `type: "delta"`：先删除 `removed_connection_ids`，再按 `id` 插入或替换完整的 `connections` 对象。每条记录都替换 `timestamp`、`runtime`、`sandbox`、`stats`、`tcp_attempts`、`findings`（存在时）和 `filter`。验证最终总数等于 `connection_count`；按 `id` 排序可匹配完整快照的顺序。
- **恢复：**每个新流从 `sequence: 1` 开始。增量的 `base_sequence` 必须等于最后应用的序号，`sequence` 必须是其下一序号。遇到间断、重复、无效记录或数量不符时，将状态标为过期，并忽略增量直到有效完整快照到达。不要混合不同流。恢复依靠周期性快照，不支持 stdin 重新同步请求。
- **上限：**基线最多保留合计 10,000 条活跃及历史连接、16 MiB 的 JSON 编码，以及投影字段和管理数据。超过上限时使用完整快照，直到完整基线再次满足上限。所有导出字段都参与变化检测，包括延迟元数据和最终计数。

增量基于上一次实际输出的状态计算，因此背压导致的 `runtime.snapshot_generation` 间断是安全的。缓冲、关闭期限和错误处理与 `jsonl` 相同；写入失败或阻塞时不保证最终记录送达。

此模式减少未变化的输出，但仍构建完整快照，且大部分连接变化时开销可能更高。它不增加事件历史。工作负载测量见 [PROFILING.zh-CN.md](PROFILING.zh-CN.md)。合成基准命令：

```bash
cargo test --release --locked --lib --all-features benchmark_history_encoding -- --ignored --nocapture
```

#### 流量历史与抓包文件

快照 JSONL 不是逐包日志，也不是完整的连接事件历史。短连接，尤其是在两次快照之间复用相同端点的新一代连接，可能不会出现在整个输出流中。即使没有丢包且 `runtime.snapshot_generation` 连续，也可能发生这种情况。因此，全局 `stats.packets_processed` 可以准确，而可见连接的计数之和仍然较小。不要跨快照累加累计计数，也不要将最终快照视为完整的会话历史。

需要逐包分析时，请在快照之外保存独立的 PCAP：

```bash
umask 077
rustnet --headless --interface eth0 --duration 60 --refresh-interval 5000 \
  --pcap-export capture.pcap > snapshots.jsonl
```

导出成功时，PCAP 保存抓包后端收到的数据包，受抓包过滤器和捕获长度限制，无法恢复抓包前丢失的数据包。请检查 `stats.packets_dropped`（处理队列）、`stats.capture_packets_dropped`（抓包后端）和 `stats.interface_packets_dropped`（接口，若可用）。还需确认 `stats.pcap_export_errors` 为零、检查关闭结果，并将 `stats.pcap_records_written` 与实际保存的文件核对：即使没有丢包，写入或刷新失败也可能导致抓包文件不完整。这些计数对应不同阶段，不能无条件证明数据完整。验证覆盖率时，应使用相同接口和抓包过滤器进行独立抓包，检查参考抓包自身的丢包计数，并比较数据包标识和长度，而不只是总数。`--filter` 过滤快照中的连接行，`--bpf-filter` 则限制捕获的流量。`--json-log` 是独立的连接事件流，不是逐包捕获。

stdout、JSON 日志、PCAP、自动生成的 `.connections.jsonl` 旁路文件和 PCAPNG 必须使用不同文件。RustNet 会在截断或写入配置的输出文件前拒绝指向同一普通文件的 stdout。然而，shell 的 `>` 重定向可能在 RustNet 启动前截断文件，因此务必为快照选择独立路径。

在 `jsonl` 和 `json` 模式下，每条输出记录都包含一份完整的选定快照。连接越多、元数据越丰富、刷新间隔越短，CPU、内存和磁盘开销通常越大。五秒间隔可降低输出频率，但不能保留快照之间错过的连接，也不会消除后台采集开销。无人值守运行前，请测量实际流量下的资源和存储需求。

### 选项详情<a id="option-details"></a>

#### `-i, --interface <INTERFACE>`<a id="-i---interface-interface"></a>

指定要监控的网络接口。

**默认行为（无 `-i` 标志）：**
- **macOS**：自动使用 PKTAP 获取增强型进程元数据（需要 sudo）
- **Linux/其他**：自动检测第一个可用的非回环接口

**示例：**
```bash
# 默认：自动检测接口（macOS 上使用 PKTAP）
rustnet

# Linux：使用特殊的 "any" 伪接口监控所有接口
rustnet -i any

# 监控特定接口
rustnet -i eth0          # 监控以太网接口
rustnet -i wlan0         # 监控 WiFi 接口
rustnet -i en0           # 监控 macOS 主接口

# Windows（自 v1.7.0 起可用）：可直接使用适配器的友好名称，会自动解析为
# \Device\NPF_{GUID} 设备
rustnet -i Ethernet
rustnet -i "Wi-Fi"

# 监控 VPN 和隧道接口（TUN/TAP 支持）
rustnet -i utun0         # macOS VPN 隧道（TUN，Layer 3）
rustnet -i tun0          # Linux/BSD VPN 隧道（TUN，Layer 3）
rustnet -i tap0          # TAP 接口（Layer 2，包含 Ethernet）
```

**TUN/TAP 接口支持：**

RustNet 完全支持监控 VPN 和虚拟网络接口：

- **TUN 接口**（Layer 3）：直接承载 IP 数据包，不含 Ethernet 头部
  - VPN 常见：WireGuard、OpenVPN（tun 模式）、Tailscale
  - 示例：`utun0-utun9`（macOS）、`tun0-tun9`（Linux/BSD）

- **TAP 接口**（Layer 2）：包含完整的 Ethernet 帧
  - 用于：OpenVPN（tap 模式）、QEMU/KVM 虚拟网络、Docker
  - 示例：`tap0-tap9`（Linux/BSD）

RustNet 自动检测 TUN/TAP 接口并相应调整数据包解析。接口类型显示在 UI 状态区域。

**平台特定说明：**
- **macOS**：不使用 `-i` 时自动使用 PKTAP 以获得更好的进程检测。使用 `-i <interface>` 来监控特定接口
- **Linux**：使用 `-i any` 同时在所有接口上捕获（其他平台不可用）
- **TUN/TAP**：当 libpcap/Npcap 列出该接口时，RustNet 会按名称识别类型并调整解析
- **所有平台**：如果指定了不存在的接口，会显示错误并列出可用接口

**查找你的接口：**
- Linux：`ip link show` 或 `ifconfig`
- macOS：`ifconfig` 或 `networksetup -listallhardwareports`
- Windows：`ipconfig /all`

#### `--no-localhost` / `--show-localhost`<a id="--no-localhost--show-localhost"></a>

控制是否显示 localhost（127.0.0.1/::1）连接。

- **默认**：过滤掉 localhost 连接（`--no-localhost`）
- **覆盖**：使用 `--show-localhost` 查看 localhost 连接

这对于减少连接列表中的噪音很有用，因为大多数用户不需要监控本地 IPC 连接。

#### `-r, --refresh-interval <MILLISECONDS>`<a id="-r---refresh-interval-milliseconds"></a>

以毫秒为单位设置 UI 和无界面快照的刷新率，最小值为 1ms。较低的值会使更新更灵敏、JSONL 记录更频繁，但会增加 CPU 使用率。

**建议：**
- **默认（500ms）**：流畅的实时图表和灵敏的更新
- **高流量网络（1000-2000ms）**：在繁忙网络上降低 CPU 使用率
- **低端系统（2000-3000ms）**：降低资源受限机器上的负载

#### `--no-dpi`<a id="--no-dpi"></a>

禁用深度包检测（DPI）。在繁忙网络上可能降低 CPU 使用率，但会禁用：
- HTTP 主机检测
- HTTPS/TLS SNI 提取
- DNS 查询/响应检测
- SSH 版本识别
- QUIC 协议检测

适用于性能受限的环境或不需要应用层详细信息时。

#### 数据库 DPI（自 v1.7.0 起可用）

启用 DPI 后，**Details → Application** 显示：

| 协议 | 元数据 |
| --- | --- |
| MySQL | 服务端版本、连接 ID、TLS 能力或请求 |
| Redis | 命令、HELLO 请求的版本和 SELECT 请求的数据库索引 |
| PostgreSQL | 请求的协议版本、数据库名、应用名、TLS 请求 |

使用 `app:mysql`、`app:redis` 或 `app:postgresql` 筛选连接。无界面输出和 JSON 日志使用相同的协议名。

仅检查单个 TCP 数据包内的完整消息；加密或分段流量可能无法识别。凭据、SQL、Redis 键和值不会作为 DPI 元数据保留。

#### `--no-resolve-dns` / `--show-ptr-lookups`<a id="--no-resolve-dns--show-ptr-lookups"></a>

反向 DNS 查找**默认启用**：IP 地址在后台解析为主机名，并显示在连接列表中（按 `d` 键切换）和详情标签页中。

- **`--no-resolve-dns`**：完全禁用反向 DNS 解析。连接列表仅显示 IP 地址，不发起 PTR 查询。
- **`--show-ptr-lookups`**：PTR 查找流量默认隐藏。使用此标志显示解析器生成的 DNS PTR 查询。

**注意**：解析后的主机名也包含在 JSON 日志中（`destination_hostname`、`source_hostname` 字段）。

#### `--theme <PRESET>`<a id="--theme-preset"></a>

选择颜色主题预设：

- **`muted`**（默认）：克制的调色板，只有一个青色强调色。地址保留柔和的颜色
  （远程 = 蓝色，本地 = 青色）；其他颜色仅用于*信号*：连接状态变化、
  过期状态（由黄变红的条纹和移除倒计时，且标识信息列逐渐柔化）以及实时带宽。
- **`vivid`**：与 `muted` 相同的 ANSI-16 调色板，但界面框架本身也带颜色：
  黄色标题与按键、洋红色边框，并且每列一种颜色。
- **`catppuccin-mocha`**、**`tokyo-night`**、**`gruvbox`**、**`nord`**：
  流行配色的真彩色（truecolor）版本。在不支持真彩色的终端上回退到最接近的
  ANSI-16 颜色。

```bash
# 让界面框架也带颜色，每列一种颜色
rustnet --theme vivid

# 使用真彩色主题
rustnet --theme tokyo-night
```

主题也可以在可选的配置文件中设置，路径为 `~/.config/rustnet/config.toml`
（设置了 `$XDG_CONFIG_HOME` 时为 `$XDG_CONFIG_HOME/rustnet/config.toml`；
Windows 上为 `%APPDATA%\rustnet\config.toml`），这样无需每次运行都加此参数。
可选的 `[theme.overrides]` 表可替换单个颜色：

```toml
[theme]
name = "tokyo-night"

[theme.overrides]
accent = "#ff9e64"
border = "darkgray"
```

覆盖值为 ANSI 颜色名（`red`、`lightblue`、`darkgray` 等）或 `#rrggbb`
十六进制值。有效的键：`accent`、`ok`、`warn`、`err`、`info`、`special`、
`muted`、`faint`、`text`、`heading`、`label`、`key`、`border`、`rx`、`tx`、
`rx_wave`、`tx_wave`、`selection_bg`、`selection_fg`、`status_bg`。

优先级：命令行的 `--theme` 优先于配置文件，配置文件优先于默认的 `muted`。
配置文件缺失没有影响；文件不可读、无效或覆盖值错误时，启动时打印一条警告并
回退到默认值。覆盖使某个前景/背景组合的对比度低于 3:1 时，启动时也会打印一条
警告，但颜色仍按原样使用。通过 `sudo rustnet` 运行时，读取的是执行 sudo 的
用户的配置而非 root 的，且该文件必须归该用户所有。

在浅色终端背景上，ANSI Gray（`muted` 和 `vivid` 预设的 muted/label 文字层级）
几乎不可读，因此 rustnet 会在启动时向终端查询背景色（OSC 11 查询，仅限
Unix），并在背景报告为浅色时将这些灰色层级加深为 ANSI DarkGray，各进程名的
辨识色也会相应加深。不回应查询的终端保持主题原样，显式的 `[theme.overrides]`
值也绝不会被改动。

**自 v1.7.0 起可用：** 同一文件还支持可选的 `[view]` 表。设置 `group_by_process = true` 可在启动时
按进程分组显示 Overview，分组初始为折叠状态。默认值为 `false`（平铺）。
`a` 在当前会话中切换分组，`Space` 展开分组，`r` 恢复配置的分组偏好。
这些设置不影响无界面模式的输出。

```toml
[view]
group_by_process = true
```

**自 v1.8.0 起可用。** 如需让 Graph 在启动时分别绘制 RX 和 TX，请在 `config.toml` 的
`[view]` 下设置 `mirrored_traffic_graph = false`。默认值为 `true`。如需设置启动时的
速率显示单位（`bytes` 或 `bits`），可在 `[view]` 下设置 `rate_unit = "bits"`。
在 Overview 中按 `r` 可将图表布局等视图设置恢复为配置文件中的值。

**未发布（`main` 分支）。** 如需在启动时将 Graph 和 Details 的滚动流量图窗口设为缩放后的
30 秒视图，可在 `config.toml` 的 `[view]` 下设置 `graph_window = "30s"`（可选值：
默认 `"60s"`、`"30s"`）。在 Overview 中按 `r` 会连同其他 `[view]` 默认值一并恢复。

如需帮助浮层阴影，在同一配置文件的 `[ui]` 下设置 `popup_shadow = true`
（默认为 `false`）。`NO_COLOR` 或 `--no-color` 会禁用阴影。

相关：`--no-color` 完全禁用所有颜色（同时尊重 `NO_COLOR` 环境变量）。

#### `--rate-unit <UNIT>`

**自 v1.8.0 起可用。** 选择交互式 TUI 中实时流量速率的显示单位：

- **`bytes`**（默认）：二进制 IEC 字节/秒（`B/s`、`KiB/s`、`MiB/s`、`GiB/s`）
- **`bits`**：十进制 SI 比特/秒（`bps`、`kbps`、`Mbps`、`Gbps`）

```bash
# 以 Mbps / kbps 显示实时流量速率
rustnet --rate-unit bits
```

优先级：命令行 `--rate-unit` 优先于 `config.toml` 中的 `[view] rate_unit`，后者优先于
默认值 `bytes`。累计字节总数和无界面 JSON 输出始终保持以字节为单位。

#### `-f, --bpf-filter <FILTER>`<a id="-f---bpf-filter-filter"></a>

应用 BPF（Berkeley Packet Filter）表达式在捕获时过滤数据包。这比应用层过滤更高效，因为数据包在到达 RustNet 之前在内核中被过滤。

**常见过滤器表达式：**

```bash
# 按端口过滤（匹配源 OR 目的）
rustnet --bpf-filter "port 443"
rustnet --bpf-filter "port 80 or port 8080"

# 按目的端口过滤
rustnet --bpf-filter "dst port 443"
rustnet --bpf-filter "tcp dst port 80"

# 按源端口过滤
rustnet --bpf-filter "src port 443"

# 按主机过滤
rustnet --bpf-filter "host 192.168.1.1"
rustnet --bpf-filter "net 10.0.0.0/8"

# 按协议过滤
rustnet --bpf-filter "tcp"
rustnet --bpf-filter "udp port 53"

# 组合过滤器
rustnet --bpf-filter "tcp port 443 and host github.com"

# 排除流量
rustnet --bpf-filter "not port 22"
```

**注意：**
- BPF 过滤器语法遵循 pcap-filter(7) 格式。无效过滤器会导致 RustNet 退出并报错。使用 `man pcap-filter` 查看完整语法文档。
- **macOS 限制：** BPF 过滤器与 PKTAP（linktype 149）不兼容。在 macOS 上指定 BPF 过滤器时，RustNet 自动回退到常规接口捕获。这意味着进程识别使用 `lsof` 而非 PKTAP 的直接进程元数据，对于短寿命连接可能略不准确。

#### `-l, --log-level <LEVEL>`<a id="-l---log-level-level"></a>

使用指定级别启用日志。**默认禁用**日志。

**可用级别：**
- `error` —— 仅错误（最小日志）
- `warn` —— 警告和错误
- `info` —— 一般信息（建议用于常规调试）
- `debug` —— 详细的调试信息
- `trace` —— 非常详细的输出（包含数据包级详情）

日志文件创建于 `logs/` 目录，带时间戳：`rustnet_YYYY-MM-DD_HH-MM-SS.log`。自 v1.7.0 起，在文件名已存在时添加数字后缀。

#### `--kubernetes <MODE>`（可选 feature）<a id="--kubernetes-mode-optional-feature"></a>

将连接归属到对应的 Kubernetes pod 和 container。此参数仅存在于启用了 `kubernetes` cargo feature 的构建中。官方 Docker 镜像（`ghcr.io/domcyrus/rustnet`）已启用，而原生安装（cargo、Homebrew、deb/rpm）默认未启用。

**模式：**

- `auto`（默认）：仅当 RustNet 本身运行在 pod 内时启用归属识别
- `on`：始终启用，例如直接在节点上运行时
- `off`：禁用归属识别

启用后，RustNet 通过 cgroup（`/proc/<pid>/cgroup`）将每条连接的 PID 映射到 pod UID 和 container ID，并从 kubelet 日志目录（`/var/log/containers`、`/var/log/pods`）解析可读的 pod 与 container 名称。此方法与容器运行时无关，不需要 CRI socket 或 kubelet 凭据。即使 RustNet 使用 `hostNetwork: true`，基于 PID 的 socket 表也能识别 pod 所属连接，因为这些表能感知 network namespace。

归属信息会出现在：

- **详情标签页**的 Kubernetes 区域，包括 pod 名、namespace、pod UID、container 名和 container ID
- **JSON 日志**（`--json-log`）和 `--pcap-export` sidecar JSONL 中，每个连接事件包含一个 `kubernetes` 对象
- **PCAPNG 数据包注释**（`--pcapng-export`）中，使用 `pod=`、`ns=`、`pod_uid=`、`container=` 和 `container_id=` 字段
- `pod:`、`ns:` 和 `container:` [过滤关键字](#keyword-filters)

**在集群上运行：** 最简单的方法是使用 [kubectl-rustnet](https://github.com/domcyrus/kubectl-rustnet) 插件（`kubectl krew install rustnet`）。它使用官方镜像在节点上启动临时调试 pod，以只读方式挂载 kubelet 日志目录来解析名称，并在退出时清理 pod。由于插件让 RustNet 在 pod 内运行，默认的 `auto` 模式无需额外参数即可启用归属识别。

**短连接（自 v1.7.0 起可用）：** eBPF 可在进程退出后保留 cgroup v2 的 pod/容器身份。保留限制和独立插件的 `--output-dir` 后续任务见 [Kubernetes 抓包](KUBERNETES.zh-CN.md)。

```bash
# 在 Kubernetes 集群上通过插件作为临时调试 pod 运行
kubectl rustnet --node worker-3

# 构建启用此 feature 的原生版本
cargo build --release --features kubernetes

# 在 pod 外强制启用归属识别，例如直接在节点上运行
rustnet --kubernetes on
```

## 键盘控制<a id="keyboard-controls"></a>

> **自 v1.7.0 起可用。**

### 导航<a id="navigation"></a>

- `↑` 或 `k` —— 在连接列表中向上导航
- `↓` 或 `j` —— 在连接列表中向下导航
- `g` —— 跳转到第一个连接（vim 风格）
- `G`（Shift+g）—— 跳转到最后一个连接（vim 风格）
- `PageUp` 或 `Ctrl+B` —— 向上翻一页
- `PageDown` 或 `Ctrl+F` —— 向下翻一页

### 截图隐私<a id="screenshot-privacy"></a>

> **尚未发布（仅 `main` 分支）。**

在任意标签页按 `Shift+P` 循环切换模式，左上角显示当前模式。编辑过滤器时，按 `Shift+P` 仍会输入字母 `P`。

- **Normal**（默认）：显示原始值。
- **Private**：用别名替代 IP 地址和 DNS 查询名，隐藏主机名、MAC 地址和可能包含地址的协议文本。进程名、PID、端口和速率仍可见。
- **Extra Private**：还会用别名替代进程名和接口名，并隐藏 PID、可执行文件路径、用户、容器和 Pod 标识、VLAN 及 GeoIP 详情。

别名在本次运行中保持不变，但可能重复。两种隐私模式都会遮盖过滤器中的文本并禁用 RustNet 的复制功能。过滤和排序仍使用原始数据。
隐私模式仅影响终端界面，不影响抓包、DNS 查询、日志、导出、剪贴板已有内容或终端历史记录。分享前请检查截图，尤其要注意进程名中是否含有主机名。

### 视图与标签页<a id="views-and-tabs"></a>

- `Tab`：下一个标签页
- `Shift+Tab`：上一个标签页
- `1` / `2` / `3` / `4` / `5`：直接跳转到 概览 / 详情 / 活动 / 图表 / 健康与主机（Health & Host）
- `6`：打开[世界地图](#world-map)（需要 GeoIP 数据库，尚未发布，仅 `main` 分支）
- `Alt+Left` / `Alt+Right`（在将 `Option+Left` / `Option+Right` 发送为 Esc 序列的 macOS 终端中也可使用 `Alt+b` / `Alt+f`）：在访问过的标签页之间后退 / 前进（自 v1.8.0 起可用）
- `Enter` —— 查看所选连接的详细信息
- `Esc` —— 返回上一个视图或清除活动过滤器
- `h`：切换仅包含当前标签页相关操作的帮助浮层

帮助浮层会保留其下方的当前标签页，并且只列出适用于该标签页的操作和概念。浮层打开时仍可使用标签页导航键（`Tab`、`Shift+Tab`、`1`-`5`、地图可用时的 `6`、`Alt+Left` / `Alt+Right`），点击鼠标任意位置即可关闭浮层。

### 操作<a id="actions"></a>

- `c` —— 将远程地址复制到剪贴板
- `p` —— 在服务名和端口号之间切换
- `d`：在概览中切换主机名/IP，或在活动标签页切换出站 (TX)/入站 (RX)
- `/` —— 进入过滤模式（vim 风格搜索，实时结果）
- `x` —— 清除所有连接并重置统计（按两次确认）
- `t` —— 切换历史（已关闭）连接的显示
- `r` —— 将视图重置为默认值（清除分组、排序、过滤和历史）

### 进程分组<a id="process-grouping-1"></a>

- `a` —— 切换进程分组模式（按进程聚合连接）
- `Space` —— 展开/折叠所选进程分组
- `←`：折叠所选分组
- `→` 或 `l` —— 展开所选分组

### 排序<a id="sorting-1"></a>

- `s` —— 在可排序列之间循环切换（从左到右顺序）
- `S`（Shift+s）—— 切换排序方向（升序/降序）

### 退出<a id="exit"></a>

- `q` —— 退出应用（按两次确认）
- `Ctrl+C` —— 立即退出

## 鼠标控制<a id="mouse-controls"></a>

RustNet 具有完整的鼠标支持。鼠标捕获自动启用 —— 以下描述的所有交互均可开箱即用。

### 概览标签页<a id="overview-tab"></a>

| 操作 | 效果 |
|------|------|
| **单击** 连接行 | 选择该连接 |
| **双击** 连接行 | 打开该连接的详情标签页 |
| **滚轮** 在连接列表上 | 在连接中上下导航 |
| **单击** 标签页名称 | 切换到该标签页 |

### 分组视图（按 `a` 启用）<a id="grouped-view-press-a-to-enable"></a>

| 操作 | 效果 |
|------|------|
| **单击** 分组头部（`▸`/`▾`） | 选择该分组 |
| **双击** 分组头部 | 展开或折叠进程分组 |
| **单击** 展开分组内的连接 | 选择该连接 |
| **双击** 展开分组内的连接 | 打开该连接的详情标签页 |
| **滚轮** | 在分组和连接中导航 |

### 详情标签页<a id="details-tab"></a>

| 操作 | 效果 |
|------|------|
| **滚轮** | 显示上一个或下一个连接，跳过分组头部 |
| **单击** 顶部连接列表中的连接 | 选择该连接 |
| **单击** 任意字段行 | 将字段值复制到系统剪贴板 |

自 v1.7.0 起，完整仪表板放不下时，`v` / Shift+`v` 切换信息页面和区块，
点击区块名称打开其第一页。Details 不使用信息滚动条。`j` / `k`、上下方向键、
Page Up/Down（或 Ctrl+B/F）和鼠标滚轮切换连接并跳过分组头部，`g` / `G`
选择第一个或最后一个连接。切换连接时保留所选区块并显示其第一页。
Traffic 在空间允许时保留 RX/TX 图，否则显示分页统计。

单击字段仅复制值（不包括标签）。例如，单击 "Remote Address: 142.250.80.46:443" 行会将 `142.250.80.46:443` 复制到剪贴板。状态栏会显示 3 秒的确认消息。

"Connection Information" 和 "Traffic Statistics" 两个面板都支持点击复制。

## 过滤<a id="filtering"></a>

按 `/` 进入过滤模式。输入以实时过滤连接，输入时可用方向键导航。

### 基本搜索<a id="basic-search"></a>

直接输入任意文本即可在所有连接字段中搜索：

```
/google        # 查找包含 "google" 的连接
/firefox       # 查找 Firefox 连接
/192.168       # 查找 IP 以 192.168 开头的连接
```

### 关键字过滤器<a id="keyword-filters"></a>

使用关键字过滤器进行定向搜索：

| 关键字 | 别名 | 描述 | 示例 |
|---------|---------|-------------|---------|
| `port:` | | 精确端口匹配；使用 `/pattern/` 进行正则 | `port:22` 仅匹配 22；`port:/22/` 匹配 22、220、5522 |
| `sport:` | `srcport:`、`source-port:` | 源端口（精确或正则） | `sport:80` 仅匹配源端口 80 |
| `dport:` | `dstport:`、`dest-port:`、`destination-port:` | 目的端口（精确或正则） | `dport:443` 仅匹配目的端口 443 |
| `src:` | `source:` | 源 IP/主机名 | `src:192.168` 匹配 192.168.x.x |
| `dst:` | `dest:`、`destination:` | 目的地址 | `dst:github.com` 匹配 github.com |
| `process:` | `proc:` | 进程名；`unknown` 也匹配未解析名称 | `process:ssh` 匹配 ssh、sshd |
| `pid:` | | 精确匹配进程 ID（自 v1.7.0 起可用） | `pid:1234` 匹配 PID 1234 |
| `sni:` | `host:`、`hostname:` | SNI 主机名（HTTPS）及 DNS 归因主机名 | `sni:api` 匹配 api.example.com |
| `service:` | `svc:` | 服务名 | `service:https` 匹配 HTTPS 服务 |
| `app:` | `application:` | 检测到的应用协议 | `app:ssh` 匹配 SSH 连接 |
| `state:` | | 协议状态 | `state:established` 匹配已建立的连接 |
| `proto:` | `protocol:` | 协议类型 | `proto:tcp` 匹配 TCP 连接 |
| `pod:` | | Kubernetes pod 名或 UID * | `pod:nginx` 匹配 nginx-86644db9cc-mf5lx |
| `ns:` | `namespace:` | Kubernetes pod namespace * | `ns:kube-system` 匹配 kube-system 中的 pod |
| `container:` | `cont:` | 容器名称或 ID（通用 Linux 支持自 v1.7.0 起可用） | `container:nginx` 匹配 nginx container |
| `runtime:` | | 容器运行时（自 v1.7.0 起可用） | `runtime:docker`、`runtime:podman`、`runtime:lxc` |

\* 需要启用 `kubernetes` feature 的构建，并已激活 pod 归属识别。详见 [`--kubernetes`](#--kubernetes-mode-optional-feature)。

### 状态过滤<a id="state-filtering"></a>

按当前协议状态过滤连接（不区分大小写）：

⚠️ **注意：** 状态追踪的准确性因协议而异。TCP 状态最可靠，而 UDP、QUIC 和其他协议的状态来自数据包检测，可能并不总是反映真实的连接状态。

**示例：**
```
state:syn_recv       # 显示半开连接（可用于检测 SYN flood）
state:established    # 仅显示已建立的连接
state:fin_wait       # 显示处于关闭状态的连接
state:quic_handshake # 显示握手期间的 QUIC 连接
state:dns_query      # 显示 DNS 查询连接
state:udp_active     # 显示活跃的 UDP 连接
```

**可用状态：**

| 协议 | 状态 |
|----------|--------|
| **TCP** | `SYN_SENT`、`SYN_RECV`、`ESTABLISHED`、`FIN_WAIT1`、`FIN_WAIT2`、`TIME_WAIT`、`CLOSE_WAIT`、`LAST_ACK`、`CLOSING`、`CLOSED` |
| **QUIC** | `QUIC_INITIAL`、`QUIC_HANDSHAKE`、`QUIC_CONNECTED`、`QUIC_DRAINING`、`QUIC_CLOSED` ⚠️ *注意：可能不完整，因为握手已加密* |
| **UDP** | `UDP_ACTIVE`、`UDP_IDLE`、`UDP_STALE` |
| **DNS** | `DNS_QUERY`、`DNS_RESPONSE` |
| **SSH** | `BANNER`、`KEYEXCHANGE`、`AUTHENTICATION`、`ESTABLISHED` ⚠️ *注意：基于数据包检测* |
| **Other** | `ECHO_REQUEST`、`ECHO_REPLY`、`ARP_REQUEST`、`ARP_REPLY` |

### 正则过滤器<a id="regex-filters"></a>

将任何过滤值包裹在 `/pattern/` 中以使用正则表达式（不区分大小写）。正则使用 `regex-lite` crate 支持的标准语法。

```
/192\.168\.[0-9]+/         # 在所有字段中通用正则
port:/22/                  # 端口包含 "22"（22、220、2200、5522 …）
sni:/.*github\..*/         # SNI 匹配 github.com、api.github.com 等
process:/chrom(e|ium)/     # Chrome 或 Chromium
```

> **端口匹配**：`port:443` 是**精确**匹配（仅端口 443）。如需子串/正则行为，请使用 `port:/443/`。

### 组合过滤器<a id="combining-filters"></a>

用空格组合多个过滤器（隐式 AND）：

```
sport:80 process:nginx              # Nginx 从 80 端口发出的连接
dport:443 sni:google.com            # 到 Google 的 HTTPS 连接
sport:443 state:syn_recv            # 到 443 端口的半开连接（SYN flood 检测）
proto:tcp state:established         # 所有已建立的 TCP 连接
process:firefox state:quic_connected # Firefox 的活跃 QUIC 连接
dport:22 app:openssh                # 使用 OpenSSH 的 SSH 连接
state:established app:ssh           # 已建立的 SSH 连接
```

### 清除过滤器<a id="clearing-filters"></a>

按 `Esc` 清除活动过滤器并返回完整连接列表。

## 排序<a id="sorting"></a>

RustNet 提供强大的表格排序功能来帮助你分析网络连接。按 `s` 按从左到右的视觉顺序在可排序列之间循环切换，按 `S`（Shift+s）在升序和降序之间切换。

### 快速开始<a id="quick-start"></a>

**找出带宽大户（上下行合计流量）：**
```
反复按 's' 直到看到：Bandwidth Total ↓
总带宽最高的连接显示在顶部
```

**按进程名排序：**
```
反复按 's' 直到看到：Process ↑
连接按进程名字母顺序排序
```

### 可排序列<a id="sortable-columns"></a>

按 `s` 按从左到右顺序在列之间循环切换：

| 列 | 默认方向 | 描述 |
|--------|-------------------|-------------|
| **Process** | ↑ 升序 | 按进程名字母顺序排序 |
| **Remote Address** | ↑ 升序 | 按远程 IP:port 排序 |
| **Local Address** | ↑ 升序 | 按本地 IP:port 排序（适用于多接口系统） |
| **Location** | ↑ 升序 | 按国家代码排序（需要 GeoIP 数据库） |
| **Service** | ↑ 升序 | 按服务名或端口号排序 |
| **Application** | ↑ 升序 | 按检测到的应用协议排序（HTTP、DNS 等），以 TCP/UDP 作为同序比较 |
| **State** | ↑ 升序 | 按连接状态排序（ESTABLISHED 等） |
| **RTT** | ↓ 降序 | 按往返时延排序（默认最慢的连接优先） |
| **Health**（自 v1.7.0 起可用） | ↓ 降序 | 按协议相关健康信号的严重程度排序，再按事件数排序 |
| **Bandwidth (Rx/Tx)** | ↓ 降序 | 按**上下行合计**带宽排序（默认最高优先） |

在窄终端下被隐藏的列仍留在循环中 —— 当前排序列始终显示在表格的区段标题中。

### 排序指示器<a id="sort-indicators"></a>

活动排序列通过以下方式高亮：
- **青色**和**下划线**样式
- 显示排序方向的**箭头符号**（↑ 或 ↓）
- 显示当前排序状态的**表格标题**

**视觉指示器：**
```
活动列头部以青色和下划线显示：
Process │ Remote ↑ │ Local │ Service │ App │ ...
          ^^^^^^^^
          （青色、下划线、带箭头）

区段标题显示当前排序：
▎ Active Connections · 42 shown · sort Remote Addr ↑
```

### 排序行为<a id="sort-behavior"></a>

**按 `s`（小写）—— 循环列：**
- 移动到从左到右视觉顺序的下一列
- **重置为该列的默认方向**
- 带宽、RTT 和 Health 默认降序（↓），优先显示最显著的值
- 文本列默认升序（↑）以按字母顺序排列

**按 `S`（Shift+s）—— 切换方向：**
- **保持在当前列**
- 在升序（↑）和降序（↓）之间切换
- 可用于反转排序顺序（例如找出带宽最小的用户）

**多次按 `s` 返回默认：**
- 循环浏览所有列后返回默认按时间排序（按连接创建时间）
- 默认模式下不显示排序指示器

### 过滤时排序<a id="sorting-with-filtering"></a>

排序与过滤无缝配合：
1. **先过滤**：按 `/` 输入过滤条件
2. **再排序**：按 `s` 对过滤结果排序
3. **排序持续**：更改过滤器时保持排序顺序活动

示例工作流：
```
1. 按 '/' 并输入 'firefox' 过滤 Firefox 连接
2. 按 's' 直到看到 "Bandwidth Total ↓"
3. 现在查看按总带宽（上下行合计）排序的 Firefox 连接
```

### 示例<a id="examples"></a>

**找出哪个进程使用最多带宽：**
```
1. 按 's' 直到出现 "Bandwidth Total ↓"
2. 顶部连接显示最高总带宽（上下行合计）
3. 查看 "Process" 列以确定是哪个应用
```

**按远程目的地排序连接：**
```
1. 按 's' 直到出现 "Remote Address ↑"
2. 连接按远程 IP 地址分组
3. 如需，按 'S' 反转顺序
```

**找出空闲连接（最低带宽）：**
```
1. 按 's' 循环到 "Bandwidth Total ↓"
2. 按 'S' 切换到 "Bandwidth Total ↑"（升序）
3. 总带宽最低的连接显示在最前面
```

**按应用协议排序：**
```
1. 按 's' 直到出现 "Application / Host ↑"
2. 所有 HTTPS 连接分组在一起，DNS 查询分组在一起，等等
3. 适合查找特定类型的所有连接
```

## 进程分组<a id="process-grouping"></a>

RustNet 可以按进程名分组连接，提供聚合视图，让你更容易看到哪些应用正在使用你的网络。

### 启用进程分组<a id="enabling-process-grouping"></a>

按 `a` 切换进程分组模式。启用时：
- 连接按进程名分组（按字母顺序排序）
- 每个分组显示聚合统计
- 分组可以展开/折叠以显示单个连接

再次按 `a` 返回扁平（未分组）连接列表。

启用此模式时，Overview 状态栏会高亮 `a grouped`。状态栏还会根据所选
进程组显示 `space expand` 或 `space collapse`，即使当前选择的是该组内
的单个连接，也会保持这一提示。

### 分组视图显示<a id="grouped-view-display"></a>

启用分组时，连接列表显示进程分组：

```
▸ firefox (12)                                       TCP:10 UDP:2  12.5K/1.2K
▾ chrome (8)                                         TCP:8 UDP:0   45.2K/5.1K
  ├─ 4101   142.250.80.78:443  192.168.1.10:54321   ESTABLISHED   1.2K/0.3K
  ├─ 4101   142.250.80.78:443  192.168.1.10:54322   ESTABLISHED   0.8K/0.1K
  └─ 4102   8.8.8.8:53         192.168.1.10:54323   UDP_ACTIVE    0.2K/0.1K
▸ systemd-resolved (3)                               TCP:0 UDP:3   0.2K/0.1K
▸ <unknown> (5)                                      TCP:2 UDP:3   0.5K/0.2K
```

**分组头部格式：**
- `▸` / `▾` —— 折叠/展开指示器
- 进程名和连接数
- 协议细分（TCP/UDP 计数）
- 总带宽（rx/tx，位于 Bandwidth 列）

**展开的连接：**
- 树形前缀（`├─` / `└─`）加 PID（进程名由上方的分组头部承载）
- 单个连接详情（协议、地址、状态、应用）

**Trend 列（自 v1.8.0 起可用）。** 在 Overview 和 Details 的连接列表中，八个柱形显示最近约八秒的实时吞吐量，最新的在右侧。RustNet 每秒采样一次字节计数，不受 `--refresh-interval` 影响。进程分组行汇总符合当前筛选条件的活动连接。柱高表示收发速率之和，按本行峰值缩放，满刻度最低为 1 KiB/s。颜色区分以接收为主、以发送为主或双向混合流量（收发各占至少 25%）。圆点表示空闲或未采样的时段。历史连接的这一列留空，表格较窄时不显示此列。

### 展开和折叠分组<a id="expanding-and-collapsing-groups"></a>

| 按键 | 操作 |
|-----|--------|
| `Space` | 切换所选分组的展开/折叠 |
| `→` 或 `l` | 展开所选分组 |
| `←` 或 `h` | 折叠所选分组 |

### 分组视图中的导航<a id="navigation-in-grouped-view"></a>

导航方式与扁平视图相同：
- `↑`/`k` 和 `↓`/`j` 在可见行（分组和展开的连接）之间移动
- `g` 跳转到第一行
- `G` 跳转到最后一行
- `Enter` 在连接上打开详情视图

### 未知进程<a id="unknown-processes"></a>

没有进程信息的连接被分组到单个 `<unknown>` 分组中。这通常包括：
- 在进程查找完成前就已关闭的短寿命连接
- 某些平台上的系统级连接
- 来自受限进程的连接

### 分组时过滤<a id="filtering-with-grouping"></a>

过滤与分组无缝配合：
1. 按 `/` 输入你的过滤条件
2. 仅显示包含匹配连接的分组
3. 展开分组以查看哪些连接匹配

### 分组时排序<a id="sorting-in-grouped-view"></a>

启用分组时：
- 分组按进程名字母顺序排序（A-Z）
- 排序列指示器显示分组内连接的排序方式
- 按 `s` 更改展开分组内连接的排序方式

### 重置视图<a id="reset-view"></a>

按 `r` 一次性重置所有视图设置：
- 禁用进程分组
- 清除任何活动过滤器
- 将排序重置为默认（按时间顺序）

## 网络统计面板<a id="network-statistics-panel"></a>

网络统计面板显示在界面右侧的系统面板中，位于 Statistics 与 Traffic 之间。它提供被动 DNS 健康状态和直接从数据包捕获分析中得出的实时 TCP 连接质量指标，使其在 Linux、macOS、Windows 和 FreeBSD 上跨平台一致。

### 可用指标<a id="available-metrics"></a>

**DNS 健康状态**
汇总最近 60 秒捕获到的单播 DNS 活动，区分正常响应、服务退化、运行错误和查询无响应。当存在匹配样本时，正常状态行还会显示 p95 响应时间。没有观测到 DNS 流量时显示 `not observed`，不会将其判定为健康。

**TCP 重传**
检测由于数据包丢失或超时而重新传输的 TCP 段。RustNet 通过分析 TCP 序列号来识别重传：当到达的数据包序列号低于预期时，表示原始数据包已丢失并正在重发。

**乱序包**
追踪到达顺序错误的入站 TCP 数据包，通常由网络拥塞或多条路由路径导致。这些数据包最终会到达，但顺序错误，需要接收方缓冲并重新排序。

**快速重传**
识别由收到三个重复确认（RFC 2581）触发的 TCP 快速重传事件。这种机制允许 TCP 比等待超时更快地从数据包丢失中恢复，从而提高连接性能。

### 统计显示格式<a id="statistics-display-format"></a>

面板为每个指标显示**活动**和**总计**计数：

```
TCP Retransmits: 5 / 142 total
Out-of-Order: 2 / 89 total
Fast Retransmits: 1 / 23 total
Active TCP Flows: 18
```

- **活动计数**（左侧数字）：当前追踪连接的各事件总和。这个数字随着连接的建立和清理而上下波动。
- **总计计数**（右侧数字）：自 RustNet 启动以来的累积计数。这个数字只增不减，提供历史背景。
- **Active TCP Flows**：具有分析数据的活跃 TCP 连接数。

### 逐连接统计<a id="per-connection-statistics"></a>

> **自 v1.7.0 起可用。**

概览表格的 **Health** 列会显示可观测的连接质量，徽标会随协议变化：

- TCP 的 `R3/O1` 表示三次重传和一个乱序包。
- QUIC 的 `R1/V0` 表示一个明确的 Retry 包，没有版本协商包。
- 对于出站 DNS、LLMNR、NetBIOS、STUN 或 NTP 事务，`R2/T1` 表示
  两次使用相同请求 ID 的重试和一个未收到应答而过期的请求。NTP 每次
  轮询都携带新的发送时间戳，因此 NTP 主要报告超时而非重试。

可评估且无异常的连接显示 `ok`。普通 UDP、不支持的协议，以及未观察到
出站请求的事务连接显示 `-`。两位数及以上的计数显示为 `+`，详情页保留
精确计数。详情页的 Transport Health 卡片会在徽标对应的两个计数标签后
标注字母（`TCP Retransmits (R)`、`Out-of-Order (O)`），便于把紧凑徽标
对应回精确数字。Health 排序优先按严重程度：TCP 重传和请求超时高于仅告警的
乱序、重试及版本事件，同级再按事件数降序排列。

查看连接详情时（在连接上按 `Enter`），显示该特定连接的 TCP 分析：

```
TCP Retransmits: 3
Out-of-Order: 1
Fast Retransmits: 0
```

这些计数器独立追踪每个连接，允许你识别遇到数据包丢失或网络问题的有问题连接。

**Window Size（窗口大小）**
同一张卡片还成对显示两端最后通告的接收窗口：`↓` 是本机通告的窗口，
限制入站数据；`↑` 是对端通告的窗口，限制出站数据。

```
Window Size  ↓ 137.50 KB · ↑ 1.00 KB
```

窗口缩放只在 SYN 握手中协商（RFC 7323），因此 RustNet 启动前就已建立的
连接显示 `unknown (no handshake)`。仅凭 16 位首部字段，实际窗口可能是其
数值的 1 到 16384 倍，与其给出无法据此判断的大小，不如报告为未知。
在 RustNet 运行期间建立的连接会显示字节数。

### 使用场景<a id="use-cases"></a>

**网络质量监控**
重传或乱序包的突然增加表明网络拥塞、数据包丢失或路由问题。

**连接故障排查**
特定连接上的高重传计数可以识别：
- 到某些目的地的不可靠网络路径
- 带宽受限的链路
- 故障的网络硬件或驱动

**性能分析**
快速重传频率表明 TCP 在不等待超时的情况下从数据包丢失中恢复的情况。

### 技术说明<a id="technical-notes"></a>

- 统计源自 TCP 序列号分析，不需要数据包时间戳
- 分析适用于出站和入站数据包
- SYN 和 FIN 标志在序列号追踪中被正确计算（每个消耗 1 个序列号）
- 仅 TCP 连接显示分析指标；UDP、ICMP 和其他协议没有这些指标

## 进程活动<a id="process-activity"></a>

> **自 v1.7.0 起可用。**

活动标签页根据活跃连接以及 RustNet 现有的历史连接池（最多保留 5,000 条）计算有界的进程流量总计。短寿命上传进程在套接字关闭后仍然可见，直到对应历史连接被淘汰或连接被清除。按 `3` 打开此标签页。

Activity 按完全相同的进程名汇总，与 Overview 的进程分组一致。例如，所有保留的 `gh` PID 会合并为一行应用。Overview 用于浏览连接，Activity 用于比较应用流量。Activity 包含其保留池中的流量，不受 Overview 筛选条件或历史显示开关影响；有 Overview 筛选条件时，概要会显示 `all traffic`。

**自 v1.7.0 起可用：** Activity 遵循 Overview 的 PTR 显示设置。启用反向 DNS 解析时，
两个视图均排除 DNS PTR 查询和响应，除非指定 `--show-ptr-lookups`。
使用 `--no-resolve-dns` 时，其他程序产生的已捕获 PTR 流量仍然可见。
接口计数器仍包含这些流量。

应用浏览器可在出站 (TX) 和入站 (RX) 之间切换。表格和页面内详情提供以下信息：

- 当前和峰值速率，以及该进程在滚动 60 秒窗口内占所选方向已捕获流量的比例
- 所选方向的保留字节数，其中包含活跃连接和已保留的历史连接
- 活跃连接数和连接总数
- 唯一远端目的地数量和流量最大的远端对端
- 进程归属覆盖率，无法解析的流量归入 `Unknown`
- 进程在滚动 60 秒内的流量占所选方向接口流量的百分比

表格每个应用占一行，不限制为前十行。使用方向键或 `j` / `k`、Page Up/Down（或 Ctrl+B/F）、Home/End（或 `g` / `G`）及鼠标滚轮浏览。滚动条和行范围显示当前位置；排序、实时更新和调整窗口大小时保持选择。

按 Enter 或双击应用打开概要，再按 Enter 打开 PID 列表，在列表中按 Enter 或双击打开单个进程详情。两个列表共用排序、滚动和选择操作。详情保留窄屏表格省略的全部字段，可使用相同按键或滚轮滚动；Esc 返回上一级。若对象已不再保留，详情会明确提示，不会自动显示其他对象。

按 `o` 在 Overview 中查看当前应用或 PID 的连接。此操作会用精确的进程名条件替换 Overview 筛选条件，查看单个 PID 时加上 `pid:` 条件，并启用历史连接。超过进程保留上限后汇总的 `Other` 包含不同名称，因此不提供此快捷键。

指标适用于所选应用或单个进程。应用的远端目的地在多个 PID 之间去重，流量最大的对端根据合计流量确定。应用峰值是同次采样中合计速率的最大值，不是各 PID 在不同时刻达到的峰值之和。表格列和详情字段含义如下：

| 列 | 含义 |
|---|---|
| **Application / Process** | 进程名，应用的进程列表中同时显示 PID。未解析的名称归入 `Unknown`。 |
| **Share · 60s** | 该进程在所选方向滚动 60 秒已捕获流量中的相对占比。 |
| **TX/s / RX/s** | 该进程在所选方向的当前流量速率。 |
| **Peak/s / Peak rate** | 该进程保留在活动视图期间观测到的最高当前速率。 |
| **60s %** | 该进程在所选方向滚动 60 秒内占全部已捕获进程流量的比例。 |
| **Share of interface 60s** | 该进程 60 秒流量占对应接口流量的比例。使用多接口捕获时，`~` 前缀表示与主机范围流量进行近似比较。 |
| **Last 60s** | 滚动 60 秒内归属到该进程的所选方向捕获字节数。 |
| **Retained** | 该进程所有活跃连接和保留历史连接在所选方向的字节总数。这是有界的保留数据，不是生命周期累计值。 |
| **Conns** | `active/total`，例如 `41/66` 表示 41 条活跃连接，共保留 66 条连接。总数包括活跃连接以及最近完成的历史连接。 |
| **Remote peers** | 保留连接中的唯一远端 socket endpoint 数量。endpoint 由 IP 地址和端口组成，因此同一主机使用两个端口会计为两个远端；到同一 endpoint 的重复连接只计一次。`+` 后缀表示数量超过 256 个目的地的显示上限。 |
| **Top remote peer** | 所选方向保留流量最大的远端 endpoint。 |

紧凑的 TX/RX 概要显示当前捕获速率，Capture 中的覆盖率使用同一滚动 60 秒窗口内的捕获字节数与接口计数字节数计算。这可以避免比较两个独立采样的瞬时速率所造成的大幅波动。覆盖率会用捕获总量除以接口总量，并将显示结果限制在 100%，因为两个采集器的窗口端点或计数器可见范围略有不同时可能产生小幅超出。两个原始总量仍会保留显示，便于诊断。当 RustNet 仅捕获一个具名接口时，会直接与该接口比较。使用多接口捕获时，RustNet 会与主机范围的接口汇总值比较，并在结果前加 `~`，因为 VPN 和虚拟接口的计数器可能重叠。

宽屏将 Capture 放在应用表右侧。空间不足时，使用 `v` / Shift+`v` 或点击 Applications / Capture 切换区块。Capture 可滚动，调整窗口大小后保留位置，并明确区分最近 60 秒的捕获覆盖率与保留流量的进程归属比例，展示已归属、未知和总字节数。接口清单和速率表统一放在 Host，Activity 仅保留解释覆盖率所需的接口依据。流量占比条在空间允许时显示在同一行。

按 `d` 在出站 (TX，蓝色) 和入站 (RX，绿色) 之间切换，按 `s` 轮换活动指标的排序方式，按 `S` 反转排序顺序。详细的接口表格位于 Health & Host 标签页（按 `5`，再用 `v` / Shift+`v` 选择 Interfaces）。

进行快速安全检查时，可按滚动字节数或保留字节数对出站流量排序，找出异常的高流量进程，并检查其流量最大的远端对端。保留流量会让短寿命上传进程在套接字关闭后仍然可见。

### 紧凑终端布局<a id="compact-terminals"></a>

完整仪表板放不下时，按 `v` / Shift+`v` 或点击区块名称切换视图。
Health & Host 使用这些操作切换 Findings、Sockets、Interfaces 和 DNS resolvers。
在 Details 中，这些操作也用于长区块翻页；`j` / `k` 和鼠标滚轮切换连接。
调整大小或切换连接时保留所选区块。

Host 的 Sockets 和 Interfaces 在表格放不下时使用换行记录。
使用 `j` / `k`、方向键、Page Up/Down、`g` / `G` 或滚轮滚动。
紧凑 Overview 中按 Esc 从 System 返回 Connections；宽屏时按 `i` 切换 System 侧栏。
按 `h` 查看当前视图的操作。

### 流量图<a id="traffic-charts"></a>

Graph 使用所选捕获接口的计数器。`any` 和 macOS 默认的 `pktap` 汇总所有接口，
可能重复计算同一流量。计数器不可用时，RX/TX 图暂停，恢复采样后继续。

**自 v1.8.0 起可用。** Graph 默认使用镜像布局，RX 从共用时间轴向上延伸，TX 向下延伸。
显示 Traffic 区域时，按 `m` 可在镜像布局和分图布局之间切换，仅对当前会话生效。

**未发布（`main` 分支）。** 在 **Graph** 或 **Details** 显示 Traffic 区域时，按 `w`
可在 `60s`（默认）和缩放的 `30s` 滚动窗口之间切换。两个窗口各自维护独立的峰值读数
和自动线性纵轴刻度，避免 30 秒窗口外的旧突发流量压扁近期波形。

Graph 和 Details 保留采样到的突发流量，RX/TX 分别使用自动线性刻度，单位随当前速率单位变化
（默认为二进制字节/秒：`B/s`、`KiB/s`、`MiB/s`、`GiB/s`；指定 `--rate-unit bits` 或
`[view] rate_unit = "bits"` 时使用十进制 SI `bps`/`Mbps`）。比较方向时请看数值。空间允许时，标题显示当前速率、
窗口峰值和 `2s avg`。`0 B/s`（或 `0 bps`）表示观测到空闲，占位符表示数据不可用。
Details 和 Top Processes 使用平滑后的连接速率；Graph 使用接口速率。

Activity 中按 `s` 选择 `2s Avg TX/RX` 排序，按 `d` 切换 TX/RX。
占比条覆盖最近 60 秒；虚拟/VPN 接口的占比可能重叠。Overview 的筛选和历史开关
不限制 Activity。启用 DNS 解析时，两者均隐藏 PTR 流量，除非设置 `--show-ptr-lookups`。

### 已观察到的 VLAN ID

> **自 v1.7.0 起可用。**

Details 的 Connection 区块通过 **Observed VLANs** 显示该连接中捕获到的 802.1Q ID，按升序排列并去重，支持点击复制。占位符表示未观察到标签，并不能证明流量没有标签。VID `0` 表示优先级标签，不代表 VLAN 成员关系。后续未携带可见标签的数据包不会清除已有记录。

无界面 JSON/JSONL 连接记录包含 `observed_vlan_ids` 数组，未观察到时为空数组；这是 schema 版本 1 的新增字段。JSON 事件日志和 PCAP sidecar 在数组非空时包含相同字段，内容为生成该记录时已知的 ID。

标签必须存在于捕获的 Ethernet、Linux SLL 或 SLL2 帧中。操作系统或网卡可能剥离标签，macOS PKTAP 也可能使其不可见。本功能沿用现有的单层 802.1Q 解析，不增加堆叠 VLAN 解析。连接仍按协议和端点元组聚合；多个 ID 表示该行的观察结果，不是 VLAN 标签栈，也不表示不同 VLAN 之间的连接隔离。

## 主机套接字清单<a id="host-socket-inventory"></a>

> **自 v1.7.0 起可用。**

按 `5` 打开 Health & Host，然后选择 Sockets。此视图直接读取操作系统套接字表，不需要先捕获到数据包，因此可显示未产生流量的监听端点。

套接字视图包括：

- TCP LISTEN、ESTABLISHED、建立中、关闭中和 TIME_WAIT 状态计数
- UDP BOUND 端点总数
- 从已捕获连接计算的平均 RTT 和最大 RTT
- TCP LISTEN 套接字和 UDP BOUND 端点表格，包含本地地址、可选对端、服务、PID 和进程名

UDP 没有 LISTEN 状态。UDP 表中的每一行都代表一个本地绑定端点，其中也包括首次发送时由系统隐式绑定的端点。已连接的 UDP 端点还可能包含对端。

清单每 5 秒刷新一次。由于进程可能在扫描期间退出，或者权限可能隐藏进程详情，进程归属属于尽力而为。无法获得所属进程时，套接字行仍会显示。

Linux 在沙箱启用后为未变化的套接字保留启动时缓存的进程归属。共享套接字、
已退出的进程、身份变化或权限不足可能使归属未知；新建套接字仍需要 procfs 访问权限。

| 平台 | 套接字来源 |
|---|---|
| Linux | `/proc/net/tcp`、`tcp6`、`udp` 和 `udp6`，并通过 `/proc/<pid>/fd` 中的 socket inode 关联进程 |
| macOS | 数字格式的 `lsof` 套接字清单，即使 PKTAP 提供数据包进程元数据，此视图仍使用该清单 |
| FreeBSD | 使用 `sockstat -s` 获取原生 TCP 状态及 UDP 套接字行 |
| Windows | IP Helper 的 `GetExtendedTcpTable` 和 `GetExtendedUdpTable` owner 表 |

使用 `v` / Shift+`v` 或点击 Findings / Sockets / Interfaces / DNS resolvers 选择区块。底部显示切换快捷键。Tab / Shift+Tab 和 1-5 切换主标签页，地图可用时也可按 `6` 打开地图。

### 观测到的网络事件（自 v1.8.0 起可用）<a id="observed-network-events"></a>

Findings > Resets and ICMP 统计 TCP 重置和 ICMPv4/v6 错误的发送/接收数，包括不可达、禁止访问、
数据包过大/需要分片、超时和参数问题。计数覆盖启动或清空以来捕获的流量，
不受显示筛选或连接保留期限影响。这些是观测值，不是防火墙判定或整个系统的计数；
MTU 和 traceroute 消息也可能是正常行为。对链路本地（TTL/跳数限制为 1）LLMNR TCP 查询的
匹配对端重置视为提示信息：Details 和原始重置计数仍会显示该拒绝，但 TCP 连接尝试健康统计不将其计为失败。

Details > Health 显示计数和最近错误的类型/代码、报告地址、方向、距今时间及可用的通告 MTU。
通过引用的端点匹配 TCP/UDP 连接，不改变连接状态或流量总数。
截断的引用、分片、IPv6 扩展头、NAT、缺失或复用的连接可能导致无法匹配或误匹配。
未匹配的错误仍计入 Health；不保留单条错误记录。

### Host 时间范围（自 v1.8.0 起可用）

在 Findings、Health & Host > Interfaces 或 Health & Host > DNS resolvers 中按 `w`，循环选择 **60s / 5m / 1h / since startup**。这三个视图共用选择；套接字清单和接口速率仍显示实时值。

- **网络事件：** 发送和接收计数同时显示所选时间范围与 Rustnet 启动或清空以来的累计值，包括所选范围内计数已归零的事件类型。
- **接口：** 错误、丢包和碰撞显示为 `所选范围/OS 总计`。只有首次采样之后观察到的增量计入所选范围；已有 OS 错误不计为新错误。OS 总计和数据包总计仍显示，高亮依据所选范围。
- `x` 清空 Rustnet 历史和累计计数，将会话标签改为 **since clear**，并在下一次清空后的轮询重新建立接口基线；清空前采集的样本会被忽略，不重置 OS 总计。OS 计数下降时视为新的计数周期；接口消失后删除其历史，再次出现时重新建立基线。

事件和接口历史使用有界的 1 秒桶，滚动边界附近的计数最多多显示 1 秒。接口增量归入观察到它的轮询时刻，无法确定轮询间隔内的准确发生时间。会话范围仅覆盖实际观察的数据，也包括启动后才出现的接口。


## 被动 DNS 分析<a id="passive-dns-analytics"></a>

按 `5` 打开 Health & Host，再用 `v` / Shift+`v` 或点击名称选择 DNS resolvers。该视图默认在滚动 60 秒窗口中汇总捕获到的单播 UDP DNS 流量。**自 v1.8.0 起可用：**按 `w` 在 60 秒、5 分钟、1 小时和自启动以来之间循环切换。响应结果、延迟、解析器证据和查询名称均使用所选窗口；Overview 的健康状态始终使用 60 秒：

- **响应结果**：查询、应答、待处理、超时、NOERROR、NXDOMAIN、NODATA、SERVFAIL、REFUSED 和其他响应码计数
- **响应时间**：按连接和事务 ID 匹配响应后得到的 p50、p95、最大值和延迟区间
- **查询名称**：规范化的查询名称及类型，以及查询、NXDOMAIN、失败和 p95 延迟统计

查询在 10 秒内没有匹配响应时记为超时。相同连接和事务 ID 的重传仍算作一次逻辑查询，并会重新开始超时计时。**自 v1.8.0 起可用：**每个解析器还显示重传次数和最早待处理查询的等待时间；分析延迟从首次观测到的请求开始计算，包含重试等待。按 `o` 可依次按查询数、NXDOMAIN、失败数或 p95 延迟排序。上下方向键、Page Up、Page Down 和鼠标滚轮可滚动表格。

DNS 健康状态需要足够的近期证据，避免因单个数据包误报：

- `not observed`：滚动窗口中没有捕获到 DNS 查询
- `checking`：仍有待处理查询，或少于三次已完成查询而无法判断
- `responsive`：至少观测到一个 NOERROR 或 NXDOMAIN 响应，且未达到退化阈值
- `degraded`：至少五次已完成查询中运行失败率达到 20%，或至少五个延迟样本的 p95 达到 500 ms
- `failing`：至少三次已完成查询均未产生 NOERROR 或 NXDOMAIN 响应
- `no replies`：未捕获到响应，且至少三个查询已超时

**自 v1.8.0 起可用：**还会分别评估每个观测到的解析器。如果任何解析器处于 degraded、failing 或 no replies，原本为 responsive 的总状态会变为 degraded，避免健康服务器的大量流量掩盖备用服务器故障。

NXDOMAIN 是有效的解析器响应，因此不会单独导致 DNS 被判定为不健康。运行失败包括 SERVFAIL、REFUSED、其他响应码和超时。

这些状态来自被动观测，并非主动 DNS 探测。DNS over HTTPS、DNS over TLS、缓存结果以及未经过所选捕获接口的流量均不可见。响应缺失也可能由捕获丢包或非对称路由导致。如果捕获停止，Overview 会将 DNS 健康状态显示为 unknown。按 `x` 清空捕获状态时也会重置这些 DNS 汇总。

### 解析器证据（自 v1.8.0 起可用）

Health & Host > DNS resolvers 按观测到的解析器地址分别显示健康状态、失败数/已完成查询数、待处理数（`wait`）、重复查询数（`retry`），以及最早待处理查询的等待时间或 p95 延迟。优先显示有问题的解析器。根据终端高度显示两到三行，额外计数表示未显示的解析器。

三个滚动窗口共享最多 8,192 个已完成事务和 4,096 个待处理查询的有界缓冲区。`sampled` 表示容量压力导致所选窗口的部分证据缺失；查询量较大时可能无法保留所选时段的完整明细。切换窗口不会清空数据，且仅在 RustNet 捕获期间收集数据。

**自启动以来**使用所有已跟踪事务的累计响应计数，滚动明细过期或被淘汰后仍保留。累计明细仅保留前 128 个解析器端点和 1,024 个查询名称/类型组合；`details limited` 表示额外明细被省略，但总计继续累加。会话的 p50/p95（包括解析器和查询的 p95）使用有界直方图估算，并以 `~` 标识。已跟踪事务的计数、最大延迟和四个延迟区间仍为精确值；健康状态使用精确的慢响应阈值计数。`sampled` 仍表示跟踪限制导致查询缺失。按 `x` 重置累计值，标签变为 **since clear**。这表示会话历史，Overview 仍显示最近 60 秒的健康状态。

最多保留 64 条超时、SERVFAIL、REFUSED、其他错误或慢响应（至少 500 ms）的观测记录，保留 15 分钟。近期问题按解析器和原因分组，最新记录优先，显示保留记录数、最后观测时间距今多久和最新查询名称。标题说明可见分组数。这些记录在 60 秒健康窗口结束后仍保留，但不表示故障仍在持续。按 `x` 同时清空历史和实时汇总。

提示区区分无响应、解析器错误、拒绝查询、重试和慢响应。缺失数据包不能证明解析器故障：请同时查看 Findings > Resets and ICMP 的 ICMP 错误、Health & Host > Interfaces 的错误和丢包，以及捕获范围。捕获失败时 Host 显示 unknown。

Linux 上可用 `sudo rustnet -i any --no-resolve-dns` 同时捕获回环 DNS 存根和上游流量。`127.0.0.53:53` 常见于 systemd-resolved，也支持 `127.0.0.1:53` 和 `[::1]:53`。仅捕获物理接口会漏掉存根交换。若同时捕获存根与上游，它们是独立的线上事务，并非唯一的应用查询。使用 systemd-resolved 时可通过 `resolvectl status` 查看按链路配置的服务器；RustNet 仅列出观测到的端点，不修改配置或发送主动探测。

诊断仅覆盖单播 UDP DNS，无法确认 TCP 回退、加密 DNS、缓存、`/etc/hosts` 或未产生 DNS 数据包的 NSS/D-Bus 请求是否成功。macOS 缓存和 mDNSResponder 也会限制应用归因，但捕获到的单播 UDP DNS 仍可提供解析器级证据。

## 世界地图<a id="world-map"></a>

> **尚未发布（仅 `main` 分支）。**

只有加载了 GeoLite2 Country/City 或 IP2Location LITE DB1/DB11 数据库，才会显示 **Map** 标签页。可用 `rustnet --doctor` 查看数据库检测结果。

按 `6` 或用 `Tab` 切换到 **Map**，查看按远端所在国家/地区汇总的连接数。地图沿用概览的过滤条件和历史连接显示设置。**Extra Private** 模式会隐藏地图和国家/地区列表。

## 接口统计<a id="interface-statistics"></a>

RustNet 在所有支持的平台上（Linux、macOS、FreeBSD、Windows）提供实时网络接口统计。接口统计显示在两个位置：

### 访问接口统计<a id="accessing-interface-statistics"></a>

**概览标签页（主屏幕）：**
- 接口统计出现在右侧面板，位于网络统计下方
- 网络统计中包含简洁的滚动 DNS 健康状态行
- 显示最多 3 个活跃接口及当前速率
- 显示：`InterfaceName: X KB/s ↓ / Y KB/s ↑`
- 显示累计总数：`Errors (Total): N  Drops (Total): M`

**Health & Host（详细视图）**
- 按 `5` 打开 Health & Host，再用 `v` / Shift+`v` 或点击名称选择 Interfaces
- 显示所有网络接口的详细表格
- 显示每个接口的综合指标

### 显示的统计<a id="statistics-displayed"></a>

| 指标 | 描述 | 说明 |
|--------|-------------|-------|
| **RX Rate** | 当前接收速率（字节/秒） | 根据近期活动计算 |
| **TX Rate** | 当前发送速率（字节/秒） | 根据近期活动计算 |
| **RX Packets** | 接收的总数据包数 | 自启动/接口上线以来累计 |
| **TX Packets** | 发送的总数据包数 | 自启动/接口上线以来累计 |
| **RX Err** | 接收错误 | OS 累计总数；Host 同时显示所选范围增量（自 v1.8.0 起） |
| **TX Err** | 发送错误 | OS 累计总数；Host 同时显示所选范围增量（自 v1.8.0 起） |
| **RX Drop** | 丢弃的入站数据包 | OS 累计总数；Host 同时显示所选范围增量（自 v1.8.0 起） |
| **TX Drop** | 丢弃的出站数据包 | OS 累计总数；Host 同时显示所选范围增量（自 v1.8.0 起） |
| **Collisions** | 网络冲突 | 平台相关的可用性 |

**重要**：OS 错误和丢包总计可能早于 RustNet 启动，无法据此确定问题发生时间。自 **v1.8.0** 起，Host 同时显示所选范围增量和 OS 总计；Overview 仍显示累计总计。

### 平台特定行为<a id="platform-specific-behavior"></a>

**所有平台：**
- 底层 OS 计数器（字节、数据包、错误、丢弃）为累计值；Host 的时间范围计数（自 v1.8.0 起）由观测增量计算
- 速率（字节/秒）根据每 500ms 采集的快照计算
- 包含回环接口用于监控本地流量

**Windows：**
- 过滤掉虚拟/过滤适配器，仅显示物理接口：
  - 排除：`-Npcap`、`-WFP`、`-QoS`、`-Native`、`-Virtual`、`-Packet` 变体
  - 排除：`Lightweight Filter`、`MAC Layer` 接口
  - 排除：已断开的 "Local Area Connection" 适配器
- 使用基于 LUID 的去重防止重复的接口条目
- Collisions：始终为 0（现代 Windows 接口上不可用）

**macOS：**
- 包含数据验证以检测虚拟接口上的损坏计数器
- TX Drops：始终为 0（macOS 上可用性有限）
- 如果错误/丢弃计数器值看起来损坏（>2^31 或 errors>packets），则进行清理

**FreeBSD：**
- TX Drops：始终为 0（FreeBSD 上通常不可用）
- 使用 BSD getifaddrs API 配合 AF_LINK 过滤

**Linux：**
- 从 `/sys/class/net/{interface}/statistics` 读取统计
- 所有计数器通常可用且可靠

### 解读统计<a id="interpreting-the-statistics"></a>

**健康的接口：**
```
Ethernet: 2.40 KB/s ↓ / 1.96 KB/s ↑
  Errors (Total): 0  Drops (Total): 0
```
零或极低的错误/丢弃计数表明可靠的网络连接。

**有问题的接口：**
```
WiFi: 150 KB/s ↓ / 45 KB/s ↑
  Errors (Total): 1089  Drops (Total): 2178
```
高错误/丢弃计数可能表明：
- 信号干扰（WiFi）
- 线缆问题（Ethernet）
- 网络拥塞
- 驱动或硬件问题

**注意**：请相对于总数据包数评估 OS 错误和丢包总计。自 v1.8.0 起，Host 可通过所选范围增量识别近期变化；OS 数据包总计覆盖的时间范围不同。

### 接口过滤<a id="interface-filtering"></a>

**显示哪些接口：**
- 接口必须在操作上 "up" OR 拥有流量统计
- 包含回环接口（用于监控本地连接）
- Windows 上排除虚拟/过滤适配器（它们镜像物理接口）

**概览标签页过滤：**
- Windows：显示所有活跃接口（NPF 设备路径自动检测）
- macOS/Linux：显示有近期流量的接口（`rx_bytes > 0 || tx_bytes > 0 || rx_packets > 0 || tx_packets > 0`）
- 特殊接口（`any`、`pktap`）：显示有任何活动的所有接口

**主机标签页的接口详情：**
- 显示通过平台特定过滤的所有检测到的接口
- 排序将当前捕获的接口排在最前面（高亮）
- 其他接口按字母顺序出现

### 使用场景<a id="use-cases-1"></a>

**带宽监控：**
监控所有网络接口的实时带宽使用情况以识别：
- 哪个接口承载最多流量
- WiFi 与 Ethernet 之间的带宽分布
- 本地流量体积（回环接口）

**可靠性分析：**
检查累计错误和丢弃计数器以：
- 识别不可靠的网络接口
- 检测硬件或驱动问题
- 随时间比较接口质量

**多接口系统：**
在具有多个网络接口的系统上：
- 跨接口比较性能
- 监控 VPN 隧道统计
- 追踪接口故障转移行为

## 连接生命周期与视觉指示器<a id="connection-lifecycle--visual-indicators"></a>

RustNet 使用智能超时管理自动清理不活跃的连接，同时在移除前提供视觉警告。

### 主机名显示

从连接本身提取的主机名（HTTPS 或 QUIC 的 TLS SNI、HTTP `Host:` 头）显示在 **App** 列中。自 v1.7.0 起，DNS 归因主机名也显示在 **App** 中，例如 `TCP·HTTPS (~example.com)`；尚未识别应用协议时显示为 `UDP (~example.com)`。当连接没有 SNI / Host 名称，且最近 **10 秒**内观测到了指向远程 IP 的 DNS 解析时，显示此推断名称。紧凑的 App 列省略主机名元数据。

**Remote** 列显示反向 DNS 名称（除非用 `--no-resolve-dns` 禁用），否则显示原始 IP 地址。`d` 键切换反向 DNS 名称，不会隐藏应用名称。

前缀 `~` 表示该主机名是从 DNS 响应*推断*出来的，而非从连接本身提取。这对握手后的 QUIC 会话（SNI 已加密）以及不携带主机名载荷的纯 TCP/UDP 连接最有用。归因不需要主动查询，因此即使使用 `--no-resolve-dns` 也能工作。自 v1.7.0 起，详情标签页的 **Application** 卡片会单独显示一行 **Attributed Name**（完整的推断主机名），以及一行 **Attributed Via**（来源和观测时间，如 `Captured DNS, 5s ago`），使来源一目了然。归因主机名可以像其他主机名一样搜索：`sni:` / `host:` / `hostname:` 关键字过滤器和自由文本搜索都能匹配它们。

**注意事项**（RustNet 通过嗅探线上的 DNS 学习名称）：

- **DoH / DoT**（加密 DNS）：没有可观测的明文，无法归因。
- **`/etc/hosts`、NSCD 缓存、`systemd-resolved` D-Bus API**（`org.freedesktop.resolve1`）：不会发出 DNS 数据包，因此无论采用何种捕获方式都无法归因。
- **本地 stub 解析器**（例如 `127.0.0.53` 上的 `systemd-resolved`）：如果只捕获物理接口，你会看到 stub 的上游查询，但看不到是哪个应用与 stub 通信。同时捕获 `lo` 才能看到应用侧。
- **VPN/WireGuard 隧道**：在隧道接口（如 `utun0`、`wg0`）而非底层接口上捕获，才能看到明文 DNS。

### 视觉陈旧度指示器<a id="visual-staleness-indicators"></a>

> **自 v1.7.0 起可用。**

非终止连接的清理计时从最后一个数据包开始，终止连接则从首次观察到终止状态开始。
视觉提示还要求显示的双向流量速率都衰减为零，因此可能晚于超时时间的一半才出现：

| 外观 | 含义 | 条件 |
|------|---------|-----------|
| **全彩** | 保留实时速率和连接信息 | 未达到超时时间的一半，或任一显示速率仍不为零 |
| **条纹 + 倒计时** | 行左侧的 `▎` 条纹和 ↓/↑ 列中的剩余时间（例如 `45s left`）由黄经橙变红 | 已达到超时时间的一半，且双向显示速率均为零 |
| **灰色** | 已归档的历史连接；State 列显示 `closed`，↓/↑ 列显示 `n/a` | 清理后或被新的连接代次替换后（按 `t` 显示） |

只有 Process、Remote、Local、Loc、Service 和 App 列会柔化。真彩色主题下，
这些标识信息列逐渐接近柔和色；ANSI 主题下，约在超时时间的 75% 时切换到
柔和色。State、RTT 和 Health 保留原有颜色。带背景色的选中行保留标识
信息列的颜色，`NO_COLOR` 则禁用颜色柔化。条纹和倒计时仍会提示连接即将
清理。Details 中的 Status 行也显示相同倒计时。只有未选中的历史连接使用整行暗灰色。

**示例**：一条超时为 10 分钟的 HTTP 连接在至少 5 分钟没有数据包、且显示的
双向速率均降为零后，才会出现条纹和倒计时。到达 10 分钟的超时期限后，
下一次清理扫描会移除它；若显示历史连接，归档行会标记为 `closed`。

这让你在连接即将从列表中消失前得到预警。

### 智能协议感知超时<a id="smart-protocol-aware-timeouts"></a>

RustNet 根据协议和检测到的应用调整连接超时：

#### TCP 连接<a id="tcp-connections"></a>
- **HTTP/HTTPS**（通过 DPI 检测）：**10 分钟** —— 支持 HTTP keep-alive
- **SSH**（通过 DPI 检测）：**30 分钟** —— 适应长交互会话
- **普通已建立连接**：**5 分钟**
- **TIME_WAIT**：30 秒（标准 TCP 超时）
- **CLOSED**：15 秒（终止状态归档宽限期）
- **SYN_SENT、FIN_WAIT 等**：30-60 秒

#### UDP 连接<a id="udp-connections"></a>
- **基于 UDP 的 SSH**：**30 分钟** —— 长会话
- **DNS**：**30 秒** —— 短查询
- **普通 UDP**：**60 秒** —— 标准超时

#### QUIC 连接（检测到的状态）<a id="quic-connections-detected-state"></a>
- **已连接**：**3 分钟** 默认（或当可用时使用来自传输参数的 idle timeout）
- **带 CONNECTION_CLOSE 帧**：15 秒
- **Initial/Handshaking**：60 秒（允许连接建立）
- **Draining/Closed**：15 秒（终止状态归档宽限期）

对于非终止状态的连接，每个数据包都会重置空闲计时器。终止状态的 TCP 和 QUIC 连接从首次进入终止状态的时间开始计时，因此重复的 FIN、ACK、RST 或关闭数据包不会推迟归档。

如果在正在关闭的连接上观察到新的 TCP SYN，RustNet 会创建新的活跃连接代次，并将上一个代次归档为不可变的历史记录。对于与最近归档的终止连接匹配、仅属于延迟关闭流程的 TCP 数据包，RustNet 会在 30 秒内忽略这些数据包，避免生成虚假的已建立连接行。

### 连接为什么消失<a id="why-connections-disappear"></a>

定期清理扫描会在连接对应协议和状态的超时时间过去后移除连接。
非终止连接收到数据包时会重置空闲计时；TCP TIME_WAIT/CLOSED 和终止状态的
QUIC 连接从首次观察到终止状态的时间开始计时。进入这些状态或检测到 QUIC
关闭帧都不会立即移除连接。如果新的 TCP SYN 复用正在关闭的连接元组，
旧代次可能更早归档。

**自 v1.8.0 起可用：** TCP/UDP 连接可根据进程退出或套接字证据提前关闭。
Details 的 `Exit Cleanup` 显示当前状态。共享套接字或证据不可用时仍使用常规超时。
macOS 需要 root 可见性；FreeBSD 还要求在 jail 外运行。

**注意**：速率指示器基于近期活动显示逐渐衰减的流量。连接在接近空闲或终止状态超时时，可能仍显示正在下降的带宽。历史连接行的当前带宽显示为 `n/a`，因为已关闭的连接没有实时速率；最终字节数和数据包总数仍可在详情中查看。

### 历史连接<a id="historic-connections"></a>

默认情况下，连接在超时或关闭后从列表中消失。按 `t` 切换**历史连接**模式，使已关闭的连接与活跃连接一起保持可见。

显示历史连接时，Overview 状态栏会高亮 `t history`。它可以与进程分组
指示器同时处于启用状态。

**工作原理：**

当连接被清理时，它被归档到历史连接池中（最多 5,000 条；最旧的先被逐出）。按 `t` 切换它们的可见性：

- **活跃连接**以标准颜色指示器正常显示
- **历史连接**以**暗灰色**显示，以清楚区分于活跃连接
- **历史连接带宽**显示为 `n/a`；最终字节数和数据包总数仍可查看
- 启用历史模式时，表格标题变为 **"Active + Historic Connections"**

**详情视图：**

选择历史连接并按 `Enter` 显示通常的连接详情，外加一个**Status**字段显示连接关闭多久前（例如 "Closed (5m ago)"）。

**统计面板：**

当存在历史连接时，统计面板在总活跃连接数下方显示一个单独的 **"Historic: N"** 计数。

**分组视图：**

在进程分组模式（`a`）中，当启用历史模式时，分组头部将历史连接数与活跃计数分开显示。

**图表标签页：**

图表标签页始终只显示活跃连接，即使历史模式开启。

Observed Network Health（观测到的网络健康状况）、Observed TCP States（观测到的 TCP 状态）和 Application Distribution（应用分布）采用与 Activity 相同的条形图样式：基于主题的渐变、支持不足一格的末端和点状轨道，ANSI 主题则使用纹理方块。健康状况条形与对应数值的正常、警告或错误颜色一致；缺少 RTT 数据时显示空的点状轨道和 `--`。分布条形的颜色与对应的状态或协议标签一致。TCP 条形以最多的状态连接数为比例基准，计数在右侧对齐；应用条形显示各协议占活跃连接的百分比。

**重置：**

- 按 `r` 重置所有视图设置，这也会隐藏历史连接
- 按 `x` 两次清除所有连接，这也会清除历史池

## 日志<a id="logging"></a>

日志**默认禁用**。使用 `--log-level` 选项启用时，RustNet 在 `logs/` 目录中创建带时间戳的日志文件。每个会话生成一个新日志文件，格式为 `rustnet_YYYY-MM-DD_HH-MM-SS.log`。自 v1.7.0 起，在文件名已存在时添加数字后缀；在 Unix 上还要求使用可信的启动目录。

### 日志文件内容<a id="log-file-contents"></a>

日志文件包含：
- 应用启动和关闭事件
- 网络接口信息
- 数据包捕获统计
- 连接状态变更
- 错误诊断
- DPI 检测结果（debug/trace 级别）
- 性能指标（trace 级别）

### 启用日志<a id="enabling-logging"></a>

使用 `--log-level` 选项启用日志：

```bash
# Info 级别日志（建议常规使用）
sudo rustnet --log-level info

# Debug 级别日志（详细故障排查）
sudo rustnet --log-level debug

# Trace 级别日志（非常详细，包含数据包级详情）
sudo rustnet --log-level trace

# 仅 Error 级别日志（最小日志）
sudo rustnet --log-level error
```

### 日志级别说明<a id="log-levels-explained"></a>

| 级别 | 记录内容 | 使用场景 |
|-------|------------------|----------|
| `error` | 仅错误和关键问题 | 生产监控 |
| `warn` | 警告和错误 | 带警告的正常运行 |
| `info` | 一般信息、启动/关闭 | 标准调试 |
| `debug` | 详细的调试信息 | 故障排查 |
| `trace` | 数据包级详情，非常详细 | 深度调试 |

### 管理日志文件<a id="managing-log-files"></a>

**日志清理脚本：**

提供了 `scripts/clear_old_logs.sh` 脚本用于日志清理：

```bash
# 删除 7 天前的日志
./scripts/clear_old_logs.sh

# 通过编辑脚本自定义保留期
```

**手动清理：**

```bash
# 删除所有日志
rm -rf logs/

# 删除 7 天前的日志（Linux/macOS）
find logs/ -name "rustnet_*.log" -mtime +7 -delete

# 查看日志文件大小
du -sh logs/
```

### 日志文件隐私<a id="log-file-privacy"></a>

⚠️ **警告**：日志文件可能包含敏感信息：
- IP 地址和端口
- 主机名和 SNI 数据（HTTPS）
- DNS 查询和响应
- 进程名和 PID
- 数据包内容（trace 级别）

**最佳实践：**
- 仅在需要调试时启用日志
- 保护日志目录权限：`chmod 700 logs/`
- 分享前检查日志中的敏感数据
- 实施日志轮转和保留策略
- 不再需要时删除日志

### 使用日志故障排查<a id="troubleshooting-with-logs"></a>

报告问题时：
1. 启用 debug 日志：`rustnet --log-level debug`
2. 重现问题
3. 在 `logs/` 中找到最新的日志文件
4. 查看错误或异常行为
5. 分享前脱敏敏感信息

对于性能问题，trace 级别日志提供最详细的细节，但会快速生成大量日志文件。

### JSON 日志<a id="json-logging"></a>

`--json-log` 选项启用将连接事件以结构化 JSON 格式记录到文件。每行是一个独立的 JSON 对象（JSONL 格式）。

```bash
# 启用 JSON 日志
sudo rustnet --json-log /tmp/connections.json

# 与其他选项组合
sudo rustnet -i eth0 --json-log ~/network-events.json
```

**事件类型：**<a id="event-types"></a>
- `new_connection` —— 首次检测到新连接时记录
- `connection_closed` —— 连接在变为不活跃后被清理时记录

**JSON 字段：**<a id="json-fields"></a>

| 字段 | 类型 | 描述 |
|-------|------|-------------|
| `timestamp` | string | RFC3339 UTC 时间戳 |
| `event` | string | 事件类型（`new_connection` 或 `connection_closed`） |
| `protocol` | string | 协议（TCP、UDP 等） |
| `source_ip` | string | 本地 IP 地址 |
| `source_port` | number | 本地端口号 |
| `local_port_status` | string | 入站 TCP/UDP 新连接：`opened`、`closed` 或 `unknown`（自 v1.8.0 起可用） |
| `destination_ip` | string | 远程 IP 地址 |
| `destination_port` | number | 远程端口号 |
| `pid` | number | 进程 ID（如果可用） |
| `process_name` | string | 进程名（如果可用） |
| `service_name` | string | 端口查找的服务名（如果可用） |
| `direction` | string | 连接方向（`outgoing` 或 `incoming`），仅当观察到 TCP 握手时 |
| `dpi_protocol` | string | 检测到的应用协议（如果启用 DPI） |
| `dpi_domain` | string | 提取的域名/主机名（如果可用） |
| `bytes_sent` | number | 发送的总字节数（仅 connection_closed） |
| `bytes_received` | number | 接收的总字节数（仅 connection_closed） |
| `duration_secs` | number | 连接持续时间，单位为秒（仅 connection_closed） |

`local_port_status`（自 v1.8.0 起可用）使用缓存的主机套接字清单：匹配 TCP 监听或 UDP 绑定时为 `opened`，未观察到匹配时为 `closed`，清单不可用、刷新失败或 IPv4/IPv6 通配绑定存在歧义时为 `unknown`。仅在入站 `new_connection` 事件中包含此字段，优先使用已知 TCP 握手方向，否则使用首个数据包的方向。五秒刷新间隔和操作系统可见范围限制了准确性；这不是防火墙判定。

**示例输出：**<a id="example-output"></a>

```json
{"timestamp":"2025-01-15T10:30:00Z","event":"new_connection","protocol":"TCP","source_ip":"192.168.1.100","source_port":54321,"destination_ip":"93.184.216.34","destination_port":443,"pid":1234,"process_name":"curl","service_name":"https","direction":"outgoing","dpi_protocol":"HTTPS","dpi_domain":"example.com"}
{"timestamp":"2025-01-15T10:30:05Z","event":"connection_closed","protocol":"TCP","source_ip":"192.168.1.100","source_port":54321,"destination_ip":"93.184.216.34","destination_port":443,"pid":1234,"process_name":"curl","service_name":"https","direction":"outgoing","bytes_sent":1024,"bytes_received":4096,"duration_secs":5}
```

**处理 JSON 日志：**<a id="processing-json-logs"></a>

```bash
# 漂亮打印最新事件
tail -f /tmp/connections.json | jq .

# 按进程过滤
cat /tmp/connections.json | jq 'select(.process_name == "firefox")'

# 按目的地统计连接数
cat /tmp/connections.json | jq -s 'group_by(.destination_ip) | map({ip: .[0].destination_ip, count: length})'
```

### PCAP 导出<a id="pcap-export"></a>

`--pcap-export` 选项将原始数据包捕获到标准 PCAP 文件，供 Wireshark、tcpdump 或其他工具分析。

```bash
# 导出所有捕获的数据包
sudo rustnet -i eth0 --pcap-export capture.pcap

# 与 BPF 过滤器组合
sudo rustnet -i eth0 --bpf-filter "tcp port 443" --pcap-export https.pcap
```

**输出文件：**<a id="output-files"></a>

| 文件 | 描述 |
|------|-------------|
| `capture.pcap` | 标准 PCAP 格式的原始数据包 |
| `capture.pcap.connections.jsonl` | 流式连接元数据，带进程信息 |

**Sidecar JSONL 格式**（每行一个 JSON 对象，连接关闭时写入）：<a id="sidecar-jsonl-format"></a>

```json
{"timestamp":"2026-01-17T10:30:00Z","protocol":"TCP","local_addr":"192.168.1.100:54321","remote_addr":"142.250.80.46:443","pid":1234,"process_name":"firefox","first_seen":"...","last_seen":"...","bytes_sent":1024,"bytes_received":8192,"state":"ESTABLISHED"}
```

| 字段 | 描述 |
|-------|-------------|
| `timestamp` | 连接记录写入时间 |
| `protocol` | TCP、UDP、ICMP 等 |
| `local_addr` / `remote_addr` | 连接端点 |
| `pid` / `process_name` | 进程信息（如果已识别） |
| `first_seen` / `last_seen` | 连接时间戳 |
| `bytes_sent` / `bytes_received` | 流量总计 |
| `state` | 最终连接状态 |

#### 用进程信息富化 PCAP<a id="enriching-pcap-with-process-information"></a>

标准 PCAP 文件不包含进程信息。使用附带的 `scripts/pcap_enrich.py` 脚本将数据包与进程关联：

```bash
# 安装 scapy（必需）
pip install scapy

# 显示带进程信息的数据包
python scripts/pcap_enrich.py capture.pcap

# 输出为 TSV 以便进一步处理
python scripts/pcap_enrich.py capture.pcap --format tsv > report.tsv

# 创建带进程注释的注释 PCAPNG（需要 Wireshark 的 editcap）
python scripts/pcap_enrich.py capture.pcap -o annotated.pcapng
```

注释 PCAPNG 将进程信息嵌入为数据包注释，在 Wireshark 的数据包详情中可见。

#### 原生带注释 PCAPNG 导出<a id="native-annotated-pcapng-export"></a>

`--pcapng-export` 选项会直接写出带 RustNet 数据包注释的 PCAPNG 文件。想立即在 Wireshark 中打开捕获文件时，可以省去 Python 富化步骤：

```bash
sudo rustnet -i eth0 --pcapng-export capture.pcapng
```

数据包注释是实时的 best-effort 标注。RustNet 会短暂等待进程和 GeoIP 补全，然后即使归因仍不可用也会写出数据包；因此有些注释可能只有 DPI/SNI、方向或 GeoIP 字段，而没有 `process=`/`pid=`。高负载下，在处理器阶段之前丢弃的数据包或被有界 PCAPNG 导出队列丢弃的数据包不会出现在 PCAPNG 中，所以同时生成的 `--pcap-export` 文件可能包含 PCAPNG 中缺失的数据包。Enhanced Packet Block 可能不是按捕获时间顺序写入，但保留真实捕获时间戳，Wireshark 可以按时间排序/显示。

当清理阶段的元数据完整性比单个带注释文件更重要时，请使用 `--pcap-export` 加 `capture.pcap.connections.jsonl`。

**手动关联：**

```bash
# 查看数据包
wireshark capture.pcap

# 查看进程映射
cat capture.pcap.connections.jsonl | jq -r '[.protocol, .local_addr, .remote_addr, .pid, .process_name] | @tsv'

# 在 Wireshark 中按连接元组过滤
# ip.addr == 142.250.80.46 && tcp.port == 443
```

### TCP 连接尝试健康状态（自 v1.8.0 起可用）

Findings > TCP handshakes 显示固定五分钟窗口内观测到的出站 TCP 连接尝试，不受 Host 时间范围或连接筛选条件影响。初始出站 SYN 开始一次尝试，相同 SYN 重传合并计数。只有匹配的 SYN-ACK 和最终出站 ACK 都被观测到，才算成功，包括本机端点之间的连接，以及 SYN 数据未被接受时的 TCP Fast Open 回退。匹配的对端重置（包括 TCP Fast Open 回退）、十秒内未观测到完整握手，以及新的初始序列号替代旧尝试分别统计。仅入站或从连接中途开始捕获的流量不计入尝试。异常 ACK 和确认号不匹配的 SYN-ACK 即使后来恢复成功也会保留；本地纠正性 RST 不会立即结束尝试。

无界面 `json`、`jsonl`、`jsonl-delta` 输出新增 `tcp_attempts` 对象，包括 `window_seconds`、`timeout_seconds`、`pending`、`omitted_since_clear`、`total`、`destinations` 和 `recent_issues`。增量记录中的此对象必须整体替换。已完成结果按远端套接字地址和 `ip_version` 分组，以完成时间计算窗口。计数包含 `completed`、`established`、`reset`、`no_handshake_observed`、`superseded`、`syn_retries` 和 `anomalous`（包括已恢复尝试的异常响应）。待完成尝试不是失败；滚动计数不能跨快照累加。

最多保留 4,096 个待完成和 8,192 个已完成尝试，每次快照最多导出 32 条近期问题。统计容量遗漏前会先回收已过期的条目。容量遗漏计入 `omitted_since_clear`，不算网络失败；清除连接历史会重置状态。如果仍有捕获的数据包等待处理，处理到期限内的完整握手后，超时记录会更新为已建立。十秒是观测期限，不是系统连接超时；已完成记录保留期间，相同的迟到 SYN 重传不会重复计数。捕获丢包、单向可见性、本地取消和捕获停止都可能导致无法观测到完整握手。解读前请检查捕获状态和丢包计数。这些观测无法定位故障路由器、NAT 或远端主机；DNS 传输与 IPv4/IPv6 应用成功率是不同指标。

按 `5` 打开 **Health & Host**（当存在需要注意的发现时，标签栏会显示 `!` 表示错误或 `•` 表示警告）。**Findings** 始终显示五个核心分组——TCP 握手、重置与 ICMP、接口丢包、DNS 应答和捕获质量——并在观测到匹配的线路证据时额外显示八个扩展被动诊断检测项：**TCP flow quality**（零窗口停滞、重复重传/乱序、低 MSS）、**DNS NXDOMAIN bursts**、**TLS security & alerts**（明文 TLS 告警、SSL 3.0 / TLS 1.0 / 1.1、弱/已破解加密套件、缺少 EMS/EtM、降级金丝雀、过时的 PQ/QUIC 草案）、**SSH crypto & security**（SSH-1、协商的弱/已破解 SSHv2 算法、缺少 `kex-strict` 的 Terrapin `CVE-2023-48795` 风险）、**HTTP error responses**（明文 4xx/5xx）、**LAN & DHCP anomalies**（DHCP NAK/DECLINE 及 IP-MAC 变更）、**VPN tunnel handshakes**（反复无应答的 WireGuard/OpenVPN 握手）以及 **Cleartext & legacy protocols**（明文 HTTP Basic/Bearer/Proxy-Authorization 认证头、FTP 登录、SNMP v1/v2c 及未加密 SNMPv3、Redis `AUTH`、MQTT 凭据标志以及非回环未加密 MySQL/PostgreSQL 启动）。诊断结果仅描述观测到的线路行为，不做因果定论，每项最多保留 32 条观测记录，且绝不保存凭据或应用负载；关联具体流的记录可直接跳转到 **Details**。标题栏显示当前窗口与问题计数，每个组标题都标有统计窗口。按 `Space`、`Enter` 或点击标题可就地展开该组的全部证据，也可以同时展开多个组；按 `e` 可一键展开所有需要关注的组或全部收起。用 `j` / `k` 或 `↓` / `↑` 依次选中各组标题和每条记录，用 Page Up/Down（或 `Ctrl+B`/`F`）翻页移动选中项，用 `g` / `G` 跳到首尾。在记录上按 `Space` 可收起该组，按 `c` 复制当前选中的地址、域名或接口，按 `←` 返回标题再按一次收起，按 `→` 或 `l` 展开标题。

RustNet 根据双方的 KEXINIT 提议推断 SSH 算法和潜在的 Terrapin 风险。如果双方声明相同的角色，RustNet 会尽可能根据 TCP 连接发起方或端口 22 标注横幅的来源，并将协商结果保留为未知。RFC 5647 中的 AES-GCM 要求加密算法与 MAC 算法的选择一致，并自带认证功能。

无界面模式启用 `--headless-details full` 时，会在新增顶层 `findings` 对象中导出同一共享诊断引擎的结果（`summary` 包含 `errors`、`warnings`、`total_attention`；`items` 包含 `id`、`category`、`title`、`severity`、`summary`、`hint`、`window`、`affected_count` 以及有界 `observations`，含可选的 `process_name`、`pid` 和 `remote_addr`），按五分钟窗口与当前筛选条件评估。`--headless-details basic` 不输出 `findings`。在 `jsonl-delta` 中，当记录包含 `findings` 时须整体替换该对象。

首次打开 Findings 时会选中优先级最高的一项。错误排在最前，其次是警告，其他项目排在最后。同一优先级内保留原有的类别顺序。新增观测记录或组的排序改变时，原先选中的记录仍保持选中。

默认主题用绿色表示握手正常或 DNS 应答正常，用黄色表示状态下降、丢包或观测数据不完整。对端 TCP 重置、DNS 超时、接口错误和捕获中断等已观测到的故障显示为红色。检查中或尚未观测到的状态使用弱化颜色，错误计数为零时不着色。启用 `NO_COLOR` 后，仍可通过状态文字、计数和 `▌` 标记识别状态与当前选中项。

在 **DNS replies** 中可逐项查看解析器和问题记录，选择 **Open DNS resolvers** 查看应答结果、延迟和查询名称。**Interface drops** 可打开操作系统接口计数器。展开 **TCP handshakes** 可查看所有受影响的目标及保留的尝试。带链接的行在未选中时于行尾显示紧凑的 `[↗]`，选中后展开为完整操作标签（如 `[Open Details ↵]`），按 `Enter` 或点击行尾链接即可跳转。只要对应的连接仍可查看，行内就会显示 **Open Details**。在 Findings 中按 `t` 可显示或隐藏历史连接。显示历史连接后，可在 Details 中查看仍保留的已关闭连接。按 `Esc` 可返回原先选中的记录（状态栏显示 `esc findings`），在 Findings 中按 `Esc` 返回 Overview。使用鼠标滚轮可独立滚动列表。按 `v` 切到 **Sockets** 查找监听端口所属进程，再按 `V` 返回。各区块分别保留位置。

每次尝试从完成时起计入统计，保留五分钟。每条尝试都显示完成时刻和五分钟窗口内的剩余时间，所有目标合计最多显示最近 32 条问题记录。如果选中的尝试移出列表，界面会提示保留条件，并选中同组中邻近的一项。如果该组已无记录，则选中组标题。

在 Findings 中按 `h` 打开 TCP Attempt Health 帮助，查看计数含义、固定窗口、已恢复的异常、导出证据及诊断限制。

Overview > Network Stats 也显示同一固定五分钟窗口的 TCP 握手健康状态：正常或未观测时紧凑占一行，出现降级、异常或证据不完整时自动展开详情；点击侧栏中的 DNS 或 TCP 状态行可直接跳转到 Findings 的对应分组。状态区分未观测、检查中、健康、异常后恢复、降级和证据不完整。捕获错误、报告的丢包或跟踪容量遗漏会覆盖健康标签。仅被替代的尝试不能确定故障。Overview 和 Findings 均按重置或握手不完整比例对受影响目标排序，再比较失败次数、异常比例和异常次数；完全相同时按地址稳定排序。显示样本数量，因为小样本不能证明持续故障。健康的 IPv6 流量不会稀释 IPv4 目标的问题。侧栏可能缩短长地址，Findings 和 JSON 保留完整地址。在 Overview 按 `h` 查看解释与限制。JSON 计数新增 `recovered_anomalies`，直接统计异常后成功建立连接的尝试，不从数量受限的近期问题列表推算。
