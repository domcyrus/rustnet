<p align="center"><a href="COMPARISON.md">English</a> | <strong>简体中文</strong> | <a href="COMPARISON.ja.md">日本語</a></p>

# 同类工具对比

> **最近核实日期：** 2026-12-10。网络监控工具会随时间不断演进。下表中的每项信息均基于该日期可查阅的公开一手资料整理。如有变化或误差，欢迎附上参考来源链接提交 Issue 或 Pull Request。

不同的网络监控工具适用于不同场景，涵盖轻量级带宽监控、主动诊断以及深度数据包取证。本文从许可证、项目治理、隐私与数据处理以及技术能力等方面，整理了 RustNet 与若干常用开源工具的对比，其中也包括其他工具提供但 RustNet 有意不实现的功能。

## 许可证、项目治理与数据处理

| 维度 | RustNet | NetWatch | Wireshark / TShark | bandwhich | NetHogs | iftop |
| --- | --- | --- | --- | --- | --- | --- |
| **许可证** | Apache 2.0（包含明确专利授权） | MIT（TUI 与 `netwatch-sdk`；无明确专利授权条款） | GPL-2.0-or-later | MIT | GPL-2.0-or-later | GPL-2.0-or-later |
| **项目治理** | 独立开源项目 | NetWatch Labs 旗下的开源 TUI 与 SDK | Wireshark Foundation（非营利基金会） | 独立开源项目 | 独立开源项目 | 独立开源项目 |
| **商业版或云生态** | 无 | 另有独立托管的 NetWatch Cloud SaaS（闭源后端） | 存在第三方培训与支持生态；核心工具开源 | 无 | 无 | 无 |
| **账号与云服务依赖** | 无 | 本地使用 TUI 无依赖（账号适用于 NetWatch Cloud；提供可选 `--remote` 流式推送） | 无 | 无 | 无 | 无 |
| **遥测与本地数据处理** | 本地处理，无遥测。默认启用可选反向 DNS（`--no-resolve-dns` 可禁用）；使用本地 GeoIP 数据库 | 默认本地处理，不自动上传至云端。另有可选 `--remote`、`geoip update`、主动探测及默认关闭的 AI Insights | 本地处理，无遥测。可选名称解析可关闭 | 本地处理，无遥测。可选反向 DNS（`--no-resolve` 可禁用） | 本地处理，无遥测 | 本地处理，无遥测。可选反向 DNS（`-n` 可禁用） |

## 技术能力与平台支持

| 维度 | RustNet | NetWatch | Wireshark / TShark | bandwhich | NetHogs | iftop |
| --- | --- | --- | --- | --- | --- | --- |
| **监控方式** | 被动只读抓包（无主动探测；需要抓包权限） | 抓包与 socket 检查并结合主动探测（延迟、路由追踪、目标探测）；无需特权即可查看基础接口与 socket | 被动抓包与离线数据包取证 | 被动抓包（统计数据包大小） | 被动抓包 | 被动抓包 |
| **进程归属** | Linux（eBPF + procfs）、macOS（PKTAP + `lsof`）、Windows（ETW + IP Helper）、FreeBSD（`sockstat`） | Linux（procfs + 通过 `netwatch-sdk` 获取的 eBPF 线索）、macOS（`lsof` / PKTAP）、Windows（IP Helper）、FreeBSD（`sockstat`） | 较新版本支持（通过 `dumpcap --process-info`）：Linux（`NETLINK_SOCK_DIAG` + `/proc/<pid>/fd`，查看其他用户进程需 `CAP_SYS_PTRACE` 或 root，无法归属已关闭 socket）、macOS（`libproc`，另支持解析 `pktap`）、Windows（IP Helper + Toolhelp）；暂无 FreeBSD 后端 | Linux（`/proc`）、macOS（`lsof`）、Windows（WinAPI） | Linux（`/proc`）；macOS 与 FreeBSD 仅显示连接 | 无（按主机与端口对分组） |
| **容器与 Kubernetes 归属** | 内置 Linux 容器归属（通过 cgroup 识别 Docker、Podman、LXC）及可选 `kubernetes` 特性（基于本地 cgroup 与 kubelet 日志，配套 `kubectl-rustnet`） | 当前版本未记录内置 Kubernetes 或 cgroup Pod 归属（可通过 `--net=host --pid=host` 在容器中运行） | 无原生宿主机 Pod/容器归属（常在调试容器中使用 `tshark`/`dumpcap`） | 无内置容器或 Kubernetes 归属 | 无内置容器或 Kubernetes 归属 | 无内置容器或 Kubernetes 归属 |
| **协议检测（元数据 / DPI）** | 内置约 20 种常见协议的被动 DPI（HTTP、TLS/SNI、DNS、SSH、QUIC、数据库、VPN 握手、局域网协议等） | 内置数据包解码（HTTP、TLS/SNI、DNS、QUIC、JA4），并包含基线诊断与出站策略检查 | 数千种协议解析器 | 无 | 无 | 无 |
| **负载检查与 TLS 解密** | 无（仅元数据 DPI；完整负载或 TLS 解密请使用 Wireshark 或 NetWatch） | 支持（实时数据包检查及通过 `SSLKEYLOGFILE` 可选解密 TLS 1.2/1.3） | 支持（完整数据包负载检查、流重组与 TLS/协议解密） | 无 | 无 | 无 |
| **沙箱与权限收敛** | 初始化后剥离 Linux capabilities 与 root UID 降权（Linux、macOS、FreeBSD）；Linux Landlock；macOS Seatbelt；Windows 令牌特权移除与 Job Object 限制（Windows 无文件系统/网络沙箱；FreeBSD 目前仅做 UID 降权，尚未支持 Capsicum） | Linux 权限剥离、Landlock 工作线程策略，以及受支持 Linux 架构上的每线程 `socket(2)` 限制；macOS、Windows 与 FreeBSD 沙箱后端尚未实现 | 通过 `dumpcap` 实现权限分离（抓包进程与非特权解析器隔离） | 支持 Linux 文件 capabilities（`setcap`）；无内置初始化后沙箱 | 支持 Linux 文件 capabilities（`setcap`）；无内置初始化后沙箱 | 无内置初始化后沙箱 |
| **无界面模式与指标输出** | `--headless` 流式输出带版本号的 JSONL（支持可选增量更新与被动诊断发现）或单次 JSON 快照；Prometheus 指标依赖外部导出器 | `diagnose run --format json`、内置 Prometheus 导出器（`daemon --metrics`）、可选 `--remote` 流式推送 | `tshark` 与 `dumpcap`（支持 JSON、EK、PDML、文本输出） | 原始文本输出模式（`--raw`） | 追踪模式（`-t`） | 文本模式（`-t`） |
| **抓包导出** | PCAP（附带 `.connections.jsonl` sidecar）与实时带注释 PCAPNG | PCAP 与 PCAPNG（实验性 JSON 数据包注释） | 原生支持 PCAPNG 与 PCAP | 不支持 | 不支持 | 不支持 |
| **支持的操作系统** | Linux、macOS、Windows、FreeBSD | Linux、macOS、Windows、FreeBSD | Linux、macOS、Windows、BSD 及其他类 Unix 系统 | Linux、macOS、Windows（Android 为尽力支持） | Linux（完整进程归属）；macOS 与 FreeBSD（仅显示连接） | Linux、macOS、BSD 及其他类 Unix 系统 |

## 各工具说明

### RustNet

RustNet 是基于 Apache 2.0 的独立开源项目，没有商业版、付费功能层级或云服务。它专注于被动、本地优先的实时连接监控，提供进程、容器与 Kubernetes 归属、仅元数据 DPI、无界面 JSON 快照、兼容 Wireshark 的 PCAP/PCAPNG 导出，以及跨平台的初始化后沙箱机制。它有意不引入主动探测、TLS 解密或完整负载留存。沙箱适用范围与网络通信行为见 [SECURITY.zh-CN.md](SECURITY.zh-CN.md)，各平台后端架构见 [ARCHITECTURE.zh-CN.md](ARCHITECTURE.zh-CN.md)。

### NetWatch

NetWatch（`netwatch-tui`）是一款使用 Rust 编写的终端网络诊断工具，将抓包和 socket 检查与主动诊断（如逐跳延迟统计、路由追踪、出站策略检查和诊断规则）、内置 Prometheus 指标守护进程、无需特权即可使用的接口/socket 视图，以及通过 `SSLKEYLOGFILE` 进行的可选 TLS 解密结合在一起。

其许可证与生态包含三个独立部分：

- **`netwatch`（TUI）：** 采用 MIT 许可证，可在本地独立运行，不要求账号或订阅，也不会默认将数据自动上传到云服务。
- **`netwatch-sdk`：** 采用 MIT 许可证的共享 Rust crate，提供传输格式定义、采集器以及 eBPF 事件采集能力。在 `netwatch` 的 `Cargo.toml` 中，默认的 `ebpf` 特性依赖 `netwatch-sdk`。
- **NetWatch Cloud：** NetWatch Labs 提供的独立托管 SaaS 服务，用于通过 `netwatch-agent` 和 `netwatch-sdk` 进行多主机集群监控。根据 `netwatch-sdk` 的 README 说明，`netwatch-cloud` SaaS 后端为闭源软件。

### Wireshark 与 TShark

Wireshark 及其命令行工具 TShark 是深度数据包取证的参考标准，支持数千种协议解析器和完整负载分析。较新版本也已在 `dumpcap`、`tshark` 和图形界面中加入原生本机进程归属（`--process-info`），通过操作系统 socket 表查询实现（Linux 使用 `NETLINK_SOCK_DIAG` 与 `/proc/<pid>/fd`，macOS 使用 `libproc`，Windows 使用 IP Helper）。由于 Linux 端依赖 socket 表与 `/proc` 轮询而非 eBPF，短生命周期或已关闭的 socket 可能无法归属，且查看其他用户进程需要 `CAP_SYS_PTRACE` 或 root 权限。RustNet 在实时终端连接监控方面（结合 Linux eBPF、macOS PKTAP、Windows ETW 和 FreeBSD `sockstat`）与 Wireshark 形成互补，并可通过 `--pcapng-export` 或 `--pcap-export` 导出抓包文件供 Wireshark 深入分析。

### bandwhich、NetHogs 与 iftop

- **bandwhich** 是一款轻量级、采用 MIT 许可证的 Rust 终端工具，按进程、连接和远端地址汇总带宽，不包含 DPI 或抓包导出。其仓库 README 注明项目目前处于被动维护状态。
- **NetHogs** 是一款成熟的 GPL-2.0 工具，在 Linux 上结合 `/proc` 与 `libpcap` 按进程实时统计带宽。
- **iftop** 是一款经典的 GPL-2.0 控制台工具，专注于按主机与端口对实时展示接口带宽，不提供进程归属或 DPI。

## 一手参考资料

核实日期：2026-12-10。

- **RustNet：** [代码仓库](https://github.com/domcyrus/rustnet)、[Cargo.toml](Cargo.toml)、[SECURITY.zh-CN.md](SECURITY.zh-CN.md)、[ARCHITECTURE.zh-CN.md](ARCHITECTURE.zh-CN.md)、[KUBERNETES.zh-CN.md](KUBERNETES.zh-CN.md)
- **NetWatch：** [netwatch 仓库](https://github.com/matthart1983/netwatch)、[netwatch Cargo.toml](https://github.com/matthart1983/netwatch/blob/main/Cargo.toml)、[netwatch CAPABILITIES.md](https://github.com/matthart1983/netwatch/blob/main/docs/CAPABILITIES.md)、[netwatch-sdk 仓库](https://github.com/matthart1983/netwatch-sdk)、[NetWatch Cloud](https://www.netwatchlabs.com/cloud)
- **Wireshark / TShark：** [Wireshark 官网](https://www.wireshark.org/)、[Wireshark 仓库](https://github.com/wireshark/wireshark)、[Wireshark COPYING](https://github.com/wireshark/wireshark/blob/master/COPYING)、[process_lookup-linux.c](https://github.com/wireshark/wireshark/blob/master/wsutil/process_lookup-linux.c)
- **bandwhich：** [bandwhich 仓库](https://github.com/imsnif/bandwhich)、[bandwhich Cargo.toml](https://github.com/imsnif/bandwhich/blob/main/Cargo.toml)
- **NetHogs：** [NetHogs 仓库](https://github.com/raboof/nethogs)、[NetHogs COPYING](https://github.com/raboof/nethogs/blob/main/COPYING)
- **iftop：** [iftop 主页](https://www.ex-parrot.com/~pdw/iftop/)
