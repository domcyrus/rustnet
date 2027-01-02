<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/rustnet-heading-dark.svg">
    <img src="./assets/rustnet-heading.svg" alt="RustNet" width="192" height="48">
  </picture>
</h1>

<p align="center">
  <a href="https://ratatui.rs/"><img src="https://ratatui.rs/built-with-ratatui/badge.svg" alt="基于 Ratatui 构建"></a>
  <a href="https://github.com/domcyrus/rustnet/actions"><img src="https://github.com/domcyrus/rustnet/workflows/Rust/badge.svg" alt="构建状态"></a>
  <a href="https://crates.io/crates/rustnet-monitor"><img src="https://img.shields.io/crates/v/rustnet-monitor.svg" alt="Crates.io 版本"></a>
  <a href="https://github.com/domcyrus/rustnet/releases"><img src="https://img.shields.io/github/v/release/domcyrus/rustnet.svg" alt="最新版本"></a>
  <a href="https://repology.org/project/rustnet/versions"><img src="https://repology.org/badge/tiny-repos/rustnet.svg" alt="软件包收录状态"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 许可证"></a>
</p>

<p align="center"><a href="https://domcyrus.github.io/rustnet/">官网</a> · <a href="README.md">English</a> | <strong>简体中文</strong> | <a href="README.ja.md">日本語</a></p>

<p align="center"><strong>你的网络，尽在终端。</strong></p>

RustNet 是一款用 Rust 编写的开源跨平台网络监控工具。实时查看哪些进程正在连接哪些地址。

RustNet 填补了 `ss`/`iftop` 与 Wireshark 之间的空白。它可以在 Linux、macOS、Windows 和 FreeBSD 上被动监控 TCP、UDP 和 QUIC 连接。你可以通过 SSH 使用 RustNet，无需依赖云服务，也无需主动探测网络。

<p align="center">
  <img src="./assets/rustnet.gif" alt="RustNet 演示" width="800">
</p>

## 为什么选择 RustNet？

- **独立且隐私优先：** 基于 Apache 2.0 协议完全开源。无账号、无订阅、无遥测，也不依赖云服务。所有功能对所有人开放，你的网络数据始终由你自己掌控。
- **内核级进程与容器归属：** 通过 Linux eBPF（`fentry`/`fexit` 与 `kprobe`）、macOS PKTAP、Windows ETW/IP Helper 和 FreeBSD `sockstat` 将连接关联到具体进程（包括短生命周期进程），并支持无需守护进程 socket 的 Docker、Podman、LXC 与 Kubernetes Pod/命名空间归属。
- **内置被动诊断：** 在可展开的 **Health & Host** 视图中自动发现失败的 TCP 握手、连接重置、零窗口阻塞、DNS 故障与超时、明文 HTTP 4xx/5xx 错误以及过时/明文协议。
- **深度协议识别与实时过滤：** 识别 HTTP、HTTPS/TLS（SNI/ALPN）、QUIC、DNS、SSH、MySQL、Redis、PostgreSQL、WireGuard、OpenVPN、MQTT 以及 802.1Q VLAN，支持 vim/fzf 风格的实时查询过滤（`process:`、`sni:`、`port:`、`state:`、`container:`、`/regex/`）。
- **纯被动观测与安全优先设计：** 不发送任何主动探测流量，支持以最小权限运行，初始化后丢弃 root 和抓包权限，在支持的平台上启用沙箱（Linux Landlock、macOS Seatbelt，以及 Windows 令牌特权移除与 Job Object 子进程限制），校验输出文件，并在本地处理捕获数据。适用范围、限制以及可选反向 DNS 行为见 [SECURITY.zh-CN.md](SECURITY.zh-CN.md)。
- **可脚本化的无界面模式与 Wireshark 导出：** 通过 `--headless` 流式输出带版本号的 JSON/JSONL 增量快照（便于脚本处理或对接独立的非特权指标导出器），并支持导出 PCAP 或带注释的 PCAPNG 文件。
- **官方软件源广泛收录：** 已进入 **Homebrew Core**、**Arch Linux `extra` 官方仓库**、**Void Linux 官方仓库**、**Alpine `community`**、**Nixpkgs**、**WinGet** 和 **Scoop Main**，同时提供可移植的 Linux 静态二进制包。

## 安装

RustNet 已收录于多个官方发行版和包管理器仓库，并提供预编译二进制文件：

| 平台 / 软件源 | 命令 |
| --- | --- |
| macOS / Linux（**Homebrew Core**） | `brew install rustnet` |
| Arch Linux（**官方 `extra` 仓库**） | `sudo pacman -S rustnet` |
| Void Linux（**官方 XBPS 仓库**） | `sudo xbps-install -S rustnet` |
| Alpine Linux（**`edge/community`**） | `apk add rustnet` |
| Nix / NixOS（**Nixpkgs**） | `nix-shell -p rustnet` |
| Ubuntu 22.04+ / Linux Mint 21+（PPA） | `sudo add-apt-repository ppa:domcyrus/rustnet`<br>`sudo apt update && sudo apt install rustnet` |
| Fedora 43+（COPR） | `sudo dnf copr enable domcyrus/rustnet`<br>`sudo dnf install rustnet` |
| Windows（**WinGet**） | `winget install --id domcyrus.RustNet --exact --source winget` |
| Windows（**Scoop Main** / **Chocolatey**） | `scoop install rustnet` 或 `choco install rustnet` |
| Cargo（**预编译程序** / 源码构建） | `cargo binstall rustnet-monitor` 或 `cargo install rustnet-monitor` |

Windows 还需要安装 [Npcap](https://npcap.com)（自 v1.7.0 起支持默认设置）。Linux 静态 musl 二进制文件、`.deb`/`.rpm`、openSUSE、Pop!_OS、FreeBSD、Docker、Android（Termux）及源码构建说明见[安装指南](INSTALL.zh-CN.md)。

### 代码签名策略（Code signing policy）

[SignPath.io](https://signpath.io/) 提供免费代码签名服务，证书由 [SignPath Foundation](https://signpath.org/) 提供。

本策略适用于从 RustNet 仓库构建的 Windows 可执行文件和 MSI 安装包。代码提交、代码审查和签名审批均由 [Marco Cadetg (@domcyrus)](https://github.com/domcyrus) 一人负责。每个正式发布的签名请求都须由他在 SignPath 中手动批准。

**隐私政策。** RustNet 在本地处理捕获的流量，不收集遥测数据。反向 DNS 查找默认开启，可能会将观测到的 IP 地址发送给系统配置的 DNS 解析器。这些查询适用该解析器的隐私政策。使用 `--no-resolve-dns` 可关闭反向查找。详见[网络通信](SECURITY.zh-CN.md#no-external-communication)。

## 快速开始

抓包需要按平台配置权限。完成对应平台的权限配置后，启动终端界面：

```bash
# Linux（使用 setcap 配置 capabilities 后，或使用 sudo）：
rustnet

# macOS（使用 sudo 启用 PKTAP 进程元数据；初始化后会自动降权）：
sudo rustnet
```

在 macOS 上配置 BPF 访问权限后也可不使用 `sudo` 运行（此时会回退到 `lsof` 检测进程）。Linux capabilities、macOS BPF 配置及故障排查详见[安装指南](INSTALL.zh-CN.md#permissions-setup)。

**常用快捷键：** 按 `/` 过滤连接，按 `Enter` 查看详情，按 `a` 按进程分组，按 `t` 切换历史连接，按 `h` 查看帮助，按 `q` 退出。完整控制键、过滤器、无界面流式输出和抓包导出见[使用指南](USAGE.zh-CN.md)。

## 截图

<table>
  <tr>
    <td colspan="2" align="center"><strong>健康与主机</strong><br>展开诊断结果，查看哪个目标端点拒绝了 TCP 连接<br><img src="./assets/screenshots/health-host.png" width="800" alt="RustNet 健康与主机视图中的 TCP 握手详情"></td>
  </tr>
  <tr>
    <td align="center"><strong>概览</strong><br>实时连接与流量<br><img src="./assets/screenshots/overview.png" width="400" alt="RustNet 概览"></td>
    <td align="center"><strong>详情</strong><br>进程、协议与远端信息<br><img src="./assets/screenshots/details.png" width="400" alt="RustNet 详情"></td>
  </tr>
  <tr>
    <td align="center"><strong>图表</strong><br>流量与应用图表<br><img src="./assets/screenshots/graph.png" width="400" alt="RustNet 图表"></td>
    <td align="center"><strong>活动</strong><br>按进程查看流量<br><img src="./assets/screenshots/activity.png" width="400" alt="RustNet 活动"></td>
  </tr>
  <tr>
    <td align="center"><strong>主机 socket</strong><br>监听及已绑定的端点<br><img src="./assets/screenshots/host.png" width="400" alt="RustNet 主机 socket"></td>
    <td align="center"><strong>DNS</strong><br>被动观测的 DNS 查询与响应<br><img src="./assets/screenshots/dns.png" width="400" alt="RustNet DNS"></td>
  </tr>
</table>

## 文档

- [安装](INSTALL.zh-CN.md)：平台支持、权限配置、静态二进制与故障排查
- [使用](USAGE.zh-CN.md)：操作、过滤、无界面自动化与抓包导出
- [安全](SECURITY.zh-CN.md)：沙箱、权限管理、网络通信与供应链安全
- [架构](ARCHITECTURE.zh-CN.md)：各平台后端与性能
- [性能分析](PROFILING.zh-CN.md)：CPU 与无界面快照性能分析
- [Kubernetes 与容器](KUBERNETES.zh-CN.md)：Pod/容器归属识别与抓包导出
- [QUIC 检查](QUIC.zh-CN.md)：握手存储及库兼容性（自 v1.7.0 起可用）
- [工具对比](COMPARISON.zh-CN.md)：RustNet 与同类工具的对比
- [更新日志](CHANGELOG.md)：已发布和即将发布的变更
- [参与贡献](CONTRIBUTING.zh-CN.md)：贡献指南

### 发布与兼容性说明

- **文档版本：** 演示 GIF 和截图均对应 v1.8.0（录制使用隔离 Linux 环境中生成的流量，并通过 eBPF `fentry`/`fexit` 识别进程）。`main` 分支链接的指南可能包含[尚未发布的变更](CHANGELOG.md#unreleased)。使用已发布版本时，请参阅对应标签文档（如 [v1.8.0 文档](https://github.com/domcyrus/rustnet/blob/v1.8.0/README.zh-CN.md)），并运行 `rustnet --version` 与 `rustnet --help` 确认选项。
- **Unix 输出安全（v1.7.0+）：** RustNet 在 Unix 上要求输出目录可信，并以独占方式创建诊断日志。
- **ARM DEB 软件包（v1.7.0+）：** 修复了 ARM DEB 与旧版 glibc 及 Debian 13 time64 库的兼容性；详见[安装指南](INSTALL.zh-CN.md#debianubuntu-deb-packages)。
- **Windows Npcap（v1.7.0+）：** 自 v1.7.0 起支持 Npcap 默认设置；v1.6.0 需要启用“WinPcap API compatible mode”。

## 项目承诺

你的网络，你的数据，你的工具。

RustNet 是一个独立的开源项目。作为一项持续的项目承诺（而非具有法律约束力的担保）：

- 所有功能均继续在 [Apache License 2.0](LICENSE) 下免费开放。
- 没有商业版、付费功能层级或托管云版本。RustNet 秉持开源软件应当保持真正开放的理念，所有功能都对所有人免费开放。
- 不要求账号、订阅或云服务。
- RustNet 不包含遥测，也不会自动上传捕获的网络数据。
- 数据始终由用户掌控，所有处理均在本地完成，导出仅由用户显式发起。
- 开发优先级由用户需求、技术质量、安全性和可靠性驱动。

受支持的产品是 `rustnet` 可执行程序。工作区 crate 的 API 属于内部接口，变更时不保证兼容，也不保留兼容层。

RustNet 使用 [ratatui](https://github.com/ratatui-org/ratatui) 构建终端界面，使用 [libpcap](https://www.tcpdump.org/)/[Npcap](https://npcap.com/) 抓包。项目贡献者见 [CONTRIBUTORS.md](CONTRIBUTORS.md)。

感谢 [SignPath.io](https://signpath.io/) 和 [SignPath Foundation](https://signpath.org/projects/rustnet/) 为 RustNet 这样的开源项目免费提供 Windows 代码签名服务。

本项目采用 [Apache License 2.0](LICENSE) 许可证。
