[English](OPENSNITCH.md) | [日本語](OPENSNITCH.ja.md)

# 用 OpenSnitch 审核 RustNet 观测结果

仅适用于开发版。RustNet 被动观测，独立的 Apache-2.0 辅助程序离线分析本地记录。用户审核、导入并启用规则后，由 OpenSnitch 执行。辅助程序无需 root 或 Linux 权能，不抓包、不连接守护进程、不联网、不收集遥测，也不改变 RustNet 的沙箱或权限降级。常规安装不包含它。接口稳定后可考虑独立的 Cargo 包或发布附件，目前禁止发布。

## 采集与审核

在 Linux 上将两个程序加入 `PATH`，然后在仅自己可访问的目录中运行以下命令。记录可能包含敏感信息，请使用新文件。

```sh
rustnet --headless --headless-details full --duration 60 > capture.jsonl
rustnet-opensnitch capture.jsonl -o ./review
```

默认的 JSONL 格式可以直接使用。长时间采集时建议给 RustNet 加上 `--output jsonl-delta`。加上 `--no-resolve-dns` 可关闭反向 DNS 查询。采集前可运行 `umask 077`，限制新文件仅供本人访问。

在终端中逐项审核。按回车或 `s` 跳过，按 `d` 拒绝，按 `a` 允许。仅供查看的条目不会提示选择。按 `q` 或发送 EOF 会取消整批选择。全部跳过时不写入任何文件。选中的规则将一起以**禁用状态**暂存，供手动导入。

只查看报告时省略 `-o`。使用 `-` 可在采集结束后审核标准输入中的记录。

```sh
rustnet --headless --headless-details full --duration 30 | rustnet-opensnitch -
rustnet-opensnitch capture.jsonl --security-findings --json
```

首次运行前执行 `cargo build --locked --release -p rustnet-monitor -p rustnet-opensnitch`，使用 `target/release/` 下的程序。仅 RustNet 需要[正常的抓包权限](../INSTALL.zh-CN.md)。以普通用户运行辅助程序。

报告涵盖出站 TCP 和 UDP。DNS 查询或解密的 QUIC 客户端 Initial 可以确定 UDP 方向。每个 ID 对应可执行路径、IP、端口和协议。相同条件下至少要有一次观测能确认通信由本机发起，否则检测结果仅供查看。过滤前会合并相同条件的所有检测结果和限制。只要有一项限制，整个条目就仅供查看。观测到流量并不表示可信。

- 支持版本 1 的单行 JSON 和 JSONL 快照。版本 2 的增量记录需要完整基线和连续的序列。更新时保留之前的检测 ID，移除的连接按条件汇总，完整快照重置活动集合。丢包、采集失败和跳过的快照会触发警告。增量链断裂、计数不符、未知版本、单条超过 16 MiB 或同时活动的连接或不同的条件组合超过 10,000 个时停止处理。请从完整快照处分割文件。
- 完整模式新增每条连接的 `security.findings` 检测代码和可选的 `security.tls`、`security.ssh`。旧版和基本记录缺少此证据。程序不按 PID 关联数量有限的摘要样本，也不解析界面文本。未发现问题不代表安全。
- 区分服务器选择的 TLS 版本和组、客户端提议与不完整握手。根据双方的 KEXINIT 推断 SSH 协商结果。现代经典算法与后量子算法都可能安全。排查双方的弱算法、旧 QUIC 草案、降级信号和 TLS 防护缺失。可能受 Terrapin（CVE-2023-48795）影响时更新 SSH 双方。对明文登录和数据库强制加密，轮换已暴露的凭据。

## 在 Linux 上暂存所选规则

在脚本中，请用同一份记录的审核报告中的 ID 替换示例值。`--deny` 和 `--allow` 可混合并重复使用。ID 可缩写为报告中唯一的 6 至 16 位十六进制前缀。前缀不唯一、未知 ID、仅供查看的条目、重复选择或对同一条目指定相反动作都会取消整批导出。暂存必须使用记录文件。使用 `--json` 或标准输入和标准输出中任一不是终端时，必须显式指定选择。

```sh
rustnet-opensnitch capture.jsonl --deny a1b2c3 --allow f9e8d7 -o ./review
```

请独立核实记录来源。仅在需要阻断全部匹配连接时选择拒绝，明确核实需求后才选择允许。`manifest.json` 的每个选中条目都包含自己的 `action` 和规则文件名。

导出要求记录中有精确归属（`exact-tuple`、`procfs-exact` 或 `startup-snapshot`）、可执行文件绝对路径和单播目标。`--include-historic` 或 `--output json` 中的历史连接同样适用。进程可以已退出。辅助程序不在审核主机查询 PID 或文件。归属不明、路径可疑或已删除、检测到容器或 Kubernetes 的连接仅供查看。

**记录未经身份认证。** `kubernetes` 或 `container` 为 null 不能证明程序直接运行在主机上。默认构建不包含 Kubernetes 检测功能。管理员手动导入前应独立核实来源主机、命名空间、可执行文件和当前目标，无法确认时请勿导入。

在可信父目录下选择新目录或空目录，避开所有生效规则目录。程序解析父路径中的符号链接，拒绝路径穿越、目标本身为符号链接、默认 `/etc/opensnitchd/rules` 目录树及可识别的 inode 别名。父目录须由当前用户或 root 所有，允许组写入，所有人可写时须设置粘滞位。自定义路径或访问限制可能影响别名检测。通过重命名整体发布，目录权限 0700，文件权限 0600。检查 `manifest.json` 中的动作、条件、归属、时间、证据、修复建议和文件名。只有 `rules/*.json` 是规则。名称包含动作、安全处理后的程序文件名、端口和条件哈希。妥善保管或清理记录、输出和导出文件。原始记录可能含敏感数据，导出不复制应用载荷、凭据、SNI 或界面详情。

## 决策、导入与回滚

**规则影响全部匹配连接，包括今后的安全会话。** OpenSnitch 无法限制 TLS 密码套件、SSH 密钥交换或 PQC。共享解释器可能服务多个脚本和用户，同一 CDN 地址可能承载无关网站，IP 也会变化。SNI 可能加密或与缓存 DNS 不同，程序不转换为主机名或通配符。

每条规则默认禁用且无优先权，按 AND 组合区分大小写的精确条件 `process.path`、`dest.ip`、`dest.port` 和 `protocol`（tcp/udp 或 tcp6/udp6）。[OpenSnitch 1.8.0](https://github.com/evilsocket/opensnitch/blob/v1.8.0/daemon/rule/loader.go) 按名称字母顺序检查启用的规则。普通 allow 暂时生效，首个匹配的优先规则、deny 或 reject 终止搜索。未匹配流量取决于界面和默认动作。添加允许规则不会开启默认拒绝，默认拒绝时单条拒绝规则也不会放行其他目标。

先备份现有规则并检查名称冲突。OpenSnitch 1.8.0 主菜单中的 **Import rules** 会把所选目录下的所有文件当作规则读取，并将规则导入所有已连接节点。仅连接目标节点，逐一审核文件后选择 `./review/rules/`。请将 `manifest.json` 留在该目录之外。手动放置文件时请遵循 [OpenSnitch 规则指南](https://github.com/evilsocket/opensnitch/wiki/Rules)。

在 **Rules** 中确认每条规则均已禁用，并核对四项条件。如果启动后看不到规则，请先等待守护进程加载完毕并重新连接 GUI，再考虑重新导入。右键点击审核过的规则，选择 **Enable**，测试匹配与无关流量。回滚时仅禁用或删除已导入的名称，按需恢复备份。清除暂存目录不会撤销导入。

## 验证

在 Debian 13 arm64 上测试了 [v1.8.0](https://github.com/evilsocket/opensnitch/tree/v1.8.0)。运行 `cargo test --locked -p rustnet-opensnitch`。运行 `cargo test --locked -p rustnet-monitor opensnitch_reviews` 验证两种编码器的实际输出。准备好上游构建环境和 Go 绑定后，将 `RUSTNET_OPENSNITCH` 设为辅助程序绝对路径，从上游 `daemon` 目录运行 `go test -count=1 /absolute/path/to/scripts/opensnitch/upstream_test.go`，在内存中验证禁用状态、IPv4 TCP、IPv6 UDP、反例和优先级。

在隔离虚拟链路上，RustNet 采集了 IPv4 和 IPv6 的 TCP、UDP 流量。客户端退出后，普通用户暂存了规则。OpenSnitch GUI 导入了 IPv6 TCP（8080）、IPv4 和 IPv6 UDP（53）的三条规则，均保持禁用且四项条件完整。在 GUI 中启用并重启守护进程后，只有这三个目标被阻断。更换可执行文件、IP、端口或协议后均可通信。IPv4 TCP 另外使用手动启用的规则副本验证。测试使用单节点、nftables 和 `proc` 进程监视器。

另在两台隔离的虚拟机上为 RustNet 和 OpenSnitch 启用了 eBPF。RustNet 在每台虚拟机上都准确识别了 IPv4 和 IPv6 的 TCP（8080）和 UDP（53）流量对应的可执行文件。在 GUI 中导入一次，两个节点各自保存了四条禁用的规则。在一个节点上启用规则后，另一节点上的同名规则仍保持禁用。重启守护进程后，每个节点均通过了 39 项测试。禁用规则时，13 次通信全部成功。启用规则时，只有四个目标被阻断，其余九次通信和更换可执行文件后的 13 次通信均成功。OpenSnitch 日志显示所有测试都使用了 eBPF 查询，未回退到 `/proc`。尚未验证其他版本。
