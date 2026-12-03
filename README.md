# p2p-link (`p2p-link-bench`, v0.3.0)

面向 **Mac-to-Mac 超低延迟直连与全服务自动 P2P 化** 的 Rust 单二进制网络底座与传输基线套件。

在**不改动本机系统代理（Surge / Sparkle / Mihomo TUN）**、**不开启路由器端口映射**的前提下，自动通过 macOS 内核 `IP_BOUND_IF (25)` / `IPV6_BOUND_IF (125)` 绕开虚拟网卡，优先经 **IPv6 P2P 直连回调**打通连接，失败毫秒级切换为自建云中继与兜底隧道，服务所有机器间流量：

- **OpenSSH (`ProxyCommand`)**：`ssh` / `scp` / `rsync` / `ControlMaster` / Antigravity `darwin-bridge` 全自动走 P2P；
- **TCP 端口转发 (`forward`)**：本地常驻端口（如 VNC 屏幕共享 `127.0.0.1:15900 -> peer:5900`）直通远端；
- **SOCKS5 代理 (`socks5`)**：本地常驻 `127.0.0.1:10822`，任意支持 SOCKS5 的工具经 P2P 访问对端服务；
- **基线探测与脱敏报告 (`env` / `bench` / `report`)**：内置物理 NIC / STUN / RTT / 60fps 帧抖动指标与 RFC 5737 / RFC 3849 `--sanitize` 脱敏报告器。

---

## 编译与安装

需要 Rust 工具链（`edition = "2021"`，Rust 1.82+）：

```bash
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo build --release
install -m 755 target/release/p2p-link ~/.local/bin/p2p-link
```

---

## 三级选路架构（Tier 1 → Tier 2 → Tier 3）

1. **Tier 1 — IPv6 P2P 直连回调**：客户端通过 `IPV6_BOUND_IF` 在物理网卡绑监听随机端口，经云端信令向对端发送 `DIAL`；对端 Agent 经 `IPV6_BOUND_IF` 反向直连本机 `ipv6_secured`（天然适配对端 NPTv6 无状态前缀转换）。
2. **Tier 2 — 云端信令内联中继**：若任意一端无 IPv6 或被运营商阻断，Agent 在 2 秒内经原有加密隧道（如 TLS Trojan）发起 `RELAY_ACCEPT`，信令端将同一条会话升级为双向转发，无需额外放行端口。
3. **Tier 3 — 本地兜底路径**：极端网络下可配置 `--fallback-socks` 与 `--fallback-host` 自动回退。

更多网络约束与协议细节见 [docs/architecture.md](docs/architecture.md)。

---

## CLI 子命令速览

参考 `examples/link.*.example.json` 和 `config.example.json` 填写运行参数（`*.local.json` 已被 `.gitignore` 忽略）：

```bash
# 1) 中转服务器上运行信令 hub（建议 systemd 常驻，仅监听 127.0.0.1:9443）
p2p-link signal --config /etc/p2p-link/signal.json

# 2) 被控端运行常驻 Agent（受 allowed_ports 白名单保护）
p2p-link agent --config ~/.config/p2p-link/agent.json

# 3) ~/.ssh/config ProxyCommand 自动建连
p2p-link ssh-proxy --config ~/.config/p2p-link/client.json --peer my-remote-mac --port %p --fallback-socks 127.0.0.1:6153 --fallback-host %h

# 4) 常驻 TCP 端口转发（例如屏幕共享 5900）
p2p-link forward --config ~/.config/p2p-link/client.json --peer my-remote-mac --port 5900 --listen 127.0.0.1:15900

# 5) 常驻 SOCKS5 入口
p2p-link socks5 --config ~/.config/p2p-link/client.json --peer my-remote-mac --listen 127.0.0.1:10822

# 6) 网络基线探测 / 压测 / 脱敏报告渲染
p2p-link env --config my.local.json
p2p-link bench --config my.local.json --out-json results/latest-run.json --report-md results/report.md --sanitize
p2p-link report --input results/latest-run.json --output shared-report.md --sanitize
```

---

## 日常连接方式（SSH / SOCKS5 / macOS 屏幕共享）

部署常驻 `LaunchAgent` 后，本机所有连接均填写本地入口，底层自动优先走 **IPv6 P2P 直连**：

| 用途 | 填写地址 / 命令 | 说明与协议边界 |
| :--- | :--- | :--- |
| **SSH / SCP / Rsync** | `ssh <peer>` | 由 `~/.ssh/config` `ProxyCommand` 自动触发 `p2p-link ssh-proxy` |
| **macOS 屏幕共享（标准模式）** | `vnc://127.0.0.1:15900` 或 `open vnc://127.0.0.1:15900` | 由常驻 `forward` 转发至远端 TCP `5900`（支持标准 VNC，勿在旧卡片中直接编辑 `host:port`；**不支持高性能模式**，因高性能模式强制依赖 UDP `5900–5902` 与直通三层虚拟网卡） |
| **SOCKS5 代理访问** | `127.0.0.1:10822` | 经常驻 `socks5` 服务透明接入对端 `allowed_ports` 授权端口 |

---

## Agent Skill

仓库内置 Antigravity 规范技能：[`.agents/skills/p2p-link/SKILL.md`](.agents/skills/p2p-link/SKILL.md)（含排障参考 [`troubleshooting.md`](.agents/skills/p2p-link/references/troubleshooting.md)），可在任意本机全局安装供多工作区复用：

```bash
cp -R .agents/skills/p2p-link ~/.gemini/config/skills/
```

---

## 版本管理（Versioning）

本项目遵循 [Semantic Versioning](https://semver.org/)，统一通过 `Cargo.toml` 版本号、[CHANGELOG.md](CHANGELOG.md) 以及 Git Annotated Tags（`v0.1.0`、`v0.2.0`、`v0.3.0`、`v0.3.1`）追踪演进历史。
