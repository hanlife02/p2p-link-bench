# p2p-link (`p2p-link-bench`)

> 绕开本机代理 TUN 的 **Rust 单二进制 IPv6 P2P 连接底座**：零配置切入物理网卡，把跨网机器之间的 SSH、文件同步、SOCKS5 与 macOS 屏幕共享全自动带进低延迟直连时代。

[架构与协议细节](docs/architecture.md) · [变更日志 (CHANGELOG)](CHANGELOG.md) · [Agent Skill](.agents/skills/p2p-link/SKILL.md) · [示例脱敏报告](examples/sample-report.md)

---

## 项目定位（Project Positioning）

### 1. 它是什么？
`p2p-link` 是一个面向**个人跨网设备（尤其是双端 Apple Silicon Mac）**的轻量级点对点网络底座与链路基线套件：
- 仅单个 **Rust 编译产物（`~2.8 MB` 二进制，常驻内存 `~1.5–4.2 MB` RSS）**，无任何解释器或第三方运行时依赖；
- 通过系统级物理网卡绑定（macOS `IP_BOUND_IF (25)` / `IPV6_BOUND_IF (125)`），在不修改本机 **Surge / Sparkle / Mihomo TUN 代理**、不开路由器端口映射的前提下，自动完成 **IPv6 P2P 直连回调**，直连不通时在同条会话内毫秒级平滑回落到自建云中继。

### 2. 核心解决的 4 个现实痛点
在典型的「双端家宽 / 移动宽带 + 本地开启代理 TUN」环境里，现成远程与组网工具经常集体失灵：
1. **双端对称 NAT4 无法穿透**：运营商级 CGNAT 导致传统 STUN UDP 打洞大面积失败，Tailscale / Parsec 被迫退化到海外 DERP 或限速中继；
2. **本地代理 TUN 与 Fake-IP 劫持**：开启增强模式 TUN 后，默认路由指向 `utun*`，直连探索与局域网回包被带进代理隧道；
3. **NPTv6 网关阻断正向入站**：部分宽带对内网 IPv6 做无状态前缀转换，单向正向直连易丢包超时，需通过受控端从物理网卡发起**反向回调握手**完成穿透；
4. **手动维护隧道繁琐**：无需每次手动开 `ssh -L` 端口转发，一次接入 `~/.ssh/config` 与本地常驻 `LaunchAgent`，此后所有终端与工具透明享受 P2P。

### 3. 边界与 Non-Goals（与其他工具的差异）

| 维度 | `p2p-link` (`v0.3.x`) | 通用 Mesh VPN（如 Tailscale） | 商业串流远控（如 Parsec） |
| :--- | :--- | :--- | :--- |
| **定位焦点** | 极简 TCP/SSH/SOCKS5/VNC 直连与基线压测底座 | 全网段三层虚拟组网与 ACL 管理 | 闭源桌面低延迟音视频编码串流 |
| **穿透核心** | 物理网卡绑定 + 反向 IPv6 回调（无视 TUN & NPTv6） | STUN UDP 打洞（双对称 NAT 退化为海外 DERP） | 商业 STUN/TURN 私有中继 |
| **系统代理共存** | **天然兼容**（`IP_BOUND_IF` / `IPV6_BOUND_IF` 直绕 `utun*`） | 易与本机 TUN 代理路由 / DNS 产生冲突 | 依赖系统路由，易误走代理 |
| **典型表现** | 实测 IPv6 直连 **66–130 Mbps**，常驻内存 **~2–4 MB** | 退化 DERP 后高延迟且带宽受限 | 重客户端，依赖账号与商业配额 |
| **Non-Goals（暂不做）** | 不替代全网 IP 组网；`v0.3.x` 纯 TCP 转发不承载 UDP（macOS 屏幕共享仅支持标准模式） | — | — |

---

## 三级选路与架构（Tier 1 → Tier 2 → Tier 3）

```text
  [本机 Mac Client]                                        [远端 Mac Agent]
  en* IPv6_BOUND_IF 监听随机端口                            en* IPv6_BOUND_IF 出站
         │                                                         ▲
         ├──(1) DIAL(callback_ip:port, sid)                        │
         ▼     via TLS Trojan / Direct                             │
  [云端信令 Hub: 127.0.0.1:9443] ──(2) INCOMING(sid, cb)──────────┘
         │                                                         │
         │   (Tier 1 成功) ◄══════(3) 反向 IPv6 P2P 直连回调═══════╣
         │                                                         │
         └───(Tier 1 超时，4s 内自动升级)◄──(3') RELAY_ACCEPT──────┘
             同一连接内切换为 Tier 2 云中继双向转发
             极端不可达时交由 Tier 3 (--fallback-socks/--fallback-host) 兜底
```

- **Tier 1 — IPv6 P2P 直连回调**：客户端优先探测物理网卡上的 `autoconf secured` IPv6 并随机开端口监听；对端收到 `INCOMING` 后立即从物理网卡反向 `connect` 并完成 `P2P_HELLO` 校验，流量完全不经过云中转。
- **Tier 2 — 云端信令内联中继**：若任意一端无 IPv6 或回调被阻断，对端 2 秒内向信令 Hub 发送 `RELAY_ACCEPT`，直接复用现有信令连接升级为加密中继通道，云主机**无需额外开放防火墙端口**。
- **Tier 3 — 本地兜底路径**：当云信令也不可用时，按需自动切换到 `--fallback-socks` 与 `--fallback-host`。

更多底层细节见 [docs/architecture.md](docs/architecture.md)。

---

## 核心特性与安全边界

- **零代理侵入**：自动过滤 loopback 地址，仅对公网目标绑定活跃物理 `en*` 网卡（绕开所有 `utun*`）。
- **TLS 1.3 原生异步兼容**：基于 `tokio` + `tokio-rustls`（`ring`）与持久化换行状态机，妥善消费 Go/Trojan 服务端下发的 TLS 1.3 `NewSessionTicket`，绝不阻塞直连回调竞争。
- **安全与权限最小化**：
  - 信令 `REGISTER` / `DIAL` / `RELAY_ACCEPT` 全程经过 `subtle::ConstantTimeEq` 常量时间鉴权；
  - 被控端 `PeerAgent` 严格拦截非 `allowed_ports`（默认仅 `[22, 5900]`）的端口转发请求；
  - 压测报告内置 `--sanitize` 脱敏器，将真实 IP 与主机名映射为 RFC 5737 / RFC 3849 示例地址。

---

## 快速开始与三端部署

### 1. 编译安装（Rust 1.82+，`edition = "2021"`）

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
install -m 755 target/release/p2p-link ~/.local/bin/p2p-link
```

### 2. 三端极简部署

参考 [examples/](examples/) 中的脱敏模板配置（`*.local.json` 已列入 `.gitignore`）：

| 节点 | 服务形态与部署要点 | 配置示例 |
| :--- | :--- | :--- |
| **云端信令机**（Linux VPS） | `p2p-link signal` 常驻 `systemd`（仅监听 `127.0.0.1:9443`，小内存机器编译建议加 `CARGO_BUILD_JOBS=1`） | [link.signal.example.json](examples/link.signal.example.json) |
| **被控端 Mac**（`arm64`） | `p2p-link agent` 常驻 `LaunchAgent`，受 `allowed_ports` 保护并维持 20s 心跳 | [link.agent.example.json](examples/link.agent.example.json) |
| **控制端 Mac**（`arm64`） | `~/.ssh/config` 挂载 `ssh-proxy`，可选加载常驻 `socks5`（`10822`）与 `forward`（`15900`）LaunchAgent | [link.client.example.json](examples/link.client.example.json) |

`~/.ssh/config` 自动 P2P 配置示例：

```sshconfig
Host my-remote-mac
    HostName 198.51.100.10
    User myuser
    ProxyCommand ~/.local/bin/p2p-link ssh-proxy --config ~/.config/p2p-link/client.json --peer my-remote-mac --port %p --fallback-socks 127.0.0.1:6153 --fallback-host %h
```

---

## 日常连接方式与压测工具

### 1. 日常服务使用（全自动优先走 IPv6 P2P）

| 用途 | 填写地址 / 命令 | 注意事项与协议边界 |
| :--- | :--- | :--- |
| **SSH / SCP / Rsync / IDE 桥接** | `ssh my-remote-mac` | 自动依次探测 Tier 1 → Tier 2 → Tier 3；支持 `ControlMaster` 复用 |
| **macOS 屏幕共享（标准模式）** | `open vnc://127.0.0.1:15900` | 启动前先开启常驻 `p2p-link forward --port 5900 --listen 127.0.0.1:15900`。请使用 `vnc://` URI 并选择**标准模式**（避免在旧卡片里手写 `:15900` 触发系统 `%3A` 解析报错，详见[排障手册](.agents/skills/p2p-link/references/troubleshooting.md)）；**当前纯 TCP 转发不支持高性能模式** |
| **SOCKS5 透明入口** | `127.0.0.1:10822` | 经 `p2p-link socks5` 接入对端 `allowed_ports` 授权端口 |

### 2. 环境基线探测与脱敏报告

```bash
# 探测本机物理 NIC、STUN NAT 行为、IPv6 可用性与中转可达性
p2p-link env --config my.local.json

# 执行端到端探针压测并输出脱敏报告
p2p-link bench --config my.local.json --out-json results/latest-run.json --report-md results/report.md --sanitize

# 将已有原始 JSON 渲染为可公开分享的脱敏 Markdown 报告
p2p-link report --input results/latest-run.json --output shared-report.md --sanitize
```

---

## 演进路线图（Roadmap）

- **`v0.1.0`（已完成）**：零外部运行时影响的链路基线探测、8 方案横向压测与 60fps 帧卡顿报告引擎。
- **`v0.2.0`（已完成）**：云端极简信令 Hub + 反向 IPv6 回调 SSH `ProxyCommand` 落地验证。
- **`v0.3.x`（当前版本）**：纯 Rust 单二进制重构（`tokio` / `rustls` / `socket2`）、扩展常驻 `socks5` 与 `forward`、规范化 SemVer 与内置 Agent Skill。
- **`v0.4.0`（规划中）**：基于 `IPV6_BOUND_IF` 的三层 `utun` / UDP 隧道透传，为双端 Mac 分配虚拟私网段以解锁 **macOS Screen Sharing 高性能模式**（TCP 5900 + UDP `5900–5902`）及任意 UDP 应用。

---

## Agent Skill 与版本管理

- **Antigravity Skill**：[`.agents/skills/p2p-link/SKILL.md`](.agents/skills/p2p-link/SKILL.md)（含 [troubleshooting.md](.agents/skills/p2p-link/references/troubleshooting.md)）。安装到本机全局供所有工作区调用：
  ```bash
  cp -R .agents/skills/p2p-link ~/.gemini/config/skills/
  ```
- **版本管理**：遵循 [Semantic Versioning](https://semver.org/)，版本记录见 [CHANGELOG.md](CHANGELOG.md) 与 Git Tags（`v0.1.0`、`v0.2.0`、`v0.3.0`、`v0.3.1`）。
