# Architecture & Roadmap: Mac-to-Mac P2P Remote Desktop

`p2p-link-bench` 是一个面向 **Mac-to-Mac 低延迟 P2P 远程桌面** 的一体化工程底座：

- **Phase 1（当前实现 `v0.1.0`）**：零第三方依赖的跨机链路探针、60fps H.265 负载模拟器与自动化对比报告引擎（`bench/`）。
- **Phase 2–4（演进路线）**：基于 Phase 1 验证出的物理网络规律，逐步叠加轻量化信令、macOS 原生媒体采集/硬编硬解（`ScreenCaptureKit` + `VideoToolbox` + `Metal` + `CGEventPost`）与物理网卡直连传输引擎。

---

## 1. 现实网络约束与关键工程发现

在典型的双端家宽 / 移动宽带 + 本地运行 TUN 模式系统代理（如 Surge Enhanced Mode / Sparkle TUN）环境中，直接套用现成 P2P 软件往往会遇到以下 4 个系统性障碍：

### 1.1 双端对称 NAT4 导致常规 IPv4 打洞失败
当本机与远端均位于运营商级 NAT（CGNAT）或对称型光猫/路由器后方时，对不同目标发起 UDP 会分配不同外网端口，传统 STUN 穿透成功率极低，往往不得不回落到云中继。

### 1.2 代理 TUN 劫持系统默认路由与 DNS（Fake-IP）
开启 Surge / Mihomo / Sparkle TUN 模式后，默认网关指向 `utun*`，普通 socket 流量与 DNS 解析可能被劫持进 `198.18.0.0/16` Fake-IP 或海外代理节点。

**解耦策略**：
- 对测量与 P2P 传输 socket 显式调用 macOS 内核选项 **`IP_BOUND_IF (25)` / `IPV6_BOUND_IF (125)`**，直接绑定活跃物理网卡（如 `en0` / `en1`），在不改动任何系统代理配置的前提下完全绕开 TUN。
- STUN 域名解析绕过系统 DNS，直接经物理网卡向真实解析器（如 `223.5.5.5`）发送标准 DNS UDP 请求，避免命中 Fake-IP。

### 1.3 IPv6 NPTv6 无状态前缀转换与源地址固定
部分宽带网络对内网设备分配的 IPv6 地址（如 `2001:db8:b::1234`）在出口网关处经过了 **NPTv6（无状态 1:1 前缀转换）**，对端看到的实际公网前缀为 `2001:db8:c::1234`（接口后缀与端口不变）。

**解耦策略**：
- 由穿透发起方或信令通道先发包，让接收方从 `recvfrom()` / `accept()` 捕获对端真实可达的翻译后地址与端口；
- macOS 默认开启 IPv6 隐私临时地址（`autoconf temporary`），若接收端仅绑定通配 `::`，回包可能选用不同的临时源地址从而无法命中对端状态防火墙。因此接收端 socket 必须显式 `bind((ipv6_secured, port))`。

### 1.4 跨运营商链路下的 UDP QoS 突发与 TCP 表现反转
在部分跨网宽带路径上，高频 UDP 小包容易遭到 QoS 整形与突发延迟飙升；而开启 `TCP_NODELAY` 并配合应用层帧窗口背压的 TCP 连接反而能跑出更高的吞吐上限、更低的 `p95` 延迟与更稳定的帧到达间隔。

---

## 2. 推荐传输选路优先级（Transport Ladder）

未来的远程桌面传输层应按以下优先级自动探测、竞速并支持热切换：

```text
[控制与信令面]  轻量 WebSocket / HTTPS 信令（公钥鉴权、交换 LAN / IPv6 / STUN IPv4 候选址）
                     │
                     ▼  按优先级并发探测 & 故障回落
  1. 同局域网直连（mDNS / 内网 IP，IP_BOUND_IF）            → < 5 ms，百兆原画
  2. IPv6 P2P TCP（IPV6_BOUND_IF + NODELAY + 应用层丢旧帧）  → ~45-55 ms，100+ Mbps 原画首选
  3. IPv6 P2P UDP（单通道 / FEC / QUIC Datagram 竞速备选）   → ~50-140 ms，30-40 Mbps
  4. IPv4 P2P UDP（STUN + ±端口预测打洞，全锥形网络可通）     → 双对称 NAT4 自动跳过
  5. 自建 BBR 中继（Trojan TCP / 自动将 Host 码率压至 ≤ 3 Mbps）→ ~55-80 ms，稳定保底
```

> **反膨胀（Anti-Bufferbloat）设计要点**：  
> 当选择方案 2（IPv6 P2P TCP）进行实时画面传输时，不应盲目缩小操作系统 `SO_SNDBUF`（过小会低于 45–50 ms 链路的带宽时延积 BDP，拖垮吞吐），而应在应用层维护**在途未确认帧窗口（例如 `sent_frames - acked_frames > 5`）**：一旦出现短暂波动导致在途帧积压，立即主动丢弃尚未发出的过期 P 帧（始终保留关键 I 帧），从而同时保住高吞吐与低延迟。

---

## 3. 仓库模块化演进规划

```text
p2p-link-bench/
├── bench/                  # Phase 1（已实现）：跨机链路探测、压测与报告引擎
│   ├── cli.py              # CLI 子命令 (run / env / report)
│   ├── config.py           # JSON 配置 + 环境变量 + CLI 参数合并
│   ├── net.py              # 物理网卡发现、NIC 绑定、STUN、Tailscale 状态解析
│   ├── metrics.py          # RTT 分位数、60fps 视频帧交付与卡顿统计、综合评级
│   ├── proto.py            # TCP(含防膨胀丢旧帧) / UDP 分片传输压测协议
│   ├── report.py           # Markdown 报告渲染与隐私脱敏器 (--sanitize)
│   └── schemes/            # 8 种传输方案独立 Runner
├── tests/                  # Phase 1 离线单元测试与回环压测回归测试
├── docs/                   # Phase 2–4 架构与协议设计文档
├── daemon/                 # (Roadmap) Mac Host 采集与编码服务端 (Swift + SCK + VT)
├── client/                 # (Roadmap) Mac Client 渲染与输入端 (Swift + Metal + CGEvent)
└── relay/                  # (Roadmap) 轻量信令与中继部署清单
```
