# Changelog

All notable changes to `p2p-link-bench` (`p2p-link`) are documented in this file following [Semantic Versioning](https://semver.org/).

## [v0.3.1] - 2026-12-03

### Added
- **Agent Skill**：新增工作区技能 [.agents/skills/p2p-link/SKILL.md](.agents/skills/p2p-link/SKILL.md) 与排障参考手册 [.agents/skills/p2p-link/references/troubleshooting.md](.agents/skills/p2p-link/references/troubleshooting.md)，沉淀三端部署、诊断命令、macOS Screen Sharing `%3A`/高性能模式约束与隐私合规规范。

## [v0.3.0] - 2026-12-03

### Changed / Refactored
- **Rust 重构**：将核心传输、信令服务、Agent、SOCKS5/TCP/SSH 代理及基准压测报告引擎全部重写为 Rust 单二进制 (`p2p-link`)，移除仓库内全部早期脚本实现并清理三端旧运行时环境。
- **异步 TLS 1.3 安全信令**：基于 `tokio` + `tokio-rustls`（`ring`）与 `subtle::ConstantTimeEq` 重写信令与中继转发，原生消费 TLS 1.3 `NewSessionTicket` 并保留 4 秒 P2P 回调 / 中继竞速。
- **macOS 物理网卡隔离**：将 `IP_BOUND_IF (25)`、`IPV6_BOUND_IF (125)`、`TCP_NOTSENT_LOWAT` 与 `if_nametoindex` 集中封装在 `src/platform.rs` 审计边界内，零修改绕开 Surge / Sparkle 等 TUN 虚拟网卡。
- **全服务扩展**：新增原生 `socks5` 与 `forward` 常驻子命令，支持 SSH、SOCKS5 与标准 VNC 屏幕共享自动走 IPv6 P2P 优先选路。

### Verified
- `cargo fmt --all -- --check`、`cargo clippy --all-targets -- -D warnings` 与 `cargo test --all-targets`（9 项单元测试 + 4 项端到端集成测试）全数通过。
- 云端中转机、`mini` 与本机三端实测常驻 RSS 内存控制在 ~1.5–4.2 MB，SSH 直连吞吐达 66+ Mbps。

## [v0.2.0] - 2026-12-03

### Added
- 新增自动 IPv6 P2P SSH `ProxyCommand`、轻量级云端信令 Hub 与被控端白名单 Agent 原型。
- 实现 Tier-1 IPv6 反向回调 → Tier-2 中继接管 → Tier-3 兜底的三级选路。

## [v0.1.0] - 2026-12-03

### Added
- 初始化跨机链路基线探测、8 种直连/中转方案压测、60fps H.265 负载模拟与 RFC 5737 / RFC 3849 隐私脱敏报告引擎。
