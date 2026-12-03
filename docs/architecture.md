# Architecture: `p2p-link` Rust Engine (v0.3.x)

[返回项目主页 (README)](../README.md)

`p2p-link` 是基于 **Rust + Tokio + Rustls** 的单二进制低内存 P2P 连接与传输压测底座（无任何解释器或运行时依赖），完整固化经过实测验证的网络穿透策略与协议栈设计。

---

## 1. 核心网络约束与绕行策略

1. **物理网卡绑定绕开 TUN**：代理软件开启 TUN（`utun*`）会接管默认路由；本工程在 `src/platform.rs` 中将 macOS `libc::setsockopt`（`IP_BOUND_IF = 25`、`IPV6_BOUND_IF = 125`、`TCP_NOTSENT_LOWAT = 0x201`）集中封装在少量审计边界清晰的 `unsafe` 块中，直接将探测与直连 socket 绑定至活跃 `en*` 物理网卡。
2. **NPTv6 与反向回调握手**：当一端位于 NPTv6 网关后方导致主动入站不可达时，由具备入站能力的本机绑定物理网卡上的 `ipv6_secured` 随机端口并经信令通告给对端，由对端从物理网卡反向 `connect` 完成 TCP 三次握手。
3. **TLS 1.3 `NewSessionTicket` 异步安全性**：使用 `tokio-rustls` 处理 Trojan 信令隧道（`SignalStream`），会话票据由状态机在 `AsyncRead` 内部自动消费，结合 `tokio::select!` 同时监听 P2P 回调端口与信令回复，确保不发生虚假可读阻塞。
4. **安全边界**：
   - 信令与中继所有操作（`REGISTER` / `DIAL` / `RELAY_ACCEPT`）均经过 `subtle::ConstantTimeEq` 常量时间令牌校验；
   - 被控端 `PeerAgent` 严格校验 `allowed_ports` 白名单，禁止越权访问未授权本地端口。

---

## 2. 仓库模块结构

```text
p2p-link-bench/
├── Cargo.toml              # p2p-link crate (tokio, tokio-rustls, socket2, clap, subtle)
├── Cargo.lock
├── src/
│   ├── lib.rs              # #![deny(unsafe_op_in_unsafe_fn)] 与模块导出
│   ├── main.rs             # CLI 入口（signal / agent / ssh-proxy / forward / socks5 / env / bench / report）
│   ├── error.rs            # 统一错误枚举 LinkError
│   ├── config.rs           # Signal / Agent / Client / Bench 配置 Schema
│   ├── platform.rs         # macOS ifconfig 解析、IP_BOUND_IF / IPV6_BOUND_IF 与低延迟选项
│   ├── protocol.rs         # 逐字节安全读取 JSON 行协议、常量时间鉴权、CSPRNG session_id
│   ├── trojan.rs           # SignalStream 与基于 rustls ring 的 Trojan 拨号器
│   ├── signal.rs           # 异步信令与 4s 竞速中继服务（SignalServer）
│   ├── agent.rs            # 被控端自动重连、20s 心跳、端口白名单与双路桥接
│   ├── connector.rs        # Tier-1 P2P -> Tier-2 Relay -> Tier-3 SOCKS5/Direct 选路引擎
│   ├── proxy.rs            # SSH ProxyCommand / TCP Forward / SOCKS5 服务实现
│   └── bench.rs            # STUN 探针、RTT/60fps 帧指标计算与 --sanitize 报告生成
├── tests/
│   └── integration.rs      # 端到端闭环集成测试（P2P / Relay / Security / SOCKS5）
├── examples/               # 脱敏示例配置与报告模板
└── docs/
    └── architecture.md
```
