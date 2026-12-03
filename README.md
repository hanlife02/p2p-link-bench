# p2p-link-bench

面向 **Mac-to-Mac 超低延迟 P2P 远程桌面** 的网络链路基线探测、传输方案压测与自动化评估套件（**纯 Python 3.9+ 标准库，零第三方依赖**）。

本项目同时承担两个角色：
1. **可泛化复用的传输基准工具（当前已完备）**：在不改动本机 Surge / Sparkle / Clash 等 TUN 系统代理、不修改路由器防火墙的前提下，自动绑定物理网卡（`IP_BOUND_IF` / `IPV6_BOUND_IF`），横向实测 8 种直连与中转方案在真实交互延迟、抖动和 **60fps H.265 模拟视频流** 下的表现，一键生成 JSON 数据与 Markdown 报告。
2. **Mac P2P 远控工程底座（Phase 2–4 规划见 [docs/architecture.md](docs/architecture.md)）**：基于实测筛选出的最优传输策略（`IPv6 P2P TCP + 应用层在途帧窗口丢旧帧背压` + `BBR 中继兜底`），后续直接在同一仓库内演进原生采集、硬编硬解与输入控制模块。

---

## 核心特性

- **零依赖 & 跨版本兼容**：仅使用 Python 3.9+ 标准库，远端 Mac 无需预先安装任何包（通过 SSH stdin 临时拉起自销毁探测 worker，设置 `signal.alarm(90)`，无残留进程）。
- **天然穿透 TUN 代理**：自动探测活跃物理 `en*` 网卡，使用 macOS `IP_BOUND_IF (25)` / `IPV6_BOUND_IF (125)` 绕过 `utun*` 虚拟网卡，直连物理 DNS（避免 Fake-IP 干扰）。
- **贴近真实远控的 60fps H.265 模拟负载**：
  - 按每 60 帧 1 个 3× 大小关键帧 + 59 个 P 帧的 CADENCE 注入 180 帧；
  - 基于接收端**相对帧到达间隔**统计卡顿率（`>33.3 ms`）与冻结次数（`>50 ms`），完全免疫双端系统时钟偏差；
  - 逐帧回传 12B/14B 轻量化 ACK 计算真实帧级 RTT，并对比“标准 TCP”与“应用层丢弃过期 P 帧防膨胀”的差异。
- **隐私安全与脱敏支持**：中转密钥仅支持环境变量或本地命令内存读取，绝不写入日志或报告；支持 `--sanitize` 一键将报告中的公私网 IP 脱敏为 RFC 5737 / RFC 3849 示例地址便于公开分享。

---

## 支持的 8 种传输方案

| Scheme ID | 说明 | 核心机制 |
| :--- | :--- | :--- |
| `ipv6-p2p-tcp` | IPv6 P2P 直连 TCP（标准低延迟） | 物理网卡绑定 + `TCP_NODELAY` + `TCP_NOTSENT_LOWAT` |
| `ipv6-p2p-tcp-drop` | IPv6 P2P 直连 TCP（防膨胀丢旧帧模式） | 保持高吞吐 BDP，在途未确认帧 >5 帧时主动丢弃旧 P 帧 |
| `ipv6-p2p-udp` | IPv6 P2P 直连 UDP | 物理网卡绑定 + 固定 secured 源地址 + 1140B 分片重组 |
| `ipv4-p2p-udp` | IPv4 P2P 直连 UDP（STUN 打洞） | 双端 STUN 判别 NAT 类型 + 同步 ±4 端口预测并发打洞 |
| `tailscale-tcp` | Tailscale 虚拟组网（TCP） | 走 `100.x` 网段并实测记录 Direct / DERP 中继模式 |
| `tailscale-udp` | Tailscale 虚拟组网（UDP） | 走 `100.x` 网段并实测记录 Direct / DERP 中继模式 |
| `relay-trojan-tcp` | 自建云中转（BBR Trojan TCP） | Trojan over TLS 承载 UDP 转发，对比不同码率下的限速悬崖 |
| `relay-hy2-udp` | 自建云中转（Hysteria2 UDP） | 临时沙箱拉起本地 `mihomo` 测试 QUIC/Hysteria2 中转 |

---

## 快速开始

### 前置要求

- **控制端（本机）**：macOS，Python 3.9+（仅运行 `relay-hy2-udp` 时需要本地安装 `mihomo`）。
- **远端 Mac**：已配置免密 SSH（`ssh <peer_ssh>`），Python 3.9+。
- **云端中转机（可选）**：如需测试 `relay-trojan-tcp` / `relay-hy2-udp`，准备对应节点信息并将密钥放入环境变量（不配置中转参数时会自动安全跳过中转测试）。

### 运行方式

直接运行脚本（或执行 `pip install -e .` 后使用 `p2p-bench` 命令）：

```bash
# 1. 仅探测双端网卡、NAT 类型、IPv6 与 Tailscale 基线
python3 bench.py env --peer my-remote-mac

# 2. 运行全部 P2P 方案（不启用中转节点时自动跳过中转）
python3 bench.py run --peer my-remote-mac

# 3. 使用配置文件 + 环境变量运行全量 8 项压测
cp config.example.json my.local.json   # *.local.json 已被 .gitignore 忽略
export P2P_BENCH_RELAY_PASSWORD="your-relay-password"
python3 bench.py run --config my.local.json

# 4. 仅重测指定方案（例如切换网络热点后重测直连）
python3 bench.py run --peer my-remote-mac --schemes ipv6-p2p-tcp,ipv6-p2p-tcp-drop,ipv6-p2p-udp,ipv4-p2p-udp

# 5. 从已有 JSON 结果重新生成脱敏后的 Markdown 报告（用于公开发布）
python3 bench.py report --input results/latest-run.json --output shared-report.md --sanitize
```

查看示例输出格式可参考 [examples/sample-report.md](examples/sample-report.md)。

---

## 开发与测试

```bash
# 运行全部离线单元测试（含基于 localhost TCP/UDP 的端到端流控与边界回归测试）
python3 -m unittest discover -s tests -v
```

---

## License

[MIT License](LICENSE)
