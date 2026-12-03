---
name: p2p-link
description: >-
  Use this skill when building, configuring, deploying, verifying, diagnosing,
  or troubleshooting the p2p-link Rust IPv6 P2P connector (signal, agent,
  ssh-proxy, forward, socks5, env, bench, report), automatic SSH ProxyCommand,
  macOS Screen Sharing over P2P, SOCKS5 port forwarding, and sanitized reports.
---

# p2p-link

Single-binary Rust (`p2p-link`) operational workflow for IPv6 P2P-first Mac-to-Mac connections, automatic relay fallback, SSH/SOCKS5/VNC forwarding, and sanitized transport benchmarks while keeping TUN system proxies untouched.

## Privacy & Safety

- **Never print or commit secrets**: keep `auth_token`, `trojan_password`, and runtime configs (`/etc/p2p-link/signal.json`, `~/.config/p2p-link/agent.json`, `~/.config/p2p-link/client.json`) local (`0600`) and excluded from VCS.
- **Do not touch user TUN proxies**: leave Surge, Sparkle, Mihomo, and unrelated relay daemons unmodified; `p2p-link` bypasses `utun*` automatically via `IP_BOUND_IF` / `IPV6_BOUND_IF`.
- **Sanitize shared outputs**: always pass `--sanitize` when rendering reports for sharing (`p2p-link report --input <run.json> --sanitize`).
- **Keep `allowed_ports` minimal** on the peer agent (default `[22, 5900]`).

## Prerequisites & Binary Resolution

1. Check installed binary:

```bash
~/.local/bin/p2p-link --version
```

2. Or build and verify locally from repository root:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
install -m 755 target/release/p2p-link ~/.local/bin/p2p-link
```

## Shortest Working Workflows

### 1. Diagnose live Tier-1 -> Tier-2 -> Tier-3 health

```bash
# Tier-1 Direct IPv6 P2P check (look for "connected via direct-ipv6-p2p")
P2P_LINK_VERBOSE=1 ssh -o BatchMode=yes -o ControlMaster=no <peer> 'echo P2P_OK && hostname'

# Tier-2 Relay fallback check (look for "connected via relay-tcp")
P2P_LINK_VERBOSE=1 P2P_LINK_NO_IPV6=1 ssh -o BatchMode=yes -o ControlMaster=no <peer> 'echo RELAY_OK'

# Verify local persistent daemons (SOCKS5 10822 & VNC 15900)
lsof -nP -iTCP:10822,15900 -sTCP:LISTEN
```

Inspect daemon logs if any tier fails:
- Signaling hub (Linux VPS): `sudo systemctl is-active p2p-link-signal.service && sudo journalctl -u p2p-link-signal.service -n 20 --no-pager`
- Peer agent (remote Mac): `tail -n 20 ~/Library/Logs/p2p-link-agent.log`
- Local forwards: `tail -n 20 ~/Library/Logs/p2p-link-socks5.log ~/Library/Logs/p2p-link-vnc.log`

### 2. Deploy or upgrade across the 3 hosts

1. **Signaling hub (low-RAM Linux VPS)**:
   - Pack `Cargo.toml`, `Cargo.lock`, `src/` to `/tmp/p2p-link-build`.
   - Build single-threaded to prevent OOM: `CARGO_BUILD_JOBS=1 $HOME/.cargo/bin/cargo build --release --bin p2p-link`.
   - Install to `/usr/local/bin/p2p-link`, restart `p2p-link-signal.service`, verify `127.0.0.1:9443` listener, remove `/tmp/p2p-link-build`.
2. **Peer Mac (`arm64`)**:
   - Copy local `target/release/p2p-link` over `scp` to `~/.local/bin/p2p-link`.
   - Reload `~/Library/LaunchAgents/com.p2p-link.agent.plist` asynchronously so an active P2P SSH session does not cut itself off mid-command:
     ```bash
     nohup sh -c 'sleep 1; launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.p2p-link.agent.plist 2>/dev/null || true; launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.p2p-link.agent.plist' >/dev/null 2>&1 &
     ```
   - Confirm `registered peer=<peer>` in signaling logs after 3 seconds.
3. **Client Mac (`arm64`)**:
   - Wire `~/.ssh/config` `Host <peer>` `ProxyCommand` to `~/.local/bin/p2p-link ssh-proxy --config ~/.config/p2p-link/client.json --peer <peer> --port %p --fallback-socks <socks> --fallback-host %h`.
   - Run persistent LaunchAgents for `socks5` (`127.0.0.1:10822`) and `forward` (`127.0.0.1:15900 -> <peer>:5900`).

### 3. Everyday connection endpoints

| Target Service | Endpoint / Command | Notes |
| :--- | :--- | :--- |
| **SSH / SCP / Rsync** | `ssh <peer>` | Automatic Tier-1 -> Tier-2 -> Tier-3 via `~/.ssh/config` |
| **macOS Screen Sharing (Standard)** | `open vnc://127.0.0.1:15900` | Always select **Standard** mode; avoid editing saved cards with `host:port` (use `vnc://` URI) |
| **SOCKS5 Proxy** | `127.0.0.1:10822` | Bridges allowed ports on `<peer>` |

### 4. Probe environment & render sanitized reports

```bash
p2p-link env --config my.local.json
p2p-link bench --config my.local.json --out-json results/latest-run.json --report-md results/report.md --sanitize
p2p-link report --input results/latest-run.json --output shared-report.md --sanitize
```

## Deep Troubleshooting

Read [references/troubleshooting.md](./references/troubleshooting.md) when diagnosing macOS Screen Sharing errors, `IP_BOUND_IF` / NPTv6 socket issues, TLS 1.3 ticket stalls, or `ProxyCommand` exit hangs.
