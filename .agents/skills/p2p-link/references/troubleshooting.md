# p2p-link Troubleshooting & Engineering Reference

Known platform constraints and resolved edge cases across macOS (`arm64`), Linux VPS signaling, and Apple Screen Sharing.

## 1. Bypassing TUN proxies & NPTv6 (`src/platform.rs`)

- **Problem**: Active TUN interfaces (Surge / Sparkle / Mihomo) capture default IPv4/IPv6 routes and hijack DNS (`198.18.0.0/16`), while NPTv6 gateways rewrite the remote peer's outbound IPv6 prefix.
- **Solution**:
  - Client binds an IPv6 listener on `[::]:0` bound to the active physical `en*` interface (`IPV6_BOUND_IF = 125`) and advertises its `autoconf secured` IPv6 address + ephemeral port in `DIAL`.
  - Peer agent dials back over its physical `en*` NIC (`IPV6_BOUND_IF`) to complete the TCP handshake regardless of NPTv6 prefix translation.
  - **Loopback rule**: Skip `IP_BOUND_IF` / `IPV6_BOUND_IF` whenever the target IP is loopback (`127.0.0.1`, `::1`, `localhost`) so local tests and localhost connections succeed.

## 2. TLS 1.3 `NewSessionTicket` & cancel-safe `tokio::select!`

- **Problem**: When tunneling signaling over Go/mihomo TLS Trojan, post-handshake TLS 1.3 `NewSessionTicket` records make the socket readable without application JSON lines. Polling readiness with naive blocking reads stalls `accept()` on the IPv6 P2P callback listener.
- **Solution**: `SignalStream` (`tokio-rustls`) processes TLS records inside `AsyncRead`, while `src/connector.rs` accumulates signaling bytes in a persistent buffer across `tokio::select!` branches racing `p2p_listener.accept()`, signaling line completion, and `p2p_timeout`.

## 3. OpenSSH `ProxyCommand` exit hang (`src/proxy.rs`, `src/main.rs`)

- **Problem**: `tokio::io::stdin()` runs blocking reads on Tokio's blocking thread pool. Waiting unconditionally for stdin EOF or calling default Tokio runtime drop can block `ssh` exit even after the remote SSH channel closes.
- **Solution**: Spawn the `stdin -> peer` task, await `peer -> stdout` completion, abort the `stdin` task on remote EOF, and exit via `rt.shutdown_timeout(Duration::from_millis(50))`.

## 4. macOS Screen Sharing over `p2p-link forward`

- **Error `Unable to communicate with "::"` (`status = -101`, `no destination string`)**:
  - **Cause**: Editing a saved Screen Sharing card to add `:15900` causes macOS Screen Sharing to URL-encode the colon into `127.0.0.1%3A15900` inside `~/Library/Containers/com.apple.ScreenSharing/Data/Library/Preferences/com.apple.ScreenSharing.plist`.
  - **Fix**: Delete/ignore the broken card and launch via `open vnc://127.0.0.1:15900` (or Finder `⌘K` with `vnc://127.0.0.1:15900`), which parses host `127.0.0.1` and port `15900` cleanly.
- **Why port `15900` instead of `5900`**:
  - Pointing Screen Sharing to `127.0.0.1:5900` triggers macOS's local self-control recursion block (`You cannot control your own screen`). Forwarding on a non-5900 port (`15900`) bypasses that check.
- **Standard vs. High Performance mode**:
  - TCP-only forwarding (`p2p-link forward`) supports **Standard** VNC mode (`TCP 5900`, `RFB 003.889`).
  - Apple **High Performance** mode requires Apple Silicon + macOS 14+ on both Macs **plus** direct L3 routing for **UDP ports `5900`, `5901`, `5902`** (and recommends `>= 75 Mbps`). Adding High Performance support requires an L3 `utun`/WireGuard-style UDP+TCP tunnel rather than a pure TCP port forwarder.

## 5. Safe `LaunchAgent` restart over SSH

Never run synchronous `launchctl bootout` / `kickstart` directly over an SSH session routed through that same `p2p-link` agent—the command kills its own transport before returning. Either detach via `nohup sh -c 'sleep 1; ...' >/dev/null 2>&1 &` or pass an alternate `ProxyCommand` for that single management command.
