"""Markdown report generator and privacy sanitizer for p2p-link-bench JSON runs."""

import copy
import re
from typing import Any, Dict, List


def _fmt(val: Any, suffix: str = "") -> str:
    if val is None:
        return "—"
    return f"{val}{suffix}"


def _sanitize_text(text: str, ip_map: Dict[str, str], host_map: Dict[str, str]) -> str:
    if not text:
        return text
    out = text
    for raw_h, repl_h in host_map.items():
        if raw_h:
            out = out.replace(raw_h, repl_h)
    for raw_ip, repl_ip in ip_map.items():
        if raw_ip:
            out = out.replace(raw_ip, repl_ip)

    # Mask any remaining non-documentation IPv4 addresses (excluding 127.0.0.1 and RFC5737)
    def _v4_sub(m: re.Match) -> str:
        ip = m.group(0)
        if ip.startswith(("127.", "192.0.2.", "198.51.100.", "203.0.113.")):
            return ip
        if ip not in ip_map:
            idx = len(ip_map) + 1
            ip_map[ip] = f"198.51.100.{10 + (idx % 200)}"
        return ip_map[ip]

    out = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", _v4_sub, out)

    # Mask any remaining global IPv6 addresses (excluding ::1 and 2001:db8:)
    def _v6_sub(m: re.Match) -> str:
        ip6 = m.group(0)
        if ip6 in ("::1", "::") or ip6.startswith(("2001:db8:", "fe80:")):
            return ip6
        if ":" not in ip6:
            return ip6
        if ip6 not in ip_map:
            idx = len(ip_map) + 1
            ip_map[ip6] = f"2001:db8:ff::{idx:x}"
        return ip_map[ip6]

    out = re.sub(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F:]{0,4}\b", _v6_sub, out)
    return out


def sanitize_run_data(run_data: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deep copy of run_data with hostnames and IPs masked to RFC 5737 / RFC 3849 values."""
    d = copy.deepcopy(run_data)
    meta = d.get("meta") or {}
    base = d.get("baseline") or {}
    local = base.get("local") or {}
    remote = base.get("remote") or {}

    host_map: Dict[str, str] = {}
    if meta.get("peer_ssh"):
        host_map[str(meta["peer_ssh"])] = "remote-peer"
    if local.get("hostname"):
        host_map[str(local["hostname"])] = "local-mac.local"
    if remote.get("hostname"):
        host_map[str(remote["hostname"])] = "remote-mac.local"
    if meta.get("relay_label") and meta.get("relay_label") != "Cloud Relay":
        host_map[str(meta["relay_label"])] = "Cloud Relay"

    ip_map: Dict[str, str] = {}
    if local.get("ipv4"):
        ip_map[str(local["ipv4"])] = "192.0.2.10"
    if remote.get("ipv4"):
        ip_map[str(remote["ipv4"])] = "198.51.100.10"
    if meta.get("relay_host"):
        ip_map[str(meta["relay_host"])] = "203.0.113.10"
    if local.get("ipv6_secured"):
        ip_map[str(local["ipv6_secured"])] = "2001:db8:a::1001"
    if remote.get("ipv6_secured"):
        ip_map[str(remote["ipv6_secured"])] = "2001:db8:b::2002"

    def walk(obj: Any) -> Any:
        if isinstance(obj, str):
            return _sanitize_text(obj, ip_map, host_map)
        if isinstance(obj, list):
            return [walk(x) for x in obj]
        if isinstance(obj, dict):
            return {k: walk(v) for k, v in obj.items()}
        return obj

    return walk(d)


def generate_markdown_report(run_data: Dict[str, Any], sanitize: bool = False) -> str:
    """Render a complete Chinese Markdown benchmark report from a run_data dict."""
    if sanitize:
        run_data = sanitize_run_data(run_data)

    meta = run_data.get("meta") or {}
    base = run_data.get("baseline") or {}
    schemes: List[Dict[str, Any]] = run_data.get("schemes") or []

    local = base.get("local") or {}
    remote = base.get("remote") or {}
    ts = base.get("tailscale") or {}
    ts_peer = ts.get("peer") or {}

    relay_label = meta.get("relay_label") or "Cloud Relay"
    relay_host = meta.get("relay_host") or "N/A"
    relay_port = meta.get("relay_port") or "N/A"
    peer_ssh = meta.get("peer_ssh") or "remote"

    lines: List[str] = []
    lines.append("# P2P 与中转传输方案实测对比报告")
    lines.append("")
    lines.append(f"- **测试时间**：`{meta.get('timestamp', 'N/A')}`")
    lines.append(f"- **本机节点**：`{local.get('hostname', 'local')}`（物理网卡 `{local.get('name', '?')}`，`{local.get('ipv4', '?')}`）")
    lines.append(f"- **远端节点**：`{peer_ssh}` / `{remote.get('hostname', '?')}`（物理网卡 `{remote.get('name', '?')}`，`{remote.get('ipv4', '?')}`）")
    lines.append(f"- **中转节点**：`{relay_label}`（`{relay_host}:{relay_port}`）")
    lines.append("")

    # 1. Leaderboard
    lines.append("## 一、全方案总览排行榜")
    lines.append("")
    lines.append("| 方案 | 状态 | 实测峰值带宽 | 交互 RTT `min / p50 / p95 / max` (ms) | 抖动 `stdev` (ms) | 丢包率 | 综合结论 |")
    lines.append("| :--- | :--- | ---: | :--- | ---: | ---: | :--- |")

    for sc in schemes:
        status = sc.get("status", "unknown")
        if status == "ok":
            st_label = "可用"
            bw_str = f"**{_fmt(sc.get('max_bw_mbps'), ' Mbps')}**"
            rtt = sc.get("rtt") or {}
            rtt_str = f"`{rtt.get('min_ms')}` / **`{rtt.get('p50_ms')}`** / `{rtt.get('p95_ms')}` / `{rtt.get('max_ms')}`"
            stdev_str = _fmt(rtt.get("stdev_ms"))
            loss_str = f"{rtt.get('loss_pct', 0)}%"
        elif status == "blocked":
            st_label = "阻断"
            bw_str = rtt_str = stdev_str = loss_str = "—"
        elif status == "skipped":
            st_label = "已跳过"
            bw_str = rtt_str = stdev_str = loss_str = "—"
        else:
            st_label = status
            bw_str = rtt_str = stdev_str = loss_str = "—"

        verdict = sc.get("verdict", "—")
        lines.append(f"| **{sc.get('name', sc.get('id'))}** (`{sc.get('id')}`) | {st_label} | {bw_str} | {rtt_str} | {stdev_str} | {loss_str} | {verdict} |")
    lines.append("")

    # 2. Environment & Baseline
    lines.append("## 二、网络环境与基础链路基线")
    lines.append("")
    lines.append("### 1. NAT 与双端拓扑")
    l_stun = local.get("stun") or {}
    r_stun = remote.get("stun") or {}
    lines.append(
        f"- **本机 ({local.get('name', '?')})**：IPv4 `{local.get('ipv4', '?')}` | STUN 公网 `{l_stun.get('ext_ip', '?')}` 端口 `{l_stun.get('ports', '?')}` → **`{l_stun.get('nat_type', '?')}`**"
    )
    lines.append(f"  - IPv6（secured）：`{local.get('ipv6_secured', '无')}`")
    lines.append(
        f"- **远端 ({remote.get('name', '?')})**：IPv4 `{remote.get('ipv4', '?')}` | STUN 公网 `{r_stun.get('ext_ip', '?')}` 端口 `{r_stun.get('ports', '?')}` → **`{r_stun.get('nat_type', '?')}`**"
    )
    lines.append(f"  - IPv6（secured）：`{remote.get('ipv6_secured', '无')}`")
    if ts.get("available") and ts_peer:
        lines.append(
            f"- **Tailscale 初始状态**：本机 `{(ts.get('self') or {}).get('ips', ['?'])[0]}` ↔ 远端 `{ts_peer.get('ipv4', '?')}`，模式 **`{ts_peer.get('mode', '?')}`**（`CurAddr={ts_peer.get('cur_addr') or '无'}`，`Relay={ts_peer.get('relay') or '无'}`）"
        )
    lines.append("")

    lines.append("### 2. ICMP 物理基线")
    lines.append("")
    lines.append("| 链路 | 丢包率 | `min / avg / max / stdev` (ms) |")
    lines.append("| :--- | ---: | :--- |")
    lp = local.get("pings") or {}
    rp = remote.get("pings") or {}
    ping_rows = [
        ("本机 → 本地网关", lp.get("local_to_gw")),
        ("远端 → 远端网关", rp.get("remote_to_gw")),
        (f"本机 → {relay_label}", lp.get("local_to_relay")),
        (f"远端 → {relay_label}", rp.get("remote_to_relay")),
        ("本机物理网卡 → 2400:3200::1 (IPv6)", lp.get("local_to_alidns_v6")),
        ("远端物理网卡 → 本机 IPv6 直连", rp.get("remote_to_local_v6")),
    ]
    for label, pdata in ping_rows:
        if not pdata:
            continue
        if pdata.get("ok"):
            lines.append(
                f"| {label} | {pdata.get('loss_pct', 0)}% | `{pdata.get('min_ms')} / {pdata.get('avg_ms')} / {pdata.get('max_ms')} / {pdata.get('stdev_ms')}` |"
            )
        else:
            lines.append(f"| {label} | {pdata.get('loss_pct', 100)}% | 不可达 (`{pdata.get('error', 'timeout')}`) |")
    lines.append("")

    # 3. Video Streaming Simulation Matrix
    lines.append("## 三、60fps H.265 模拟视频流稳定性矩阵")
    lines.append("")
    lines.append("> 每档码率发送 180 帧（Tailscale DERP 下 120 帧，每 60 帧 1 个 3× 关键帧）。基于接收端帧间隔统计掉帧/微卡顿（`>33.3 ms`）与明显卡顿（`>50 ms`），不受双机时钟偏移影响。")
    lines.append("")
    lines.append("| 方案 | 目标码率 | 实达码率 | 完整帧交付率 | 卡顿帧 `>33.3ms` | 冻结 `>50ms` | 帧间隔抖动 `p95 / max` (ms) | 帧 ACK RTT `p50 / p95 / max` (ms) | 备注 |")
    lines.append("| :--- | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- |")

    for sc in schemes:
        if sc.get("status") != "ok":
            continue
        videos = sc.get("video") or {}
        for _rate_key, v in videos.items():
            note = []
            if v.get("app_dropped_frames"):
                note.append(f"主动丢弃旧P帧 {v['app_dropped_frames']} 帧")
            if v.get("pkt_loss_pct") is not None:
                note.append(f"UDP分片丢包 {v['pkt_loss_pct']}%")
            lines.append(
                f"| {sc.get('name')} | {v.get('target_mbps')} Mbps | {v.get('achieved_mbps')} Mbps | "
                f"**{v.get('frame_delivery_pct')}%** ({v.get('frames_completed')}/{v.get('frames_sent')}) | "
                f"{v.get('stutter_gt33ms_pct')}% ({v.get('stutter_gt33ms_cnt')}) | "
                f"{v.get('freeze_gt50ms_cnt')} | "
                f"`{_fmt(v.get('jitter_p95_ms'))} / {_fmt(v.get('jitter_max_ms'))}` | "
                f"`{_fmt(v.get('frame_rtt_p50_ms'))} / {_fmt(v.get('frame_rtt_p95_ms'))} / {_fmt(v.get('frame_rtt_max_ms'))}` | "
                f"{'；'.join(note) if note else '—'} |"
            )
    lines.append("")

    # 4. Scheme Details & Blocked Diagnostics
    lines.append("## 四、各方案观测细节与阻断说明")
    lines.append("")
    for sc in schemes:
        lines.append(f"### {sc.get('name')} (`{sc.get('id')}`)")
        if sc.get("status") == "ok":
            lines.append(f"- **实际路径**：{sc.get('path_note', '—')}")
            lines.append(f"- **实测峰值带宽**：`{sc.get('max_bw_mbps')} Mbps`（持续 `{sc.get('bw_dur_s', '?')} s`）")
            if sc.get("bw_loss_pct") is not None:
                lines.append(f"- **满载突发 UDP 丢包率**：`{sc.get('bw_loss_pct')}%` (`{sc.get('bw_rx_pkts')}/{sc.get('bw_tx_pkts')}`)")
            if sc.get("peer_observed_ip"):
                lines.append(f"- **对端真实出口 IP**：`{sc.get('peer_observed_ip')}`")
            if sc.get("tailscale_mode"):
                lines.append(f"- **压测期间 Tailscale 传输模式**：`{sc.get('tailscale_mode')}` (`{sc.get('cur_addr') or 'DERP relay'}`)")
        else:
            lines.append(f"- **状态**：`{sc.get('status')}` — {sc.get('reason', sc.get('path_note', '未知'))}")
            if sc.get("local_stun") or sc.get("remote_stun"):
                lines.append(f"- **STUN 探测**：Local=`{sc.get('local_stun', '?')}` (`{sc.get('local_nat', '?')}`), Remote=`{sc.get('remote_stun', '?')}` (`{sc.get('remote_nat', '?')}`)")
        lines.append("")

    return "\n".join(lines)
