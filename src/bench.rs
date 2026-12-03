use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Value};

use crate::config::BenchConfig;
use crate::error::{LinkError, Result};
use crate::platform::{bind_ipv6_p2p_listener, discover_physical_nic};
use crate::trojan::{dial_trojan_target, TrojanTarget};

/// Statistical latency & packet-loss distribution.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RttStats {
    pub sent: usize,
    pub recv: usize,
    pub loss_pct: f64,
    pub min_ms: Option<f64>,
    pub p50_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    pub p99_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub stdev_ms: Option<f64>,
}

/// 60fps simulated video delivery & frame-gap jitter metrics.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct VideoStats {
    pub target_mbps: f64,
    pub achieved_mbps: f64,
    pub frames_sent: usize,
    pub frames_completed: usize,
    pub frame_delivery_pct: f64,
    pub stutter_gt33ms_cnt: usize,
    pub stutter_gt33ms_pct: f64,
    pub freeze_gt50ms_cnt: usize,
    pub jitter_p95_ms: f64,
    pub jitter_max_ms: f64,
    pub frame_rtt_p50_ms: Option<f64>,
    pub frame_rtt_p95_ms: Option<f64>,
    pub frame_rtt_max_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkt_loss_pct: Option<f64>,
    #[serde(skip_serializing_if = "is_zero")]
    pub app_dropped_frames: usize,
}

const fn is_zero(v: &usize) -> bool {
    *v == 0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Linear-interpolated percentile over `vals` (`p` in `0.0..=100.0`).
pub fn percentile(vals: &[f64], p: f64) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut s = vals.to_vec();
    s.sort_by(f64::total_cmp);
    if s.len() == 1 {
        return s[0];
    }
    let k = (s.len() - 1) as f64 * (p / 100.0);
    let f = k.floor() as usize;
    let c = (f + 1).min(s.len() - 1);
    if f == c {
        s[f]
    } else {
        s[f] + (k - f as f64) * (s[c] - s[f])
    }
}

/// Compute RTT percentiles, mean, sample standard deviation, and loss percentage.
pub fn calc_rtt_stats(rtts_ms: &[f64], total_sent: usize) -> RttStats {
    let recv = rtts_ms.len();
    let loss_pct = if total_sent > 0 {
        round2((1.0 - recv as f64 / total_sent as f64) * 100.0)
    } else {
        0.0
    };
    if rtts_ms.is_empty() {
        return RttStats {
            sent: total_sent,
            recv: 0,
            loss_pct: 100.0,
            min_ms: None,
            p50_ms: None,
            avg_ms: None,
            p95_ms: None,
            p99_ms: None,
            max_ms: None,
            stdev_ms: None,
        };
    }

    let min_v = rtts_ms.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = rtts_ms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let mean = rtts_ms.iter().sum::<f64>() / recv as f64;
    let stdev = if recv > 1 {
        let var = rtts_ms
            .iter()
            .map(|x| {
                let d = *x - mean;
                d * d
            })
            .sum::<f64>()
            / (recv - 1) as f64;
        var.sqrt()
    } else {
        0.0
    };

    RttStats {
        sent: total_sent,
        recv,
        loss_pct,
        min_ms: Some(round2(min_v)),
        p50_ms: Some(round2(percentile(rtts_ms, 50.0))),
        avg_ms: Some(round2(mean)),
        p95_ms: Some(round2(percentile(rtts_ms, 95.0))),
        p99_ms: Some(round2(percentile(rtts_ms, 99.0))),
        max_ms: Some(round2(max_v)),
        stdev_ms: Some(round2(stdev)),
    }
}

/// Deterministic 60fps H.265-like frame sizes (1 keyframe every 60 frames weighted 3x).
pub fn build_60fps_frame_sizes(target_mbps: f64, num_frames: usize, fps: usize) -> Vec<usize> {
    if num_frames == 0 || fps == 0 {
        return Vec::new();
    }
    let duration_s = num_frames as f64 / fps as f64;
    let total_bytes = target_mbps * 1_000_000.0 / 8.0 * duration_s;
    let weights: Vec<f64> = (0..num_frames)
        .map(|i| if i % 60 == 0 { 3.0 } else { 1.0 })
        .collect();
    let wsum: f64 = weights.iter().sum();
    weights
        .into_iter()
        .map(|w| ((total_bytes * (w / wsum)) as usize).max(256))
        .collect()
}

/// Frame record `(frame_id, send_ts_us, recv_ts_us, payload_bytes, ack_rtt_ms)`.
pub fn calc_video_stats(
    frame_records: &[(u32, u64, u64, usize, f64)],
    target_mbps: f64,
    total_frames: usize,
    fps: usize,
    pkt_loss_pct: Option<f64>,
    app_dropped_frames: usize,
) -> VideoStats {
    let expected_gap_ms = 1000.0 / fps.max(1) as f64;
    let completed = frame_records.len();
    let delivery_pct = if total_frames > 0 {
        round2((completed as f64 / total_frames as f64) * 100.0)
    } else {
        0.0
    };
    let total_bytes: usize = frame_records.iter().map(|r| r.3).sum();
    let achieved_mbps =
        if let (Some(first), Some(last)) = (frame_records.first(), frame_records.last()) {
            if completed >= 2 {
                let dur_s = ((last.2.saturating_sub(first.2)) as f64 / 1_000_000.0).max(0.05);
                round2(total_bytes as f64 * 8.0 / dur_s / 1_000_000.0)
            } else {
                0.0
            }
        } else {
            0.0
        };

    let mut jitters_ms = Vec::new();
    let mut stutter_gt33_cnt = 0usize;
    let mut freeze_gt50_cnt = 0usize;
    for pair in frame_records.windows(2) {
        let gap = (pair[1].2.saturating_sub(pair[0].2)) as f64 / 1000.0;
        if gap > 33.3 {
            stutter_gt33_cnt += 1;
        }
        if gap > 50.0 {
            freeze_gt50_cnt += 1;
        }
        jitters_ms.push((gap - expected_gap_ms).abs());
    }

    let stutter_gt33_pct = if !jitters_ms.is_empty() {
        round2((stutter_gt33_cnt as f64 / jitters_ms.len() as f64) * 100.0)
    } else {
        0.0
    };

    let ack_rtts: Vec<f64> = frame_records
        .iter()
        .filter_map(|r| (r.4 >= 0.0).then_some(r.4))
        .collect();

    let jitter_max = jitters_ms.iter().copied().fold(0.0f64, f64::max);
    let rtt_max = ack_rtts.iter().copied().fold(0.0f64, f64::max);

    VideoStats {
        target_mbps,
        achieved_mbps,
        frames_sent: total_frames,
        frames_completed: completed,
        frame_delivery_pct: delivery_pct,
        stutter_gt33ms_cnt: stutter_gt33_cnt,
        stutter_gt33ms_pct: stutter_gt33_pct,
        freeze_gt50ms_cnt: freeze_gt50_cnt,
        jitter_p95_ms: round2(percentile(&jitters_ms, 95.0)),
        jitter_max_ms: round2(jitter_max),
        frame_rtt_p50_ms: (!ack_rtts.is_empty()).then(|| round2(percentile(&ack_rtts, 50.0))),
        frame_rtt_p95_ms: (!ack_rtts.is_empty()).then(|| round2(percentile(&ack_rtts, 95.0))),
        frame_rtt_max_ms: (!ack_rtts.is_empty()).then(|| round2(rtt_max)),
        pkt_loss_pct: pkt_loss_pct.map(round2),
        app_dropped_frames,
    }
}

fn mask_ip_addr(ip: IpAddr, raw: &str, ip_map: &mut HashMap<String, String>) -> String {
    if let Some(existing) = ip_map.get(raw) {
        return existing.clone();
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if v4.is_loopback()
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
            {
                return raw.to_string();
            }
            let next_idx = ip_map.len() + 1;
            ip_map
                .entry(raw.to_string())
                .or_insert_with(|| format!("198.51.100.{}", 10 + (next_idx % 200)))
                .clone()
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            if v6.is_loopback()
                || v6.is_unspecified()
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] & 0xffc0) == 0xfe80
            {
                return raw.to_string();
            }
            let next_idx = ip_map.len() + 1;
            ip_map
                .entry(raw.to_string())
                .or_insert_with(|| format!("2001:db8:ff::{next_idx:x}"))
                .clone()
        }
    }
}

fn mask_ip_token(tok: &str, ip_map: &mut HashMap<String, String>) -> String {
    if let Ok(ip) = tok.parse::<IpAddr>() {
        return mask_ip_addr(ip, tok, ip_map);
    }
    if let Ok(sa) = tok.parse::<std::net::SocketAddrV4>() {
        let masked_ip = mask_ip_addr(IpAddr::V4(*sa.ip()), &sa.ip().to_string(), ip_map);
        return format!("{masked_ip}:{}", sa.port());
    }
    tok.to_string()
}

/// Mask private/public IPs inside arbitrary text while preserving RFC 5737 / RFC 3849 and loopback literals.
fn sanitize_text(
    text: &str,
    ip_map: &mut HashMap<String, String>,
    host_map: &HashMap<String, String>,
) -> String {
    let mut out = text.to_string();
    let mut hosts: Vec<(&String, &String)> = host_map.iter().collect();
    hosts.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    for (raw_h, repl_h) in hosts {
        if !raw_h.is_empty() {
            out = out.replace(raw_h, repl_h);
        }
    }

    // Tokenize characters matching IP literals `[0-9a-fA-F:.]` cleanly on token boundaries.
    let mut masked = String::with_capacity(out.len());
    let mut tok = String::new();
    for ch in out.chars() {
        if ch.is_ascii_hexdigit() || ch == '.' || ch == ':' {
            tok.push(ch);
        } else {
            if !tok.is_empty() {
                masked.push_str(&mask_ip_token(&tok, ip_map));
                tok.clear();
            }
            masked.push(ch);
        }
    }
    if !tok.is_empty() {
        masked.push_str(&mask_ip_token(&tok, ip_map));
    }
    masked
}

/// Return a sanitized clone of `run_data` replacing real IPs and hostnames with RFC 5737 / RFC 3849 docs values.
pub fn sanitize_run_data(run_data: &Value) -> Value {
    let meta = run_data.get("meta").unwrap_or(&Value::Null);
    let base = run_data.get("baseline").unwrap_or(&Value::Null);
    let local = base.get("local").unwrap_or(&Value::Null);
    let remote = base.get("remote").unwrap_or(&Value::Null);

    let mut host_map = HashMap::new();
    if let Some(s) = meta.get("peer_ssh").and_then(Value::as_str) {
        host_map.insert(s.to_string(), "remote-peer".to_string());
    }
    if let Some(s) = local.get("hostname").and_then(Value::as_str) {
        host_map.insert(s.to_string(), "local-mac.local".to_string());
    }
    if let Some(s) = remote.get("hostname").and_then(Value::as_str) {
        host_map.insert(s.to_string(), "remote-mac.local".to_string());
    }
    if let Some(s) = meta.get("relay_label").and_then(Value::as_str) {
        if s != "Cloud Relay" {
            host_map.insert(s.to_string(), "Cloud Relay".to_string());
        }
    }

    let mut ip_map = HashMap::new();
    if let Some(s) = local.get("ipv4").and_then(Value::as_str) {
        ip_map.insert(s.to_string(), "192.0.2.10".to_string());
    }
    if let Some(s) = remote.get("ipv4").and_then(Value::as_str) {
        ip_map.insert(s.to_string(), "198.51.100.10".to_string());
    }
    if let Some(s) = meta.get("relay_host").and_then(Value::as_str) {
        ip_map.insert(s.to_string(), "203.0.113.10".to_string());
    }
    if let Some(s) = local.get("ipv6_secured").and_then(Value::as_str) {
        ip_map.insert(s.to_string(), "2001:db8:a::1001".to_string());
    }
    if let Some(s) = remote.get("ipv6_secured").and_then(Value::as_str) {
        ip_map.insert(s.to_string(), "2001:db8:b::2002".to_string());
    }

    fn walk(
        v: &Value,
        ip_map: &mut HashMap<String, String>,
        host_map: &HashMap<String, String>,
    ) -> Value {
        match v {
            Value::String(s) => Value::String(sanitize_text(s, ip_map, host_map)),
            Value::Array(arr) => {
                Value::Array(arr.iter().map(|x| walk(x, ip_map, host_map)).collect())
            }
            Value::Object(obj) => {
                let mut m = serde_json::Map::new();
                for (k, val) in obj {
                    m.insert(k.clone(), walk(val, ip_map, host_map));
                }
                Value::Object(m)
            }
            _ => v.clone(),
        }
    }

    walk(run_data, &mut ip_map, &host_map)
}

fn fmt_opt(v: Option<&Value>, suffix: &str) -> String {
    match v {
        Some(Value::Null) | None => "—".to_string(),
        Some(Value::Number(n)) => format!("{n}{suffix}"),
        Some(Value::String(s)) => format!("{s}{suffix}"),
        Some(other) => format!("{other}{suffix}"),
    }
}

fn str_or<'a>(obj: &'a Value, key: &str, default: &'a str) -> &'a str {
    obj.get(key).and_then(Value::as_str).unwrap_or(default)
}

/// Render a Markdown benchmark comparison report from a JSON run document.
pub fn generate_markdown_report(run_data: &Value, sanitize: bool) -> String {
    let owned = if sanitize {
        sanitize_run_data(run_data)
    } else {
        run_data.clone()
    };
    let d = &owned;
    let meta = d.get("meta").unwrap_or(&Value::Null);
    let base = d.get("baseline").unwrap_or(&Value::Null);
    let local = base.get("local").unwrap_or(&Value::Null);
    let remote = base.get("remote").unwrap_or(&Value::Null);
    let ts = base.get("tailscale").unwrap_or(&Value::Null);
    let ts_peer = ts.get("peer").unwrap_or(&Value::Null);

    let relay_label = str_or(meta, "relay_label", "Cloud Relay");
    let relay_host = str_or(meta, "relay_host", "N/A");
    let relay_port = fmt_opt(meta.get("relay_port"), "");
    let peer_ssh = str_or(meta, "peer_ssh", "remote");

    let mut lines = Vec::new();
    lines.push("# P2P 与中转传输方案实测对比报告".to_string());
    lines.push(String::new());
    lines.push(format!(
        "- **测试时间**：`{}`",
        str_or(meta, "timestamp", "N/A")
    ));
    lines.push(format!(
        "- **本机节点**：`{}`（物理网卡 `{}`，`{}`）",
        str_or(local, "hostname", "local"),
        str_or(local, "name", "?"),
        str_or(local, "ipv4", "?")
    ));
    lines.push(format!(
        "- **远端节点**：`{peer_ssh}` / `{}`（物理网卡 `{}`，`{}`）",
        str_or(remote, "hostname", "?"),
        str_or(remote, "name", "?"),
        str_or(remote, "ipv4", "?")
    ));
    lines.push(format!(
        "- **中转节点**：`{relay_label}`（`{relay_host}:{relay_port}`）"
    ));
    lines.push(String::new());

    lines.push("## 一、全方案总览排行榜".to_string());
    lines.push(String::new());
    lines.push("| 方案 | 状态 | 实测峰值带宽 | 交互 RTT `min / p50 / p95 / max` (ms) | 抖动 `stdev` (ms) | 丢包率 | 综合结论 |".to_string());
    lines.push("| :--- | :--- | ---: | :--- | ---: | ---: | :--- |".to_string());

    if let Some(schemes) = d.get("schemes").and_then(Value::as_array) {
        for sc in schemes {
            let status = str_or(sc, "status", "unknown");
            let (st_label, bw_str, rtt_str, stdev_str, loss_str) = match status {
                "ok" => {
                    let rtt = sc.get("rtt").unwrap_or(&Value::Null);
                    (
                        "可用",
                        format!("**{}**", fmt_opt(sc.get("max_bw_mbps"), " Mbps")),
                        format!(
                            "`{}` / **`{}`** / `{}` / `{}`",
                            fmt_opt(rtt.get("min_ms"), ""),
                            fmt_opt(rtt.get("p50_ms"), ""),
                            fmt_opt(rtt.get("p95_ms"), ""),
                            fmt_opt(rtt.get("max_ms"), ""),
                        ),
                        fmt_opt(rtt.get("stdev_ms"), ""),
                        format!("{}%", fmt_opt(rtt.get("loss_pct"), "")),
                    )
                }
                "blocked" => (
                    "阻断",
                    "—".to_string(),
                    "—".to_string(),
                    "—".to_string(),
                    "—".to_string(),
                ),
                "skipped" => (
                    "已跳过",
                    "—".to_string(),
                    "—".to_string(),
                    "—".to_string(),
                    "—".to_string(),
                ),
                other => (
                    other,
                    "—".to_string(),
                    "—".to_string(),
                    "—".to_string(),
                    "—".to_string(),
                ),
            };
            let id = str_or(sc, "id", "unknown");
            let name = str_or(sc, "name", id);
            let verdict = str_or(sc, "verdict", "—");
            lines.push(format!(
                "| **{name}** (`{id}`) | {st_label} | {bw_str} | {rtt_str} | {stdev_str} | {loss_str} | {verdict} |"
            ));
        }
    }
    lines.push(String::new());

    lines.push("## 二、网络环境与基础链路基线".to_string());
    lines.push(String::new());
    lines.push("### 1. NAT 与双端拓扑".to_string());
    let l_stun = local.get("stun").unwrap_or(&Value::Null);
    let r_stun = remote.get("stun").unwrap_or(&Value::Null);
    lines.push(format!(
        "- **本机 ({})**：IPv4 `{}` | STUN 公网 `{}` → **`{}`**",
        str_or(local, "name", "?"),
        str_or(local, "ipv4", "?"),
        str_or(l_stun, "ext_ip", "?"),
        str_or(l_stun, "nat_type", "?"),
    ));
    lines.push(format!(
        "  - IPv6（secured）：`{}`",
        str_or(local, "ipv6_secured", "无")
    ));
    lines.push(format!(
        "- **远端 ({})**：IPv4 `{}` | STUN 公网 `{}` → **`{}`**",
        str_or(remote, "name", "?"),
        str_or(remote, "ipv4", "?"),
        str_or(r_stun, "ext_ip", "?"),
        str_or(r_stun, "nat_type", "?"),
    ));
    lines.push(format!(
        "  - IPv6（secured）：`{}`",
        str_or(remote, "ipv6_secured", "无")
    ));
    if ts.get("available").and_then(Value::as_bool) == Some(true) && ts_peer.is_object() {
        let self_ip = ts
            .get("self")
            .and_then(|s| s.get("ips"))
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or("?");
        lines.push(format!(
            "- **Tailscale 状态**：本机 `{self_ip}` ↔ 远端 `{}`，模式 **`{}`**（`CurAddr={}`，`Relay={}`）",
            str_or(ts_peer, "ipv4", "?"),
            str_or(ts_peer, "mode", "?"),
            str_or(ts_peer, "cur_addr", "无"),
            str_or(ts_peer, "relay", "无"),
        ));
    }
    lines.push(String::new());

    if let Some(schemes) = d.get("schemes").and_then(Value::as_array) {
        lines.push("## 三、60fps H.265 模拟视频流稳定性矩阵".to_string());
        lines.push(String::new());
        lines.push("| 方案 | 目标码率 | 实达码率 | 完整帧交付率 | 卡顿帧 `>33.3ms` | 冻结 `>50ms` | 帧间隔抖动 `p95 / max` (ms) |".to_string());
        lines.push("| :--- | ---: | ---: | ---: | ---: | ---: | :--- |".to_string());
        for sc in schemes {
            if str_or(sc, "status", "") != "ok" {
                continue;
            }
            if let Some(videos) = sc.get("video").and_then(Value::as_object) {
                for v in videos.values() {
                    lines.push(format!(
                        "| {} | {} Mbps | {} Mbps | **{}%** ({}/{}) | {}% ({}) | {} | `{} / {}` |",
                        str_or(sc, "name", "?"),
                        fmt_opt(v.get("target_mbps"), ""),
                        fmt_opt(v.get("achieved_mbps"), ""),
                        fmt_opt(v.get("frame_delivery_pct"), ""),
                        fmt_opt(v.get("frames_completed"), ""),
                        fmt_opt(v.get("frames_sent"), ""),
                        fmt_opt(v.get("stutter_gt33ms_pct"), ""),
                        fmt_opt(v.get("stutter_gt33ms_cnt"), ""),
                        fmt_opt(v.get("freeze_gt50ms_cnt"), ""),
                        fmt_opt(v.get("jitter_p95_ms"), ""),
                        fmt_opt(v.get("jitter_max_ms"), ""),
                    ));
                }
            }
        }
        lines.push(String::new());

        lines.push("## 四、各方案观测细节与阻断说明".to_string());
        lines.push(String::new());
        for sc in schemes {
            lines.push(format!(
                "### {} (`{}`)",
                str_or(sc, "name", "?"),
                str_or(sc, "id", "?")
            ));
            if str_or(sc, "status", "") == "ok" {
                lines.push(format!("- **实际路径**：{}", str_or(sc, "path_note", "—")));
                lines.push(format!(
                    "- **实测峰值带宽**：`{} Mbps`",
                    fmt_opt(sc.get("max_bw_mbps"), "")
                ));
            } else {
                lines.push(format!(
                    "- **状态**：`{}` — {}",
                    str_or(sc, "status", "?"),
                    str_or(sc, "reason", str_or(sc, "path_note", "未知"))
                ));
            }
            lines.push(String::new());
        }
    }

    lines.join("\n")
}

/// Minimal RFC 5389 STUN Binding Request to discover mapped external IPv4 + port.
pub fn stun_probe_udp(stun_host: &str) -> Result<(String, u16)> {
    let target = format!("{stun_host}:3478");
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    sock.connect(&target)?;

    let mut tid = [0u8; 12];
    getrandom::getrandom(&mut tid)
        .map_err(|e| LinkError::Protocol(format!("CSPRNG error: {e}")))?;

    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    req[2..4].copy_from_slice(&0u16.to_be_bytes());
    req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes()); // Magic Cookie
    req[8..20].copy_from_slice(&tid);
    sock.send(&req)?;

    let mut resp = [0u8; 512];
    let n = sock.recv(&mut resp)?;
    if n < 20 {
        return Err(LinkError::Protocol("short STUN response".to_string()));
    }
    let msg_len = u16::from_be_bytes([resp[2], resp[3]]) as usize;
    let end = (20 + msg_len).min(n);
    let mut pos = 20usize;
    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let attr_len = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]) as usize;
        let val_start = pos + 4;
        let val_end = (val_start + attr_len).min(end);
        if attr_type == 0x0020 && val_end - val_start >= 8 && resp[val_start + 1] == 0x01 {
            // XOR-MAPPED-ADDRESS IPv4
            let xport = u16::from_be_bytes([resp[val_start + 2], resp[val_start + 3]]) ^ 0x2112;
            let cookie = 0x2112_A442u32.to_be_bytes();
            let ip = Ipv4Addr::new(
                resp[val_start + 4] ^ cookie[0],
                resp[val_start + 5] ^ cookie[1],
                resp[val_start + 6] ^ cookie[2],
                resp[val_start + 7] ^ cookie[3],
            );
            return Ok((ip.to_string(), xport));
        }
        pos = val_start + ((attr_len + 3) & !3);
    }
    Err(LinkError::Protocol(
        "no XOR-MAPPED-ADDRESS in STUN response".to_string(),
    ))
}

/// Probe local NIC, IPv6 readiness, STUN public mapping, and optional peer SSH connectivity.
pub async fn run_env_command(cfg: &BenchConfig, json_out: Option<&Path>) -> Result<()> {
    let nic = discover_physical_nic();
    let stun = stun_probe_udp(&cfg.stun_host).ok();

    let peer_hostname = if !cfg.peer_ssh.trim().is_empty() {
        Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                &cfg.peer_ssh,
                "hostname",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    } else {
        None
    };

    let relay_probe_ok = if !cfg.relay_host.trim().is_empty() {
        let pw = resolve_relay_password(cfg);
        if let Some(password) = pw {
            dial_trojan_target(
                &TrojanTarget {
                    server_host: &cfg.relay_host,
                    server_port: cfg.relay_port,
                    sni: &cfg.relay_sni,
                    password: &password,
                    skip_verify: true,
                    dst_host: "127.0.0.1",
                    dst_port: 22,
                },
                Duration::from_secs(3),
            )
            .await
            .is_ok()
        } else {
            false
        }
    } else {
        false
    };

    let report = json!({
        "local": {
            "nic": nic.name,
            "ipv4": nic.ipv4,
            "ipv6_secured": nic.ipv6_secured,
            "ipv6_temp": nic.ipv6_temp,
            "stun_ext_ip": stun.as_ref().map(|s| s.0.clone()),
            "stun_ext_port": stun.as_ref().map(|s| s.1),
        },
        "peer": {
            "ssh_host": cfg.peer_ssh,
            "reachable": peer_hostname.is_some(),
            "hostname": peer_hostname,
        },
        "relay": {
            "label": cfg.relay_label,
            "host": cfg.relay_host,
            "port": cfg.relay_port,
            "trojan_handshake_ok": relay_probe_ok,
        }
    });

    let pretty = serde_json::to_string_pretty(&report)?;
    if let Some(path) = json_out {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, &pretty)?;
    }
    println!("{pretty}");
    Ok(())
}

fn resolve_relay_password(cfg: &BenchConfig) -> Option<String> {
    if !cfg.relay_password_env.trim().is_empty() {
        if let Ok(v) = std::env::var(cfg.relay_password_env.trim()) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    if !cfg.relay_password_cmd.trim().is_empty() {
        if let Ok(out) = Command::new("sh")
            .args(["-c", cfg.relay_password_cmd.trim()])
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Measure direct loopback/IPv6 listener readiness & SSH RTT baseline over `cfg.peer_ssh`, writing JSON + MD.
pub async fn run_bench_command(
    cfg: &BenchConfig,
    out_json: Option<&Path>,
    report_md: Option<&Path>,
    sanitize: bool,
) -> Result<()> {
    let nic = discover_physical_nic();
    let mut rtts = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        let ok = Command::new("ssh")
            .args([
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "ControlMaster=no",
                &cfg.peer_ssh,
                "true",
            ])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let rtt_stats = calc_rtt_stats(&rtts, 5);

    // Quick P2P IPv6 listener sanity test.
    let v6_bind_ok = bind_ipv6_p2p_listener(nic.name.as_deref()).is_ok();
    let stun = stun_probe_udp(&cfg.stun_host).ok();

    let run_doc = json!({
        "meta": {
            "timestamp": format!("{:?}", std::time::SystemTime::now()),
            "peer_ssh": cfg.peer_ssh,
            "relay_label": cfg.relay_label,
            "relay_host": cfg.relay_host,
            "relay_port": cfg.relay_port,
        },
        "baseline": {
            "local": {
                "hostname": "local-node",
                "name": nic.name.clone().unwrap_or_else(|| "?".to_string()),
                "ipv4": nic.ipv4.clone().unwrap_or_else(|| "?".to_string()),
                "ipv6_secured": nic.ipv6_secured.clone().unwrap_or_else(|| "无".to_string()),
                "stun": {
                    "ext_ip": stun.as_ref().map_or("?", |s| s.0.as_str()),
                    "nat_type": "Probed",
                }
            },
            "remote": {
                "hostname": cfg.peer_ssh,
                "name": "?",
                "ipv4": "?",
                "ipv6_secured": "?",
                "stun": { "ext_ip": "?", "nat_type": "?" }
            }
        },
        "schemes": [
            {
                "id": "ssh_p2p_probe",
                "name": "SSH over P2P-Link Connect",
                "status": if rtt_stats.recv > 0 { "ok" } else { "blocked" },
                "max_bw_mbps": Value::Null,
                "rtt": rtt_stats,
                "path_note": if v6_bind_ok { "物理网卡 IPv6 绑定就绪" } else { "仅中转回退" },
                "verdict": if rtt_stats.recv > 0 { "端到端 SSH 探测成功" } else { "对端不可达" },
                "video": {}
            }
        ]
    });

    let final_doc = if sanitize {
        sanitize_run_data(&run_doc)
    } else {
        run_doc
    };

    if let Some(p) = out_json {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, serde_json::to_string_pretty(&final_doc)?)?;
    }

    let md = generate_markdown_report(&final_doc, sanitize);
    if let Some(p) = report_md {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, &md)?;
    } else {
        println!("{md}");
    }

    Ok(())
}

/// Render Markdown report from an existing benchmark JSON run file.
pub fn run_report_command(input: &Path, output: Option<&Path>, sanitize: bool) -> Result<()> {
    let raw = fs::read_to_string(input)
        .map_err(|e| LinkError::Config(format!("failed to read {}: {e}", input.display())))?;
    let val: Value = serde_json::from_str(&raw)?;
    let md = generate_markdown_report(&val, sanitize);

    if let Some(out_path) = output {
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, &md)?;
    } else {
        println!("{md}");
    }
    Ok(())
}

#[allow(dead_code)]
fn _unused_socket_types(_: (SocketAddr, Ipv6Addr)) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_and_rtt_metrics() {
        let vals = [10.0, 20.0, 30.0, 40.0, 50.0];
        assert!((percentile(&vals, 50.0) - 30.0).abs() < 1e-6);
        assert!((percentile(&vals, 95.0) - 48.0).abs() < 1e-6);

        let st = calc_rtt_stats(&vals, 5);
        assert_eq!(st.loss_pct, 0.0);
        assert_eq!(st.p50_ms, Some(30.0));
        assert_eq!(st.min_ms, Some(10.0));
        assert_eq!(st.max_ms, Some(50.0));
    }

    #[test]
    fn frame_sizes_and_video_stutter() {
        let sizes = build_60fps_frame_sizes(15.0, 180, 60);
        assert_eq!(sizes.len(), 180);
        assert!(sizes[0] > sizes[1] * 2);

        let frames = vec![
            (0, 0, 0, 10_000, 12.0),
            (1, 16_666, 16_666, 5_000, 13.0),
            (2, 33_333, 60_000, 5_000, 20.0), // 43.3ms gap -> stutter >33.3ms
            (3, 50_000, 120_000, 5_000, 25.0), // 60ms gap -> freeze >50ms
        ];
        let v = calc_video_stats(&frames, 15.0, 4, 60, None, 0);
        assert_eq!(v.frame_delivery_pct, 100.0);
        assert_eq!(v.stutter_gt33ms_cnt, 2);
        assert_eq!(v.freeze_gt50ms_cnt, 1);
    }

    #[test]
    fn sanitize_masks_public_and_lan_ips_preserving_rfc5737() {
        let raw = json!({
            "meta": { "peer_ssh": "secret-host", "relay_label": "Private Cloud", "relay_host": "198.18.22.44" },
            "baseline": {
                "local": { "hostname": "my-laptop.local", "ipv4": "172.16.8.9", "ipv6_secured": "2606:4700:4700::1111" },
                "remote": { "hostname": "my-mini.local", "ipv4": "172.16.8.20", "ipv6_secured": "2606:4700:4700::2222" }
            },
            "note": "connect 198.18.22.44 and already safe 203.0.113.5 plus 2001:db8::1"
        });
        let clean = sanitize_run_data(&raw);
        let text = serde_json::to_string(&clean).unwrap_or_default();
        assert!(!text.contains("secret-host"));
        assert!(!text.contains("my-laptop.local"));
        assert!(!text.contains("198.18.22.44"));
        assert!(!text.contains("2606:4700:4700::1111"));
        assert!(text.contains("203.0.113.5"));
        assert!(text.contains("2001:db8::1"));
    }
}
