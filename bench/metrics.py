"""Pure-Python latency, jitter, 60fps H.265 frame delivery, and suitability verdict metrics."""

import statistics
from typing import Any, Dict, List, Optional, Tuple


def percentile(vals: List[float], p: float) -> float:
    """Linear-interpolated percentile over a list of numbers (p in [0, 100])."""
    if not vals:
        return 0.0
    s = sorted(vals)
    if len(s) == 1:
        return float(s[0])
    k = (len(s) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    if f == c:
        return float(s[f])
    return float(s[f] + (k - f) * (s[c] - s[f]))


def calc_rtt_stats(rtts_ms: List[float], total_sent: int) -> Dict[str, Any]:
    """Compute packet loss and RTT distribution metrics (min/p50/avg/p95/p99/max/stdev)."""
    recv = len(rtts_ms)
    loss_pct = round((1.0 - recv / total_sent) * 100.0, 2) if total_sent > 0 else 0.0
    if not rtts_ms:
        return {
            "sent": total_sent,
            "recv": 0,
            "loss_pct": 100.0,
            "min_ms": None,
            "p50_ms": None,
            "avg_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
            "stdev_ms": None,
        }
    return {
        "sent": total_sent,
        "recv": recv,
        "loss_pct": loss_pct,
        "min_ms": round(min(rtts_ms), 2),
        "p50_ms": round(percentile(rtts_ms, 50), 2),
        "avg_ms": round(statistics.mean(rtts_ms), 2),
        "p95_ms": round(percentile(rtts_ms, 95), 2),
        "p99_ms": round(percentile(rtts_ms, 99), 2),
        "max_ms": round(max(rtts_ms), 2),
        "stdev_ms": round(statistics.stdev(rtts_ms), 2) if len(rtts_ms) > 1 else 0.0,
    }


def build_60fps_frame_sizes(target_mbps: float, num_frames: int = 180, fps: int = 60) -> List[int]:
    """Build deterministic H.265-like frame byte sizes (1 I-frame every 60 frames = 3x P-frame)."""
    duration_s = num_frames / float(fps)
    total_bytes = int(target_mbps * 1_000_000 / 8.0 * duration_s)
    weights = [3.0 if (i % 60 == 0) else 1.0 for i in range(num_frames)]
    wsum = sum(weights)
    return [max(256, int(total_bytes * (w / wsum))) for w in weights]


def calc_video_stats(
    frame_records: List[Tuple[int, int, int, int, float]],
    target_mbps: float,
    total_frames: int,
    fps: int = 60,
    total_pkts_sent: Optional[int] = None,
    total_pkts_recv: Optional[int] = None,
    app_dropped_frames: int = 0,
) -> Dict[str, Any]:
    """Compute clock-skew-free 60fps video delivery, inter-frame gap stutter/freeze, and ACK RTT stats.

    frame_records: list of (frame_id, send_ts_us, recv_ts_us, payload_bytes, ack_rtt_ms)
                   ordered by receiver completion time.
    """
    expected_gap_ms = 1000.0 / float(fps)
    completed = len(frame_records)
    delivery_pct = round((completed / float(total_frames)) * 100.0, 2) if total_frames > 0 else 0.0
    total_bytes = sum(r[3] for r in frame_records)

    if completed >= 2:
        dur_s = max((frame_records[-1][2] - frame_records[0][2]) / 1_000_000.0, 0.05)
        achieved_mbps = round((total_bytes * 8.0 / dur_s / 1_000_000.0), 2)
    else:
        achieved_mbps = 0.0

    gaps_ms: List[float] = []
    jitters_ms: List[float] = []
    for idx in range(1, completed):
        gap = (frame_records[idx][2] - frame_records[idx - 1][2]) / 1000.0
        gaps_ms.append(gap)
        jitters_ms.append(abs(gap - expected_gap_ms))

    stutter_gt33_cnt = sum(1 for g in gaps_ms if g > 33.3)
    freeze_gt50_cnt = sum(1 for g in gaps_ms if g > 50.0)
    stutter_gt33_pct = round((stutter_gt33_cnt / len(gaps_ms)) * 100.0, 2) if gaps_ms else 0.0

    ack_rtts = [r[4] for r in frame_records if r[4] is not None and r[4] >= 0]

    pkt_loss_pct = None
    if total_pkts_sent and total_pkts_sent > 0 and total_pkts_recv is not None:
        pkt_loss_pct = round(max(0.0, (1.0 - total_pkts_recv / float(total_pkts_sent)) * 100.0), 2)

    return {
        "target_mbps": target_mbps,
        "achieved_mbps": achieved_mbps,
        "frames_sent": total_frames,
        "frames_completed": completed,
        "frame_delivery_pct": delivery_pct,
        "app_dropped_frames": app_dropped_frames,
        "pkt_loss_pct": pkt_loss_pct,
        "stutter_gt33ms_cnt": stutter_gt33_cnt,
        "stutter_gt33ms_pct": stutter_gt33_pct,
        "freeze_gt50ms_cnt": freeze_gt50_cnt,
        "jitter_p95_ms": round(percentile(jitters_ms, 95), 2) if jitters_ms else None,
        "jitter_max_ms": round(max(jitters_ms), 2) if jitters_ms else None,
        "gap_max_ms": round(max(gaps_ms), 2) if gaps_ms else None,
        "frame_rtt_p50_ms": round(percentile(ack_rtts, 50), 2) if ack_rtts else None,
        "frame_rtt_p95_ms": round(percentile(ack_rtts, 95), 2) if ack_rtts else None,
        "frame_rtt_max_ms": round(max(ack_rtts), 2) if ack_rtts else None,
    }


def classify_verdict(res: Dict[str, Any]) -> str:
    """Assign a concise Chinese suitability rating for remote desktop streaming."""
    status = res.get("status")
    if status == "blocked":
        return "不可用 (NAT/网络阻断)"
    if status == "skipped":
        return "已跳过"
    if status != "ok":
        return "测试异常"

    max_bw = res.get("max_bw_mbps") or 0.0
    rtt_p95 = (res.get("rtt") or {}).get("p95_ms") or 9999.0
    videos = res.get("video") or {}

    v30 = videos.get("30") or videos.get(30)
    v15 = videos.get("15") or videos.get(15)
    v3 = videos.get("3") or videos.get(3)

    if v30 and v30.get("frame_delivery_pct", 0) >= 99.0 and v30.get("stutter_gt33ms_pct", 100) <= 5.0 and max_bw >= 35.0 and rtt_p95 <= 75.0:
        return "30Mbps+ 原画推荐"
    if v30 and v30.get("frame_delivery_pct", 0) >= 95.0 and max_bw >= 25.0:
        return "15~30Mbps 高清可用"
    if v15 and v15.get("frame_delivery_pct", 0) >= 95.0 and v15.get("stutter_gt33ms_pct", 100) <= 10.0 and rtt_p95 <= 80.0:
        return "15Mbps 流畅"
    if v3 and v3.get("frame_delivery_pct", 0) >= 98.0 and v3.get("stutter_gt33ms_pct", 100) <= 5.0:
        return "3Mbps 保底可用"
    return "高抖动/带宽受限"
