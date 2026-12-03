"""Direct IPv6 P2P TCP with application-level stale P-frame drop (anti-bufferbloat)."""

from typing import Any, Dict

from bench.config import BenchConfig
from bench.schemes.ipv6_tcp import run_ipv6_tcp_variant


def run(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    return run_ipv6_tcp_variant(
        baseline=baseline,
        cfg=cfg,
        scheme_id="ipv6-p2p-tcp-drop",
        scheme_name="IPv6 P2P 直连 TCP (防膨胀丢旧帧模式)",
        drop_stale_pframes=True,
    )
