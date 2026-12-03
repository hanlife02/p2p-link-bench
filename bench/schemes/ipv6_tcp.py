"""Direct IPv6 P2P TCP benchmark via physical NIC (IPV6_BOUND_IF)."""

import socket
from typing import Any, Dict, List, Optional

from bench.config import BenchConfig
from bench.metrics import classify_verdict
from bench.net import (
    bind_socket_to_iface,
    finish_remote,
    free_local_port,
    run_remote_script,
    set_tcp_low_latency,
)
from bench.proto import REMOTE_TCP_HANDLER_SNIPPET, run_tcp_client_suite


def run_ipv6_tcp_variant(
    baseline: Dict[str, Any],
    cfg: BenchConfig,
    scheme_id: str,
    scheme_name: str,
    drop_stale_pframes: bool,
    video_rates: Optional[List[float]] = None,
) -> Dict[str, Any]:
    rates = video_rates if video_rates is not None else list(cfg.video_rates_p2p)
    local_env = baseline["local"]
    remote_env = baseline["remote"]
    local_v6 = local_env.get("ipv6_secured") or local_env.get("ipv6_temp")
    local_iface = local_env.get("name")
    remote_iface = remote_env.get("name")
    if not local_v6 or not remote_iface or not local_iface:
        res = {"id": scheme_id, "name": scheme_name, "status": "blocked", "reason": "Missing physical IPv6 address"}
        res["verdict"] = classify_verdict(res)
        return res

    port = free_local_port(socket.AF_INET6, socket.SOCK_STREAM)
    srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bind_socket_to_iface(srv, socket.AF_INET6, local_iface)
    srv.bind(("::", port))
    srv.listen(2)
    srv.settimeout(12.0)

    remote_script = f"""
import signal, socket, struct
signal.alarm(90)
{REMOTE_TCP_HANDLER_SNIPPET}

iface = {remote_iface!r}
idx = socket.if_nametoindex(iface)
tc = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
try:
    tc.setsockopt(socket.IPPROTO_IPV6, 125, struct.pack("I", idx))
    tc.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    tc.settimeout(12.0)
    tc.connect(({local_v6!r}, {port}))
    serve_tcp_bench(tc)
finally:
    tc.close()
"""
    proc = run_remote_script(cfg.peer_ssh, remote_script)
    try:
        conn, caddr = srv.accept()
        set_tcp_low_latency(conn, lowat=8192 if drop_stale_pframes else 16384)
        metrics = run_tcp_client_suite(
            conn,
            video_rates=rates,
            drop_stale_pframes=drop_stale_pframes,
            bw_seconds=cfg.bw_seconds,
        )
        conn.close()
        finish_remote(proc, timeout_s=15.0)
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "ok",
            "transport": "TCP/IPv6",
            "path_note": f"直连 P2P IPv6 ({remote_iface} -> {local_iface}，对端实见 {caddr[0]})",
            "peer_observed_ip": caddr[0],
            **metrics,
        }
        res["verdict"] = classify_verdict(res)
        return res
    except Exception as exc:
        extra = finish_remote(proc, timeout_s=5.0)
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "error",
            "reason": str(exc),
            "remote_logs": extra[-5:],
        }
        res["verdict"] = classify_verdict(res)
        return res
    finally:
        srv.close()


def run(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    return run_ipv6_tcp_variant(
        baseline=baseline,
        cfg=cfg,
        scheme_id="ipv6-p2p-tcp",
        scheme_name="IPv6 P2P 直连 TCP (标准低延迟)",
        drop_stale_pframes=False,
    )
