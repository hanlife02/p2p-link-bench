"""Tailscale mesh transport benchmarks (TCP & UDP across 100.x IPs, reporting Direct vs DERP)."""

import socket
from typing import Any, Dict, List, Optional

from bench.config import BenchConfig
from bench.metrics import classify_verdict
from bench.net import (
    finish_remote,
    free_local_port,
    get_tailscale_status,
    read_remote_until,
    run_remote_script,
    set_tcp_low_latency,
)
from bench.proto import (
    REMOTE_TCP_HANDLER_SNIPPET,
    REMOTE_UDP_HANDLER_SNIPPET,
    run_tcp_client_suite,
    run_udp_client_suite,
)


def _tailscale_ips(baseline: Dict[str, Any]):
    ts = baseline.get("tailscale") or {}
    if not ts.get("available") or not ts.get("peer"):
        return None, None, "Tailscale peer not found"
    peer = ts["peer"]
    if not peer.get("online"):
        return None, None, "Tailscale peer is offline"
    self_ips = (ts.get("self") or {}).get("ips") or []
    local_v4 = next((x for x in self_ips if "." in x), None)
    peer_v4 = peer.get("ipv4")
    if not local_v4 or not peer_v4:
        return None, None, "Missing Tailscale IPv4"
    return local_v4, peer_v4, None


def run_tcp(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    scheme_id = "tailscale-tcp"
    scheme_name = "Tailscale 虚拟组网 (TCP)"

    local_ts_ip, peer_ts_ip, err = _tailscale_ips(baseline)
    if err:
        res = {"id": scheme_id, "name": scheme_name, "status": "blocked", "reason": err}
        res["verdict"] = classify_verdict(res)
        return res

    is_derp = str((baseline.get("tailscale", {}).get("peer") or {}).get("mode", "")).startswith("DERP")
    video_rates: List[float] = [1, 3] if is_derp else list(cfg.video_rates_p2p)
    num_rtt = 20 if is_derp else 40
    num_frames = 120 if is_derp else 180

    port = free_local_port(socket.AF_INET, socket.SOCK_STREAM)
    remote_script = f"""
import signal, socket
signal.alarm(90)
{REMOTE_TCP_HANDLER_SNIPPET}

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    srv.bind(({peer_ts_ip!r}, {port}))
    srv.listen(2)
    srv.settimeout(25.0)
    print("TS_TCP_READY", flush=True)
    conn, _ = srv.accept()
    try:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        serve_tcp_bench(conn)
    finally:
        conn.close()
finally:
    srv.close()
"""
    proc = run_remote_script(cfg.peer_ssh, remote_script)
    s = None
    try:
        line, logs = read_remote_until(proc, "TS_TCP_READY", timeout_s=20.0)
        if not line:
            raise RuntimeError(f"Tailscale TCP listener not ready: {logs}")

        s = socket.create_connection((peer_ts_ip, port), timeout=20.0)
        set_tcp_low_latency(s, lowat=65536)
        metrics = run_tcp_client_suite(
            s,
            video_rates=video_rates,
            drop_stale_pframes=False,
            num_rtt=num_rtt,
            num_frames=num_frames,
            bw_seconds=cfg.bw_seconds,
            sock_timeout=25.0,
        )
        ts_live = (get_tailscale_status(peer_hint=cfg.peer_ssh, peer_ip=cfg.peer_tailscale_ip).get("peer") or {})
        s.close()
        s = None
        finish_remote(proc, timeout_s=15.0)
        ts_mode = ts_live.get("mode") or "unknown"
        cur_addr = ts_live.get("cur_addr") or ""
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "ok",
            "transport": "TCP/Tailscale",
            "tailscale_mode": ts_mode,
            "cur_addr": cur_addr,
            "path_note": f"Tailscale {ts_mode}" + (f" ({cur_addr})" if cur_addr else f" -> {peer_ts_ip}"),
            **metrics,
        }
        res["verdict"] = classify_verdict(res)
        return res
    except Exception as exc:
        if s is not None:
            s.close()
        extra = finish_remote(proc, timeout_s=5.0)
        res = {"id": scheme_id, "name": scheme_name, "status": "error", "reason": str(exc), "remote_logs": extra[-5:]}
        res["verdict"] = classify_verdict(res)
        return res


def run_udp(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    scheme_id = "tailscale-udp"
    scheme_name = "Tailscale 虚拟组网 (UDP)"

    local_ts_ip, peer_ts_ip, err = _tailscale_ips(baseline)
    if err:
        res = {"id": scheme_id, "name": scheme_name, "status": "blocked", "reason": err}
        res["verdict"] = classify_verdict(res)
        return res

    is_derp = str((baseline.get("tailscale", {}).get("peer") or {}).get("mode", "")).startswith("DERP")
    video_rates: List[float] = [1, 3] if is_derp else list(cfg.video_rates_p2p)
    num_rtt = 20 if is_derp else 40
    num_frames = 120 if is_derp else 180
    bw_target = 10.0 if is_derp else 35.0

    port = free_local_port(socket.AF_INET, socket.SOCK_DGRAM)
    remote_script = f"""
import signal, socket
signal.alarm(90)
{REMOTE_UDP_HANDLER_SNIPPET}

u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
u.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
try:
    u.bind(({peer_ts_ip!r}, {port}))
    print("TS_UDP_READY", flush=True)

    def send_fn(b, addr):
        u.sendto(b, addr)

    def recv_fn(timeout_s):
        u.settimeout(max(0.0, timeout_s))
        try:
            d, a = u.recvfrom(4096)
            return d, a
        except (socket.timeout, BlockingIOError):
            return None, None

    serve_udp_bench(send_fn, recv_fn)
finally:
    u.close()
"""
    proc = run_remote_script(cfg.peer_ssh, remote_script)
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    try:
        line, logs = read_remote_until(proc, "TS_UDP_READY", timeout_s=20.0)
        if not line:
            raise RuntimeError(f"Tailscale UDP not ready: {logs}")

        u.bind((local_ts_ip, 0))
        target = (peer_ts_ip, port)

        def send_fn(b: bytes) -> None:
            u.sendto(b, target)

        def recv_fn(timeout_s: float) -> Optional[bytes]:
            u.settimeout(max(0.0, timeout_s))
            try:
                d, _a = u.recvfrom(4096)
                return d
            except (socket.timeout, BlockingIOError):
                return None

        metrics = run_udp_client_suite(
            send_fn,
            recv_fn,
            video_rates=video_rates,
            num_rtt=num_rtt,
            num_frames=num_frames,
            bw_seconds=cfg.bw_seconds,
            bw_target_mbps=bw_target,
        )
        ts_live = (get_tailscale_status(peer_hint=cfg.peer_ssh, peer_ip=cfg.peer_tailscale_ip).get("peer") or {})
        finish_remote(proc, timeout_s=15.0)
        ts_mode = ts_live.get("mode") or "unknown"
        cur_addr = ts_live.get("cur_addr") or ""
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "ok",
            "transport": "UDP/Tailscale",
            "tailscale_mode": ts_mode,
            "cur_addr": cur_addr,
            "path_note": f"Tailscale {ts_mode}" + (f" ({cur_addr})" if cur_addr else f" -> {peer_ts_ip}"),
            **metrics,
        }
        res["verdict"] = classify_verdict(res)
        return res
    except Exception as exc:
        extra = finish_remote(proc, timeout_s=5.0)
        res = {"id": scheme_id, "name": scheme_name, "status": "error", "reason": str(exc), "remote_logs": extra[-5:]}
        res["verdict"] = classify_verdict(res)
        return res
    finally:
        u.close()
