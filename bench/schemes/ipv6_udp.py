"""Direct IPv6 P2P UDP benchmark via physical NIC (IPV6_BOUND_IF)."""

import socket
import time
from typing import Any, Dict, Optional

from bench.config import BenchConfig
from bench.metrics import classify_verdict
from bench.net import (
    bind_socket_to_iface,
    finish_remote,
    free_local_port,
    read_remote_until,
    run_remote_script,
)
from bench.proto import REMOTE_UDP_HANDLER_SNIPPET, run_udp_client_suite


def run(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    scheme_id = "ipv6-p2p-udp"
    scheme_name = "IPv6 P2P 直连 UDP"

    local_env = baseline["local"]
    remote_env = baseline["remote"]
    local_v6 = local_env.get("ipv6_secured") or local_env.get("ipv6_temp")
    local_iface = local_env.get("name")
    remote_iface = remote_env.get("name")
    if not local_v6 or not remote_iface or not local_iface:
        res = {"id": scheme_id, "name": scheme_name, "status": "blocked", "reason": "Missing physical IPv6 address"}
        res["verdict"] = classify_verdict(res)
        return res

    port = free_local_port(socket.AF_INET6, socket.SOCK_DGRAM)
    u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    bind_socket_to_iface(u, socket.AF_INET6, local_iface)
    u.bind((local_v6, port))

    remote_script = f"""
import signal, socket, struct, time
signal.alarm(90)
{REMOTE_UDP_HANDLER_SNIPPET}

iface = {remote_iface!r}
idx = socket.if_nametoindex(iface)
u = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
try:
    u.setsockopt(socket.IPPROTO_IPV6, 125, struct.pack("I", idx))
    u.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
    u.bind(("::", 0))
    print("REMOTE_READY", flush=True)
    target = ({local_v6!r}, {port})
    for _ in range(6):
        u.sendto(b"HELLO_V6_P2P", target)
        time.sleep(0.05)
    print("REMOTE_HELLO_DONE", flush=True)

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
    try:
        line, logs = read_remote_until(proc, "REMOTE_READY", timeout_s=20.0)
        if not line:
            raise RuntimeError(f"remote not ready: {logs}")

        peer = None
        u.settimeout(0.5)
        deadline = time.time() + 5.0
        while time.time() < deadline:
            try:
                d, a = u.recvfrom(2048)
                if d == b"HELLO_V6_P2P":
                    peer = a
                    break
            except socket.timeout:
                pass
        if not peer:
            finish_remote(proc, timeout_s=5.0)
            res = {"id": scheme_id, "name": scheme_name, "status": "blocked", "reason": "No IPv6 UDP HELLO received from remote"}
            res["verdict"] = classify_verdict(res)
            return res

        read_remote_until(proc, "REMOTE_HELLO_DONE", timeout_s=5.0)

        def send_fn(b: bytes) -> None:
            u.sendto(b, peer)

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
            video_rates=list(cfg.video_rates_p2p),
            bw_seconds=cfg.bw_seconds,
            bw_target_mbps=55.0,
        )
        finish_remote(proc, timeout_s=15.0)
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "ok",
            "transport": "UDP/IPv6",
            "path_note": f"直连 P2P IPv6 ({remote_iface} -> {local_iface}，对端实见 {peer[0]}:{peer[1]})",
            "peer_observed_ip": peer[0],
            **metrics,
        }
        res["verdict"] = classify_verdict(res)
        return res
    except Exception as exc:
        finish_remote(proc, timeout_s=5.0)
        res = {"id": scheme_id, "name": scheme_name, "status": "error", "reason": str(exc)}
        res["verdict"] = classify_verdict(res)
        return res
    finally:
        u.close()
