"""Direct IPv4 P2P UDP hole-punching benchmark (STUN + port prediction fanout via IP_BOUND_IF)."""

import os
import socket
import struct
import time
from typing import Any, Dict, Optional

from bench.config import BenchConfig
from bench.metrics import classify_verdict
from bench.net import (
    bind_socket_to_iface,
    finish_remote,
    parse_stun_mapped,
    read_remote_until,
    resolve_a_via_dns,
    run_remote_script,
)
from bench.proto import REMOTE_UDP_HANDLER_SNIPPET, run_udp_client_suite


def _stun_from_sock(s: socket.socket, stun_ip: str, port: int = 3478):
    s.settimeout(1.5)
    for _ in range(2):
        txid = os.urandom(12)
        s.sendto(struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + txid, (stun_ip, port))
        try:
            pkt, _ = s.recvfrom(2048)
            if len(pkt) >= 20 and pkt[8:20] == txid:
                mapped = parse_stun_mapped(pkt)
                if mapped[0]:
                    return mapped
        except socket.timeout:
            pass
    return None, None


def run(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    scheme_id = "ipv4-p2p-udp"
    scheme_name = "IPv4 P2P 直连 UDP (STUN 打洞)"

    local_env = baseline["local"]
    remote_env = baseline["remote"]
    local_iface = local_env.get("name")
    remote_iface = remote_env.get("name")
    local_nat = (local_env.get("stun") or {}).get("nat_type", "Unknown")
    remote_nat = (remote_env.get("stun") or {}).get("nat_type", "Unknown")

    stun_ip = (
        resolve_a_via_dns(cfg.stun_host, iface_name=local_iface, dns_ip=cfg.dns_resolver)
        or resolve_a_via_dns("stun.miwifi.com", iface_name=local_iface, dns_ip=cfg.dns_resolver)
    )
    if not stun_ip or not local_iface or not remote_iface:
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "blocked",
            "local_nat": local_nat,
            "remote_nat": remote_nat,
            "reason": "Missing physical IPv4 interface or STUN server IP",
        }
        res["verdict"] = classify_verdict(res)
        return res

    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    bind_socket_to_iface(u, socket.AF_INET, local_iface)
    u.bind(("0.0.0.0", 0))

    local_ext_ip, local_ext_port = _stun_from_sock(u, stun_ip, 3478)
    if not local_ext_ip or not local_ext_port:
        u.close()
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "blocked",
            "local_nat": local_nat,
            "remote_nat": remote_nat,
            "reason": "Local STUN probe timed out",
        }
        res["verdict"] = classify_verdict(res)
        return res

    remote_script = f"""
import os, signal, socket, struct, time
signal.alarm(90)
{REMOTE_UDP_HANDLER_SNIPPET}

iface = {remote_iface!r}
idx = socket.if_nametoindex(iface)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    u.setsockopt(socket.IPPROTO_IP, 25, struct.pack("I", idx))
    u.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    u.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
    u.bind(("0.0.0.0", 0))
    u.settimeout(1.5)

    ext_ip = ext_port = None
    for _ in range(2):
        txid = os.urandom(12)
        u.sendto(struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + txid, ({stun_ip!r}, 3478))
        try:
            pkt, _ = u.recvfrom(2048)
            if len(pkt) >= 20 and pkt[8:20] == txid:
                pos = 20
                while pos + 4 <= len(pkt):
                    at, al = struct.unpack("!HH", pkt[pos:pos+4])
                    val = pkt[pos+4:pos+4+al]
                    if at == 0x0020 and al >= 8 and val[1] == 0x01:
                        ext_ip = socket.inet_ntoa(struct.pack("!I", struct.unpack("!I", val[4:8])[0] ^ 0x2112A442))
                        ext_port = struct.unpack("!H", val[2:4])[0] ^ 0x2112
                        break
                    pos += 4 + ((al + 3) // 4) * 4
                if ext_ip:
                    break
        except socket.timeout:
            pass

    print(f"REMOTE_STUN {{ext_ip}} {{ext_port}}", flush=True)
    if not ext_ip or not ext_port:
        raise SystemExit(0)

    punched_addr = None
    u.settimeout(0.08)
    for _ in range(20):
        for off in (0, 1, -1, 2, -2, 3, -3, 4, -4):
            tp = {local_ext_port} + off
            if 1 <= tp <= 65535:
                u.sendto(b"PUNCH_V4_R2L", ({local_ext_ip!r}, tp))
        t0 = time.time()
        while time.time() - t0 < 0.08:
            try:
                d, a = u.recvfrom(2048)
                if d.startswith(b"PUNCH_V4_"):
                    punched_addr = a
                    u.sendto(b"PUNCH_V4_ACK", a)
                    break
            except socket.timeout:
                pass
        if punched_addr:
            break

    print(f"REMOTE_PUNCH {{punched_addr}}", flush=True)
    if punched_addr:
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
        line, logs = read_remote_until(proc, "REMOTE_STUN ", timeout_s=20.0)
        if not line:
            raise RuntimeError(f"remote STUN failed: {logs}")
        parts = line.split()
        rem_ext_ip, rem_ext_port_s = parts[1], parts[2]
        if rem_ext_ip == "None" or rem_ext_port_s == "None":
            finish_remote(proc, timeout_s=5.0)
            res = {
                "id": scheme_id,
                "name": scheme_name,
                "status": "blocked",
                "local_nat": local_nat,
                "remote_nat": remote_nat,
                "reason": "Remote STUN probe failed",
            }
            res["verdict"] = classify_verdict(res)
            return res

        rem_ext_port = int(rem_ext_port_s)
        peer = None
        u.settimeout(0.08)
        for _ in range(20):
            for off in (0, 1, -1, 2, -2, 3, -3, 4, -4):
                tp = rem_ext_port + off
                if 1 <= tp <= 65535:
                    u.sendto(b"PUNCH_V4_L2R", (rem_ext_ip, tp))
            t0 = time.time()
            while time.time() - t0 < 0.08:
                try:
                    d, a = u.recvfrom(2048)
                    if d.startswith(b"PUNCH_V4_"):
                        peer = a
                        u.sendto(b"PUNCH_V4_ACK", a)
                        break
                except socket.timeout:
                    pass
            if peer:
                break

        if not peer:
            finish_remote(proc, timeout_s=8.0)
            res = {
                "id": scheme_id,
                "name": scheme_name,
                "status": "blocked",
                "transport": "UDP/IPv4",
                "local_nat": local_nat,
                "remote_nat": remote_nat,
                "local_stun": f"{local_ext_ip}:{local_ext_port}",
                "remote_stun": f"{rem_ext_ip}:{rem_ext_port}",
                "path_note": f"双端对称 NAT4 打洞阻断 (Local={local_nat}, Remote={remote_nat})",
                "reason": "Simultaneous STUN + ±4 port-prediction punch timed out (Symmetric NAT4 on both sides)",
            }
            res["verdict"] = classify_verdict(res)
            return res

        read_remote_until(proc, "REMOTE_PUNCH", timeout_s=5.0)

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
            "transport": "UDP/IPv4",
            "local_nat": local_nat,
            "remote_nat": remote_nat,
            "path_note": f"IPv4 P2P 打洞直连 ({peer[0]}:{peer[1]})",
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
