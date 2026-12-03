"""Self-hosted Hysteria2 UDP relay benchmark via ephemeral local mihomo sandbox."""

import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from typing import Any, Dict, Optional

from bench.config import BenchConfig, resolve_relay_password
from bench.metrics import classify_verdict
from bench.net import (
    finish_remote,
    free_local_port,
    read_remote_until,
    run_remote_script,
)
from bench.proto import run_udp_client_suite
from bench.schemes.relay_trojan import build_remote_socks_stun_script


def run(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    scheme_id = "relay-hy2-udp"
    scheme_name = f"{cfg.relay_label} 中转 (Hysteria2 UDP)"

    if not cfg.relay_host:
        res = {"id": scheme_id, "name": scheme_name, "status": "skipped", "reason": "relay_host not configured"}
        res["verdict"] = classify_verdict(res)
        return res

    mihomo_bin = shutil.which("mihomo") or "/usr/local/bin/mihomo"
    if not os.path.exists(mihomo_bin):
        res = {"id": scheme_id, "name": scheme_name, "status": "skipped", "reason": "Local mihomo binary not found"}
        res["verdict"] = classify_verdict(res)
        return res

    try:
        pw = resolve_relay_password(cfg)
    except Exception as exc:
        res = {"id": scheme_id, "name": scheme_name, "status": "skipped", "reason": f"Failed to read relay password: {exc}"}
        res["verdict"] = classify_verdict(res)
        return res

    if not pw:
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "skipped",
            "reason": f"Relay password not set in ${cfg.relay_password_env} or relay_password_cmd",
        }
        res["verdict"] = classify_verdict(res)
        return res

    local_iface = baseline["local"].get("name") or "en0"
    tmpdir = tempfile.mkdtemp(prefix="p2p_hy2_")
    socks_port = free_local_port(socket.AF_INET, socket.SOCK_STREAM)
    cfg_path = os.path.join(tmpdir, "config.yaml")
    mihomo_proc = None
    remote_proc = None
    tcp_ctl = None
    udp_sock = None

    try:
        sni = cfg.relay_sni or cfg.relay_host
        cfg_text = (
            f"mixed-port: {socks_port}\n"
            f"bind-address: 127.0.0.1\n"
            f"mode: global\n"
            f"log-level: warning\n"
            f"ipv6: false\n"
            f"proxies:\n"
            f"  - name: hy2-relay\n"
            f"    type: hysteria2\n"
            f"    server: {cfg.relay_host}\n"
            f"    port: {cfg.relay_port}\n"
            f"    password: \"{pw}\"\n"
            f"    sni: {sni}\n"
            f"    skip-cert-verify: true\n"
            f"    alpn: [h3]\n"
            f"    interface-name: {local_iface}\n"
            f"    udp: true\n"
            f"proxy-groups:\n"
            f"  - name: GLOBAL\n"
            f"    type: select\n"
            f"    proxies: [hy2-relay]\n"
        )
        fd = os.open(cfg_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(cfg_text)
        del pw

        mihomo_proc = subprocess.Popen(
            [mihomo_bin, "-d", tmpdir],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        ready = False
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if mihomo_proc.poll() is not None:
                out = mihomo_proc.stdout.read() if mihomo_proc.stdout else ""
                raise RuntimeError(f"temp mihomo exited early: {out[-300:]}")
            try:
                probe = socket.create_connection(("127.0.0.1", socks_port), timeout=0.5)
                probe.close()
                ready = True
                break
            except OSError:
                time.sleep(0.15)
        if not ready:
            raise RuntimeError("temp mihomo failed to open SOCKS5 port within 10s")

        remote_script = build_remote_socks_stun_script(cfg)
        remote_proc = run_remote_script(cfg.peer_ssh, remote_script)
        line, logs = read_remote_until(remote_proc, "STUN_READY ", timeout_s=25.0)
        if not line:
            raise RuntimeError(f"remote SOCKS5 STUN failed: {logs}")
        parts = line.split(" ", 3)
        eip, eport_s = parts[1], parts[2]
        chains = json.loads(parts[3]) if len(parts) > 3 else []
        if eip == "None" or eport_s == "None":
            raise RuntimeError("remote STUN returned None")
        eport = int(eport_s)

        tcp_ctl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_ctl.settimeout(6.0)
        tcp_ctl.connect(("127.0.0.1", socks_port))
        tcp_ctl.sendall(b"\x05\x01\x00")
        assert tcp_ctl.recv(2) == b"\x05\x00"
        tcp_ctl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        resp = tcp_ctl.recv(64)
        assert resp[1] == 0x00
        bnd_ip = "127.0.0.1" if socket.inet_ntoa(resp[4:8]) == "0.0.0.0" else socket.inet_ntoa(resp[4:8])
        bnd_port = struct.unpack("!H", resp[8:10])[0]

        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
        s5_hdr = b"\x00\x00\x00\x01" + socket.inet_aton(eip) + struct.pack("!H", eport)

        def send_fn(b: bytes) -> None:
            udp_sock.sendto(s5_hdr + b, (bnd_ip, bnd_port))

        def recv_fn(timeout_s: float) -> Optional[bytes]:
            udp_sock.settimeout(max(0.0, timeout_s))
            try:
                p, _ = udp_sock.recvfrom(4096)
                off = 10 if p[3] == 1 else (22 if p[3] == 4 else 4 + 1 + p[4] + 2)
                return p[off:]
            except (socket.timeout, BlockingIOError):
                return None

        metrics = run_udp_client_suite(
            send_fn,
            recv_fn,
            video_rates=list(cfg.video_rates_relay),
            bw_seconds=cfg.bw_seconds,
            bw_target_mbps=15.0,
        )
        finish_remote(remote_proc, timeout_s=15.0)
        remote_proc = None
        chain_label = chains[0] if chains else "relay"
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "ok",
            "transport": "Hysteria2-UDP/QUIC",
            "remote_chains": chains,
            "path_note": f"本机({local_iface}) -> Hysteria2({cfg.relay_host}:{cfg.relay_port}) -> hairpin -> Peer({chain_label})",
            **metrics,
        }
        res["verdict"] = classify_verdict(res)
        return res
    except Exception as exc:
        if remote_proc is not None:
            finish_remote(remote_proc, timeout_s=5.0)
        res = {"id": scheme_id, "name": scheme_name, "status": "error", "reason": str(exc)}
        res["verdict"] = classify_verdict(res)
        return res
    finally:
        if udp_sock is not None:
            udp_sock.close()
        if tcp_ctl is not None:
            tcp_ctl.close()
        if mihomo_proc is not None and mihomo_proc.poll() is None:
            mihomo_proc.terminate()
            try:
                mihomo_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                mihomo_proc.kill()
                mihomo_proc.wait()
        shutil.rmtree(tmpdir, ignore_errors=True)
