"""Self-hosted BBR Trojan TCP relay benchmark."""

import hashlib
import json
import socket
import ssl
import struct
from typing import Any, Dict, Optional

from bench.config import BenchConfig, resolve_relay_password
from bench.metrics import classify_verdict
from bench.net import (
    bind_socket_to_iface,
    finish_remote,
    read_remote_until,
    run_remote_script,
    set_tcp_low_latency,
)
from bench.proto import REMOTE_UDP_HANDLER_SNIPPET, run_udp_client_suite


def build_remote_socks_stun_script(cfg: BenchConfig) -> str:
    """Build parameterized Python 3.9 worker for remote SOCKS5 UDP + STUN hairpinning."""
    return f"""
import http.client, json, os, signal, socket, struct
signal.alarm(90)
{REMOTE_UDP_HANDLER_SNIPPET}

SOCKS_PORT = {cfg.peer_socks_port}
STUN_HOST = {cfg.stun_host!r}
MIHOMO_SOCK = {cfg.peer_mihomo_sock!r}

def parse_stun(data):
    pos = 20
    while pos + 4 <= len(data):
        at, al = struct.unpack("!HH", data[pos:pos+4])
        val = data[pos+4:pos+4+al]
        if at == 0x0020 and al >= 8 and val[1] == 0x01:
            return socket.inet_ntoa(struct.pack("!I", struct.unpack("!I", val[4:8])[0] ^ 0x2112A442)), struct.unpack("!H", val[2:4])[0] ^ 0x2112
        pos += 4 + ((al + 3) // 4) * 4
    return None, None

tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    tcp.settimeout(6)
    tcp.connect(("127.0.0.1", SOCKS_PORT))
    tcp.sendall(b"\\x05\\x01\\x00")
    assert tcp.recv(2) == b"\\x05\\x00"
    tcp.sendall(b"\\x05\\x03\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00")
    resp = tcp.recv(64)
    assert resp[1] == 0x00
    bnd_ip = "127.0.0.1" if socket.inet_ntoa(resp[4:8]) == "0.0.0.0" else socket.inet_ntoa(resp[4:8])
    bnd_port = struct.unpack("!H", resp[8:10])[0]

    udp.settimeout(3.0)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2 * 1024 * 1024)
    host_b = STUN_HOST.encode("ascii")
    hdr = b"\\x00\\x00\\x00\\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", 3478)
    eip = eport = None
    for _ in range(3):
        stun = struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + os.urandom(12)
        udp.sendto(hdr + stun, (bnd_ip, bnd_port))
        try:
            pkt, _ = udp.recvfrom(2048)
            off = 10 if pkt[3] == 1 else (22 if pkt[3] == 4 else 4 + 1 + pkt[4] + 2)
            eip, eport = parse_stun(pkt[off:])
            if eip:
                break
        except socket.timeout:
            pass

    chains = []
    if MIHOMO_SOCK:
        try:
            class UnixConn(http.client.HTTPConnection):
                def __init__(self, sp): super().__init__("localhost"); self.sp = sp
                def connect(self): self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); self.sock.connect(self.sp)
            c = UnixConn(MIHOMO_SOCK)
            c.request("GET", "/connections")
            for cn in json.loads(c.getresponse().read().decode("utf-8")).get("connections", []):
                m = cn.get("metadata", {{}})
                if m.get("network") == "udp" and m.get("host") == STUN_HOST:
                    chains = cn.get("chains", [])
        except Exception:
            pass

    print("STUN_READY " + str(eip) + " " + str(eport) + " " + json.dumps(chains, ensure_ascii=False), flush=True)
    if not eip or not eport:
        raise SystemExit(0)

    def send_fn(b, addr):
        udp.sendto(addr + b, (bnd_ip, bnd_port))

    def recv_fn(timeout_s):
        udp.settimeout(max(0.0, timeout_s))
        try:
            p, _ = udp.recvfrom(4096)
            o = 10 if p[3] == 1 else (22 if p[3] == 4 else 4 + 1 + p[4] + 2)
            return p[o:], p[:o]
        except (socket.timeout, BlockingIOError):
            return None, None

    serve_udp_bench(send_fn, recv_fn)
finally:
    udp.close()
    tcp.close()
"""


def run(baseline: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    scheme_id = "relay-trojan-tcp"
    scheme_name = f"{cfg.relay_label} 中转 (BBR Trojan TCP)"

    if not cfg.relay_host:
        res = {"id": scheme_id, "name": scheme_name, "status": "skipped", "reason": "relay_host not configured"}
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

    local_iface = baseline["local"].get("name")
    remote_script = build_remote_socks_stun_script(cfg)
    proc = run_remote_script(cfg.peer_ssh, remote_script)
    tls_sock = None
    try:
        line, logs = read_remote_until(proc, "STUN_READY ", timeout_s=25.0)
        if not line:
            raise RuntimeError(f"remote SOCKS5 STUN failed: {logs}")
        parts = line.split(" ", 3)
        eip, eport_s = parts[1], parts[2]
        chains = json.loads(parts[3]) if len(parts) > 3 else []
        if eip == "None" or eport_s == "None":
            raise RuntimeError("remote STUN returned None")
        eport = int(eport_s)

        ctx = ssl._create_unverified_context()
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        bind_socket_to_iface(raw, socket.AF_INET, local_iface)
        raw.settimeout(8.0)
        raw.connect((cfg.relay_host, cfg.relay_port))
        set_tcp_low_latency(raw, lowat=16384)
        tls_sock = ctx.wrap_socket(raw, server_hostname=cfg.relay_sni or cfg.relay_host)

        pw_hash = hashlib.sha224(pw.encode("utf-8")).hexdigest().encode("ascii")
        del pw
        dst_ip_bytes = socket.inet_aton(eip)
        tls_sock.sendall(pw_hash + b"\r\n\x03\x01" + dst_ip_bytes + struct.pack("!H", eport) + b"\r\n")

        def send_fn(b: bytes) -> None:
            pkt = b"\x01" + dst_ip_bytes + struct.pack("!HH", eport, len(b)) + b"\r\n" + b
            tls_sock.sendall(pkt)

        def _recv_exact(sock, n: int) -> bytes:
            buf = bytearray()
            while len(buf) < n:
                chunk = sock.recv(n - len(buf))
                if not chunk:
                    raise EOFError("trojan closed")
                buf.extend(chunk)
            return bytes(buf)

        def recv_fn(timeout_s: float) -> Optional[bytes]:
            tls_sock.settimeout(max(0.01, timeout_s) if timeout_s > 0 else 0.005)
            try:
                atyp = tls_sock.recv(1)
                if not atyp:
                    return None
                a = atyp[0]
                if a == 1:
                    _recv_exact(tls_sock, 4)
                elif a == 3:
                    ln = _recv_exact(tls_sock, 1)[0]
                    _recv_exact(tls_sock, ln)
                elif a == 4:
                    _recv_exact(tls_sock, 16)
                _recv_exact(tls_sock, 2)
                length = struct.unpack("!H", _recv_exact(tls_sock, 2))[0]
                _recv_exact(tls_sock, 2)
                return _recv_exact(tls_sock, length)
            except (socket.timeout, BlockingIOError, ssl.SSLWantReadError):
                return None

        metrics = run_udp_client_suite(
            send_fn,
            recv_fn,
            video_rates=list(cfg.video_rates_relay),
            bw_seconds=cfg.bw_seconds,
            bw_target_mbps=15.0,
        )
        tls_sock.close()
        tls_sock = None
        finish_remote(proc, timeout_s=15.0)
        chain_label = chains[0] if chains else "relay"
        res = {
            "id": scheme_id,
            "name": scheme_name,
            "status": "ok",
            "transport": "Trojan-TCP/BBR",
            "remote_chains": chains,
            "path_note": f"本机({local_iface}) -> Trojan({cfg.relay_host}:{cfg.relay_port}) -> hairpin -> Peer({chain_label})",
            **metrics,
        }
        res["verdict"] = classify_verdict(res)
        return res
    except Exception as exc:
        if tls_sock is not None:
            tls_sock.close()
        finish_remote(proc, timeout_s=5.0)
        res = {"id": scheme_id, "name": scheme_name, "status": "error", "reason": str(exc)}
        res["verdict"] = classify_verdict(res)
        return res
