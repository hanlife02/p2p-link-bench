"""Client connector: Tier-1 Direct IPv6 P2P -> Tier-2 Signaling Relay -> Tier-3 SSH Fallback."""

import json
import os
import secrets
import selectors
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple

from .transport import (
    bind_socket_to_iface,
    dial_signal,
    discover_physical_nic,
    recv_json_line,
    send_json_line,
    set_tcp_low_latency,
    splice_sockets,
    splice_stdio_and_socket,
)


def _vlog(msg: str) -> None:
    if os.environ.get("P2P_LINK_VERBOSE") == "1":
        sys.stderr.write(f"[p2p-link] {msg}\n")
        sys.stderr.flush()


def _socks5_connect(socks_addr: str, target_host: str, target_port: int, timeout: float = 8.0) -> socket.socket:
    shost, sport_s = socks_addr.rsplit(":", 1)
    s = socket.create_connection((shost, int(sport_s)), timeout=timeout)
    s.settimeout(timeout)
    s.sendall(b"\x05\x01\x00")
    if s.recv(2) != b"\x05\x00":
        s.close()
        raise RuntimeError("SOCKS5 greeting rejected")
    try:
        ip4 = socket.inet_aton(target_host)
        req = b"\x05\x01\x00\x01" + ip4 + struct.pack("!H", target_port)
    except OSError:
        hb = target_host.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", target_port)
    s.sendall(req)
    hdr = s.recv(4)
    if len(hdr) < 4 or hdr[1] != 0x00:
        s.close()
        raise RuntimeError(f"SOCKS5 CONNECT failed: {hdr!r}")
    atyp = hdr[3]
    if atyp == 1:
        s.recv(4)
    elif atyp == 3:
        ln = s.recv(1)[0]
        s.recv(ln)
    elif atyp == 4:
        s.recv(16)
    s.recv(2)
    set_tcp_low_latency(s)
    return s


def connect_to_peer(
    cfg: Dict[str, Any],
    peer: str,
    target_port: int,
    fallback_host: str = "",
    fallback_socks: str = "",
    p2p_timeout: float = 2.5,
) -> Tuple[socket.socket, str]:
    """Connect to peer:port via Tier-1 Direct IPv6 P2P -> Tier-2 Relay -> Tier-3 Fallback."""
    disable_ipv6 = os.environ.get("P2P_LINK_NO_IPV6") == "1"
    nic_info = discover_physical_nic() if not disable_ipv6 else {}
    cb_ip = str(cfg.get("local_ipv6_override") or nic_info.get("ipv6_secured") or "")
    cb_iface = nic_info.get("name")

    p2p_srv: Optional[socket.socket] = None
    cb_port = 0
    if cb_ip and not disable_ipv6:
        try:
            p2p_srv = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            p2p_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if cb_ip not in ("::1", "::ffff:127.0.0.1"):
                bind_socket_to_iface(p2p_srv, socket.AF_INET6, cb_iface)
            p2p_srv.bind(("::", 0))
            p2p_srv.listen(2)
            p2p_srv.setblocking(False)
            cb_port = int(p2p_srv.getsockname()[1])
        except OSError as exc:
            _vlog(f"IPv6 listener unavailable ({exc}); relying on relay")
            if p2p_srv is not None:
                p2p_srv.close()
                p2p_srv = None
            cb_ip = ""
            cb_port = 0

    session_id = secrets.token_hex(16)
    sig_sock: Optional[socket.socket] = None
    sel: Optional[selectors.DefaultSelector] = None

    try:
        sig_sock = dial_signal(cfg, timeout=3.0)
        send_json_line(
            sig_sock,
            {
                "op": "DIAL",
                "peer": peer,
                "target_port": int(target_port),
                "callback_ip": cb_ip,
                "callback_port": cb_port,
                "session_id": session_id,
                "token": cfg.get("auth_token", ""),
            },
        )

        sig_sock.setblocking(False)
        sig_buf = bytearray()
        sel = selectors.DefaultSelector()
        sel.register(sig_sock, selectors.EVENT_READ, data="sig")
        if p2p_srv is not None:
            sel.register(p2p_srv, selectors.EVENT_READ, data="p2p")

        deadline = time.monotonic() + (p2p_timeout + 1.5)
        while time.monotonic() < deadline:
            events = sel.select(timeout=min(0.2, max(0.05, deadline - time.monotonic())))
            for key, _ in events:
                if key.data == "p2p" and p2p_srv is not None:
                    try:
                        conn, _caddr = p2p_srv.accept()
                    except BlockingIOError:
                        continue
                    conn.settimeout(1.5)
                    set_tcp_low_latency(conn)
                    try:
                        hello = recv_json_line(conn)
                        if hello and hello.get("op") == "P2P_HELLO" and hello.get("session_id") == session_id:
                            send_json_line(conn, {"ok": True})
                            _vlog(f"connected via direct-ipv6-p2p ({cb_ip}:{cb_port})")
                            sig_sock.close()
                            sig_sock = None
                            return conn, "direct-ipv6-p2p"
                    except Exception:
                        pass
                    conn.close()
                elif key.data == "sig":
                    resp = None
                    eof = False
                    while len(sig_buf) < 8192:
                        try:
                            b = sig_sock.recv(1)
                        except (ssl.SSLWantReadError, BlockingIOError):
                            break
                        if not b:
                            eof = True
                            break
                        if b == b"\n":
                            line_s = sig_buf.decode("utf-8").strip()
                            sig_buf.clear()
                            resp = json.loads(line_s) if line_s else {}
                            break
                        sig_buf.extend(b)
                    if resp is not None:
                        if resp.get("ok") and resp.get("mode") == "relay":
                            sig_sock.setblocking(True)
                            ret_sock = sig_sock
                            sig_sock = None  # ownership transferred
                            _vlog("connected via relay-tcp")
                            return ret_sock, "relay-tcp"
                        deadline = 0.0
                        break
                    if eof:
                        deadline = 0.0
                        break
    except Exception as exc:
        _vlog(f"signaling/P2P error: {exc}")
    finally:
        if sel is not None:
            sel.close()
        if p2p_srv is not None:
            p2p_srv.close()
        if sig_sock is not None:
            try:
                sig_sock.close()
            except OSError:
                pass

    # Tier 3: Traditional fallback (e.g. Tailscale via Surge SOCKS5)
    if fallback_host:
        if fallback_socks:
            _vlog(f"falling back to SOCKS5 {fallback_socks} -> {fallback_host}:{target_port}")
            return _socks5_connect(fallback_socks, fallback_host, target_port), "fallback-socks5"
        _vlog(f"falling back to direct TCP {fallback_host}:{target_port}")
        s = socket.create_connection((fallback_host, target_port), timeout=10.0)
        set_tcp_low_latency(s)
        return s, "fallback-direct"

    raise RuntimeError(f"Failed to connect to peer={peer} port={target_port} across all tiers")


def run_ssh_proxy_command(
    cfg: Dict[str, Any],
    peer: str,
    target_port: int,
    fallback_host: str = "",
    fallback_socks: str = "",
) -> int:
    sock, _mode = connect_to_peer(
        cfg,
        peer=peer,
        target_port=target_port,
        fallback_host=fallback_host,
        fallback_socks=fallback_socks,
    )
    splice_stdio_and_socket(sock)
    return 0


def run_forward_command(
    cfg: Dict[str, Any],
    peer: str,
    target_port: int,
    listen_addr: str,
    fallback_host: str = "",
    fallback_socks: str = "",
) -> int:
    host, port_s = listen_addr.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port_s)))
    srv.listen(32)
    sys.stderr.write(f"[p2p-link] forwarding {listen_addr} -> peer={peer}:{target_port}\n")
    sys.stderr.flush()

    def handle_client(cli: socket.socket) -> None:
        set_tcp_low_latency(cli)
        try:
            remote_sock, mode = connect_to_peer(
                cfg,
                peer=peer,
                target_port=target_port,
                fallback_host=fallback_host,
                fallback_socks=fallback_socks,
            )
            sys.stderr.write(f"[p2p-link] accepted {listen_addr} -> {mode}\n")
            sys.stderr.flush()
            splice_sockets(cli, remote_sock)
        except Exception as exc:
            sys.stderr.write(f"[p2p-link] forward error: {exc}\n")
            sys.stderr.flush()
            cli.close()

    try:
        while True:
            cli, _ = srv.accept()
            threading.Thread(target=handle_client, args=(cli,), daemon=True).start()
    finally:
        srv.close()
