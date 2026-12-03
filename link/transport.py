"""Core transport primitives: physical NIC binding, Trojan/direct signaling dialer, JSON lines, and splicers."""

import hashlib
import json
import os
import re
import select
import socket
import ssl
import struct
import subprocess
import sys
import threading
from typing import Any, Dict, Optional, Tuple

IP_BOUND_IF = 25          # macOS <netinet/in.h>
IPV6_BOUND_IF = 125       # macOS <netinet6/in6.h>
TCP_NOTSENT_LOWAT_DARWIN = 0x201


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower()
    return h in ("127.0.0.1", "::1", "localhost") or h.startswith("127.")


def discover_physical_nic() -> Dict[str, Any]:
    """Discover active physical en* interface (ipv4, ipv6_secured, name) on macOS without failing on Linux."""
    if sys.platform != "darwin":
        return {"name": None, "ipv4": None, "ipv6_secured": None, "ipv6_temp": None}
    try:
        out = subprocess.check_output(["/sbin/ifconfig"], text=True, stderr=subprocess.DEVNULL, timeout=3)
    except Exception:
        return {"name": None, "ipv4": None, "ipv6_secured": None, "ipv6_temp": None}

    ifaces: Dict[str, Dict[str, Any]] = {}
    cur: Optional[str] = None
    for line in out.splitlines():
        if line and not line[0].isspace() and ":" in line:
            cur = line.split(":", 1)[0]
            ifaces[cur] = {"name": cur, "active": False, "ipv4": None, "ipv6_secured": None, "ipv6_temp": None}
        elif cur:
            s = line.strip()
            if s.startswith("status: active"):
                ifaces[cur]["active"] = True
            elif s.startswith("inet ") and "127.0.0.1" not in s:
                m = re.match(r"inet\s+(\d+\.\d+\.\d+\.\d+)", s)
                if m:
                    ifaces[cur]["ipv4"] = m.group(1)
            elif s.startswith("inet6 "):
                m = re.match(r"inet6\s+([0-9a-fA-F:]+)", s)
                if m:
                    ip6 = m.group(1)
                    if not ip6.startswith("fe80:") and ip6 != "::1":
                        if "autoconf secured" in s and not ifaces[cur]["ipv6_secured"]:
                            ifaces[cur]["ipv6_secured"] = ip6
                        elif "autoconf temporary" in s and not ifaces[cur]["ipv6_temp"]:
                            ifaces[cur]["ipv6_temp"] = ip6

    for name, info in sorted(ifaces.items()):
        if name.startswith("en") and info["active"] and (info["ipv4"] or info["ipv6_secured"]):
            return info
    for name, info in sorted(ifaces.items()):
        if name.startswith("en") and (info["ipv4"] or info["ipv6_secured"]):
            return info
    return {"name": None, "ipv4": None, "ipv6_secured": None, "ipv6_temp": None}


def bind_socket_to_iface(sock: socket.socket, family: int, iface_name: Optional[str]) -> None:
    """Bind socket directly to physical NIC on macOS (bypassing TUN proxies)."""
    if sys.platform != "darwin" or not iface_name:
        return
    try:
        idx = socket.if_nametoindex(iface_name)
        if family == socket.AF_INET:
            sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, struct.pack("I", idx))
        elif family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, struct.pack("I", idx))
    except OSError:
        pass


def set_tcp_low_latency(sock: socket.socket, lowat: int = 16384) -> None:
    """Enable TCP_NODELAY and best-effort Darwin TCP_NOTSENT_LOWAT."""
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    if sys.platform == "darwin":
        try:
            sock.setsockopt(socket.IPPROTO_TCP, TCP_NOTSENT_LOWAT_DARWIN, lowat)
        except OSError:
            pass


def send_json_line(sock: socket.socket, obj: Dict[str, Any]) -> None:
    data = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
    sock.sendall(data)


def recv_json_line(sock: socket.socket, max_bytes: int = 8192) -> Optional[Dict[str, Any]]:
    """Read exactly one newline-delimited JSON object without reading past newline."""
    buf = bytearray()
    while len(buf) < max_bytes:
        b = sock.recv(1)
        if not b:
            return None if not buf else json.loads(buf.decode("utf-8"))
        if b == b"\n":
            line = buf.decode("utf-8").strip()
            return json.loads(line) if line else {}
        buf.extend(b)
    raise ValueError("JSON line exceeded max_bytes")


def dial_signal(cfg: Dict[str, Any], timeout: float = 3.5) -> socket.socket:
    """Connect to signaling server either directly or via TLS Trojan tunnel."""
    mode = cfg.get("signal_mode", "direct")
    sig_host = str(cfg.get("signal_host", "127.0.0.1"))
    sig_port = int(cfg.get("signal_port", 9443))

    if mode == "direct":
        family = socket.AF_INET6 if ":" in sig_host else socket.AF_INET
        s = socket.socket(family, socket.SOCK_STREAM)
        if not _is_loopback_host(sig_host):
            nic = discover_physical_nic().get("name")
            bind_socket_to_iface(s, family, nic)
        s.settimeout(timeout)
        s.connect((sig_host, sig_port))
        set_tcp_low_latency(s)
        return s

    if mode == "trojan":
        t_host = str(cfg["trojan_host"])
        t_port = int(cfg.get("trojan_port", 9090))
        t_sni = str(cfg.get("trojan_sni") or t_host)
        t_pw = str(cfg["trojan_password"])
        skip_verify = bool(cfg.get("trojan_skip_verify", False))

        family = socket.AF_INET6 if ":" in t_host else socket.AF_INET
        raw = socket.socket(family, socket.SOCK_STREAM)
        if not _is_loopback_host(t_host):
            nic = discover_physical_nic().get("name")
            bind_socket_to_iface(raw, family, nic)
        raw.settimeout(timeout)
        raw.connect((t_host, t_port))
        set_tcp_low_latency(raw)

        ctx = ssl._create_unverified_context() if skip_verify else ssl.create_default_context()
        tls_sock = ctx.wrap_socket(raw, server_hostname=t_sni)
        tls_sock.settimeout(timeout)

        pw_hash = hashlib.sha224(t_pw.encode("utf-8")).hexdigest().encode("ascii")
        # Trojan TCP connect command (0x01)
        try:
            ip4 = socket.inet_aton(sig_host)
            addr_hdr = b"\x01" + ip4
        except OSError:
            hb = sig_host.encode("ascii")
            addr_hdr = b"\x03" + bytes([len(hb)]) + hb
        tls_sock.sendall(pw_hash + b"\r\n\x01" + addr_hdr + struct.pack("!H", sig_port) + b"\r\n")
        return tls_sock

    raise ValueError(f"Unsupported signal_mode: {mode}")


def _splice_ssl_safe(a: socket.socket, b: socket.socket, buf_size: int = 65536) -> None:
    """Single-thread event loop splice safe when one or both sockets are SSLSocket."""
    a.setblocking(False)
    b.setblocking(False)
    buf_ab = bytearray()
    buf_ba = bytearray()
    eof_a = False
    eof_b = False
    shut_a = False
    shut_b = False

    def _want_read(s: socket.socket, buf: bytearray, eof: bool) -> bool:
        return (not eof) and len(buf) < buf_size * 4

    try:
        while not (eof_a and eof_b and not buf_ab and not buf_ba):
            rlist = []
            wlist = []
            if _want_read(a, buf_ab, eof_a):
                rlist.append(a)
            if _want_read(b, buf_ba, eof_b):
                rlist.append(b)
            if buf_ba:
                wlist.append(a)
            if buf_ab:
                wlist.append(b)
            if not rlist and not wlist:
                break

            # If SSLSocket already buffered decrypted bytes internally, don't sleep in select
            ssl_pending = (
                (isinstance(a, ssl.SSLSocket) and a.pending() > 0 and _want_read(a, buf_ab, eof_a))
                or (isinstance(b, ssl.SSLSocket) and b.pending() > 0 and _want_read(b, buf_ba, eof_b))
            )
            r_ready, w_ready, _ = select.select(rlist, wlist, [], 0.0 if ssl_pending else 1.0)

            for src, dst_buf, flag_name in ((a, buf_ab, "a"), (b, buf_ba, "b")):
                if src in r_ready or (isinstance(src, ssl.SSLSocket) and src.pending() > 0):
                    try:
                        chunk = src.recv(buf_size)
                        if not chunk:
                            if flag_name == "a":
                                eof_a = True
                            else:
                                eof_b = True
                        else:
                            dst_buf.extend(chunk)
                    except (ssl.SSLWantReadError, BlockingIOError):
                        pass
                    except OSError:
                        if flag_name == "a":
                            eof_a = True
                        else:
                            eof_b = True

            for dst, out_buf in ((b, buf_ab), (a, buf_ba)):
                if out_buf and dst in w_ready:
                    try:
                        n = dst.send(bytes(out_buf))
                        if n > 0:
                            del out_buf[:n]
                    except (ssl.SSLWantWriteError, BlockingIOError):
                        pass
                    except OSError:
                        out_buf.clear()
                        if dst is b:
                            eof_b = True
                        else:
                            eof_a = True

            if eof_a and not buf_ab and not shut_b:
                shut_b = True
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            if eof_b and not buf_ba and not shut_a:
                shut_a = True
                try:
                    a.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass


def splice_sockets(a: socket.socket, b: socket.socket, buf_size: int = 65536) -> None:
    """Bidirectionally forward bytes between two connected sockets until EOF."""
    if isinstance(a, ssl.SSLSocket) or isinstance(b, ssl.SSLSocket):
        _splice_ssl_safe(a, b, buf_size=buf_size)
        return

    a.settimeout(None)
    b.settimeout(None)

    def pump(src: socket.socket, dst: socket.socket) -> None:
        try:
            while True:
                data = src.recv(buf_size)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    t1 = threading.Thread(target=pump, args=(a, b), daemon=True)
    t2 = threading.Thread(target=pump, args=(b, a), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass


def splice_stdio_and_socket(sock: socket.socket, buf_size: int = 65536) -> None:
    """Bridge fd 0 (stdin) and fd 1 (stdout) with a connected socket cleanly for SSH ProxyCommand."""
    if isinstance(sock, ssl.SSLSocket):
        _splice_stdio_ssl_safe(sock, buf_size=buf_size)
        return

    sock.settimeout(None)
    done = threading.Event()

    def stdin_to_sock() -> None:
        try:
            while True:
                data = os.read(0, buf_size)
                if not data:
                    break
                sock.sendall(data)
        except OSError:
            pass
        finally:
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def sock_to_stdout() -> None:
        try:
            while True:
                data = sock.recv(buf_size)
                if not data:
                    break
                mv = memoryview(data)
                written = 0
                while written < len(mv):
                    n = os.write(1, mv[written:])
                    if n <= 0:
                        raise OSError("stdout closed")
                    written += n
        except OSError:
            pass
        finally:
            done.set()

    t_in = threading.Thread(target=stdin_to_sock, daemon=True)
    t_out = threading.Thread(target=sock_to_stdout, daemon=True)
    t_in.start()
    t_out.start()
    # Wait for socket->stdout EOF (remote SSH server closes session), then exit cleanly
    t_out.join()
    try:
        sock.close()
    except OSError:
        pass
    t_in.join(timeout=0.3)


def _splice_stdio_ssl_safe(sock: socket.socket, buf_size: int = 65536) -> None:
    """Single-thread non-blocking splice between fd 0/1 and an SSLSocket."""
    sock.setblocking(False)
    os.set_blocking(0, False)
    buf_in = bytearray()
    buf_out = bytearray()
    eof_in = False
    eof_sock = False
    shut_sock = False

    try:
        while not eof_sock:
            rlist = []
            wlist = []
            if (not eof_in) and len(buf_in) < buf_size * 4:
                rlist.append(0)
            if (not eof_sock) and len(buf_out) < buf_size * 4:
                rlist.append(sock)
            if buf_in:
                wlist.append(sock)
            if buf_out:
                wlist.append(1)

            ssl_pending = isinstance(sock, ssl.SSLSocket) and sock.pending() > 0 and len(buf_out) < buf_size * 4
            r_ready, w_ready, _ = select.select(rlist, wlist, [], 0.0 if ssl_pending else 1.0)

            if 0 in r_ready:
                try:
                    chunk = os.read(0, buf_size)
                    if not chunk:
                        eof_in = True
                    else:
                        buf_in.extend(chunk)
                except BlockingIOError:
                    pass
                except OSError:
                    eof_in = True

            if sock in r_ready or (isinstance(sock, ssl.SSLSocket) and sock.pending() > 0):
                try:
                    chunk = sock.recv(buf_size)
                    if not chunk:
                        eof_sock = True
                    else:
                        buf_out.extend(chunk)
                except (ssl.SSLWantReadError, BlockingIOError):
                    pass
                except OSError:
                    eof_sock = True

            if buf_in and sock in w_ready:
                try:
                    n = sock.send(bytes(buf_in))
                    if n > 0:
                        del buf_in[:n]
                except (ssl.SSLWantWriteError, BlockingIOError):
                    pass
                except OSError:
                    eof_sock = True

            if buf_out and 1 in w_ready:
                try:
                    n = os.write(1, bytes(buf_out))
                    if n > 0:
                        del buf_out[:n]
                except BlockingIOError:
                    pass
                except OSError:
                    eof_sock = True

            if eof_in and not buf_in and not shut_sock:
                shut_sock = True
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        while buf_out:
            try:
                n = os.write(1, bytes(buf_out))
                if n <= 0:
                    break
                del buf_out[:n]
            except OSError:
                break
    finally:
        try:
            sock.close()
        except OSError:
            pass
