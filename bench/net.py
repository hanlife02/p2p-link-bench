"""macOS physical NIC discovery, socket binding, Tailscale inspection, STUN NAT probing, and SSH execution."""

import json
import os
import re
import selectors
import shutil
import socket
import struct
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

IP_BOUND_IF = 25          # macOS <netinet/in.h>
IPV6_BOUND_IF = 125       # macOS <netinet6/in6.h>
TCP_NOTSENT_LOWAT_DARWIN = 0x201  # macOS <netinet/tcp.h>

REMOTE_DISCOVERY_SCRIPT = r'''
import json, platform, re, subprocess, socket

def parse_ifconfig():
    out = subprocess.check_output(["ifconfig"], text=True, stderr=subprocess.DEVNULL)
    ifaces = {}
    cur = None
    for line in out.splitlines():
        if line and not line[0].isspace() and ":" in line:
            cur = line.split(":", 1)[0]
            ifaces[cur] = {"name": cur, "active": False, "ipv4": None, "ipv6_secured": None, "ipv6_temp": None, "ipv6_all": []}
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
                        ifaces[cur]["ipv6_all"].append(ip6)
                        if "autoconf secured" in s and not ifaces[cur]["ipv6_secured"]:
                            ifaces[cur]["ipv6_secured"] = ip6
                        elif "autoconf temporary" in s and not ifaces[cur]["ipv6_temp"]:
                            ifaces[cur]["ipv6_temp"] = ip6
    chosen = None
    for name, info in sorted(ifaces.items()):
        if name.startswith("en") and info["active"] and info["ipv4"]:
            chosen = info
            break
    if not chosen:
        for name, info in sorted(ifaces.items()):
            if name.startswith("en") and info["ipv4"]:
                chosen = info
                break
    if chosen:
        try:
            chosen["index"] = socket.if_nametoindex(chosen["name"])
        except Exception:
            chosen["index"] = None
        gw = None
        try:
            rn = subprocess.check_output(["netstat", "-rn", "-f", "inet"], text=True, stderr=subprocess.DEVNULL)
            for l in rn.splitlines():
                cols = l.split()
                if len(cols) >= 4 and cols[0] == "default" and chosen["name"] in cols:
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", cols[1]):
                        gw = cols[1]
                        break
        except Exception:
            pass
        chosen["gateway_v4"] = gw
    return chosen

info = parse_ifconfig() or {}
info["python_version"] = platform.python_version()
info["hostname"] = socket.gethostname()
print(json.dumps(info))
'''


def parse_ifconfig_text(ifconfig_out: str, netstat_out: str = "") -> Optional[Dict[str, Any]]:
    """Parse macOS `ifconfig` (and optional `netstat -rn -f inet`) text into active physical en* info."""
    ifaces: Dict[str, Dict[str, Any]] = {}
    cur: Optional[str] = None
    for line in ifconfig_out.splitlines():
        if line and not line[0].isspace() and ":" in line:
            cur = line.split(":", 1)[0]
            ifaces[cur] = {
                "name": cur,
                "active": False,
                "ipv4": None,
                "ipv6_secured": None,
                "ipv6_temp": None,
                "ipv6_all": [],
            }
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
                        ifaces[cur]["ipv6_all"].append(ip6)
                        if "autoconf secured" in s and not ifaces[cur]["ipv6_secured"]:
                            ifaces[cur]["ipv6_secured"] = ip6
                        elif "autoconf temporary" in s and not ifaces[cur]["ipv6_temp"]:
                            ifaces[cur]["ipv6_temp"] = ip6

    chosen = None
    for name, info in sorted(ifaces.items()):
        if name.startswith("en") and info["active"] and info["ipv4"]:
            chosen = info
            break
    if not chosen:
        for name, info in sorted(ifaces.items()):
            if name.startswith("en") and info["ipv4"]:
                chosen = info
                break
    if chosen and netstat_out:
        gw = None
        for l in netstat_out.splitlines():
            cols = l.split()
            if len(cols) >= 4 and cols[0] == "default" and chosen["name"] in cols:
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", cols[1]):
                    gw = cols[1]
                    break
        chosen["gateway_v4"] = gw
    return chosen


def _find_tailscale_bin() -> Optional[str]:
    ts = shutil.which("tailscale") or shutil.which("Tailscale")
    if ts:
        return ts
    app_bin = "/Applications/Tailscale.app/Contents/MacOS/Tailscale"
    if os.path.exists(app_bin):
        return app_bin
    return None


def parse_tailscale_status_json(
    data: Dict[str, Any],
    peer_hint: str = "",
    peer_ip: str = "",
) -> Dict[str, Any]:
    """Extract self and matched peer (by IP, DNSName, or HostName) from `tailscale status --json`."""
    self_node = data.get("Self") or {}
    self_ips = self_node.get("TailscaleIPs") or []
    peers = data.get("Peer") or {}

    matched = None
    ip_l = (peer_ip or "").strip().lower()
    hint_l = (peer_hint or "").strip().lower()

    if ip_l:
        for p in peers.values():
            ips = [x.lower() for x in (p.get("TailscaleIPs") or [])]
            if ip_l in ips:
                matched = p
                break

    if not matched and hint_l:
        # Prefer exact match on short DNS label or host name, then substring match
        for p in peers.values():
            dns = (p.get("DNSName") or "").lower().rstrip(".")
            short_dns = dns.split(".", 1)[0] if dns else ""
            host = (p.get("HostName") or "").lower()
            ips = [x.lower() for x in (p.get("TailscaleIPs") or [])]
            if hint_l in (short_dns, dns, host) or hint_l in ips:
                matched = p
                break
        if not matched:
            for p in peers.values():
                dns = (p.get("DNSName") or "").lower()
                host = (p.get("HostName") or "").lower()
                if hint_l in dns or hint_l in host:
                    matched = p
                    break

    res: Dict[str, Any] = {
        "available": True,
        "self": {
            "host_name": self_node.get("HostName"),
            "dns_name": self_node.get("DNSName"),
            "ips": self_ips,
        },
        "peer": None,
    }
    if matched:
        p_ips = matched.get("TailscaleIPs") or []
        res["peer"] = {
            "host_name": matched.get("HostName"),
            "dns_name": matched.get("DNSName"),
            "ips": p_ips,
            "ipv4": next((x for x in p_ips if "." in x), None),
            "ipv6": next((x for x in p_ips if ":" in x), None),
            "online": bool(matched.get("Online")),
            "cur_addr": matched.get("CurAddr") or "",
            "relay": matched.get("Relay") or "",
            "mode": "Direct" if matched.get("CurAddr") else ("DERP (" + (matched.get("Relay") or "unknown") + ")"),
        }
    return res


def get_tailscale_status(peer_hint: str = "", peer_ip: str = "") -> Dict[str, Any]:
    """Query local Tailscale status JSON and match self + target peer."""
    ts_bin = _find_tailscale_bin()
    if not ts_bin:
        return {"available": False, "reason": "tailscale CLI not found"}
    try:
        raw = subprocess.check_output([ts_bin, "status", "--json"], text=True, timeout=8, stderr=subprocess.DEVNULL)
        data = json.loads(raw)
    except Exception as exc:
        return {"available": False, "reason": str(exc)}
    return parse_tailscale_status_json(data, peer_hint=peer_hint, peer_ip=peer_ip)


def discover_local_env(peer_hint: str = "", peer_ts_ip: str = "") -> Dict[str, Any]:
    """Discover local physical active en* NIC, IPv4/IPv6 addresses, gateway, and Tailscale status."""
    out = subprocess.check_output(["python3", "-"], input=REMOTE_DISCOVERY_SCRIPT, text=True, timeout=10)
    info = json.loads(out)
    info["tailscale"] = get_tailscale_status(peer_hint=peer_hint, peer_ip=peer_ts_ip)
    return info


def discover_remote_env(ssh_host: str) -> Dict[str, Any]:
    """Discover remote physical active en* NIC via SSH."""
    out = subprocess.check_output(
        [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=5",
            "-o", "ServerAliveCountMax=3",
            ssh_host,
            "python3", "-",
        ],
        input=REMOTE_DISCOVERY_SCRIPT,
        text=True,
        timeout=25,
    )
    return json.loads(out)


def bind_socket_to_iface(sock: socket.socket, family: int, iface_name: Optional[str]) -> None:
    """Bind a socket explicitly to a physical macOS interface (bypassing Surge/Sparkle utun)."""
    if not iface_name:
        return
    idx = socket.if_nametoindex(iface_name)
    if family == socket.AF_INET:
        sock.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, struct.pack("I", idx))
    elif family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, IPV6_BOUND_IF, struct.pack("I", idx))


def set_tcp_low_latency(sock: socket.socket, lowat: int = 16384) -> None:
    """Apply TCP_NODELAY and best-effort Darwin TCP_NOTSENT_LOWAT."""
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, TCP_NOTSENT_LOWAT_DARWIN, lowat)
    except OSError:
        pass


def resolve_a_via_dns(domain: str, iface_name: Optional[str] = None, dns_ip: str = "223.5.5.5") -> Optional[str]:
    """Resolve an A record via direct UDP DNS bound to physical NIC (avoids Fake-IP 198.18.x.x)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if iface_name:
            bind_socket_to_iface(s, socket.AF_INET, iface_name)
        s.settimeout(2.5)
        labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
        txid = os.urandom(2)
        q = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x01\x00\x01"
        s.sendto(q, (dns_ip, 53))
        resp, _ = s.recvfrom(2048)
        if resp[:2] != txid:
            return None
        ancount = struct.unpack("!H", resp[6:8])[0]
        pos = 12 + len(labels) + 4
        for _ in range(ancount):
            if pos >= len(resp):
                break
            if (resp[pos] & 0xC0) == 0xC0:
                pos += 2
            else:
                while pos < len(resp) and resp[pos] != 0:
                    pos += 1 + resp[pos]
                pos += 1
            if pos + 10 > len(resp):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[pos:pos + 10])
            pos += 10
            if rtype == 1 and rdlen == 4 and pos + 4 <= len(resp):
                ip = socket.inet_ntoa(resp[pos:pos + 4])
                if not ip.startswith("198.18."):
                    return ip
            pos += rdlen
        return None
    except Exception:
        return None
    finally:
        s.close()


def parse_stun_mapped(pkt: bytes) -> Tuple[Optional[str], Optional[int]]:
    """Parse XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001) from a STUN Binding Response."""
    if len(pkt) < 20:
        return None, None
    pos = 20
    while pos + 4 <= len(pkt):
        atype, alen = struct.unpack("!HH", pkt[pos:pos + 4])
        val = pkt[pos + 4:pos + 4 + alen]
        if atype == 0x0020 and alen >= 8 and val[1] == 0x01:
            port = struct.unpack("!H", val[2:4])[0] ^ 0x2112
            ip = socket.inet_ntoa(struct.pack("!I", struct.unpack("!I", val[4:8])[0] ^ 0x2112A442))
            return ip, port
        if atype == 0x0001 and alen >= 8 and val[1] == 0x01:
            port = struct.unpack("!H", val[2:4])[0]
            ip = socket.inet_ntoa(val[4:8])
            return ip, port
        pos += 4 + ((alen + 3) // 4) * 4
    return None, None


def stun_nat_probe(
    iface_name: Optional[str] = None,
    dns_ip: str = "223.5.5.5",
    stun_hosts: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Probe public IPv4 IP:Port across two distinct STUN endpoints from one socket to classify NAT."""
    hosts = stun_hosts or ["stun.miwifi.com", "stun.parsec.app", "stun.cloudflare.com"]
    targets: List[Tuple[str, str, int]] = []
    for host in hosts:
        ip = resolve_a_via_dns(host, iface_name=iface_name, dns_ip=dns_ip)
        if ip:
            targets.append((host, ip, 3478))
        if len(targets) >= 2:
            break
    if len(targets) < 2:
        return {"ok": False, "nat_type": "Unknown", "reason": "STUN DNS resolution returned <2 real IPs"}

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if iface_name:
            bind_socket_to_iface(s, socket.AF_INET, iface_name)
        s.bind(("0.0.0.0", 0))
        local_port = s.getsockname()[1]
        s.settimeout(1.5)
        results = []
        for host, ip, port in targets[:2]:
            mapped: Tuple[Optional[str], Optional[int]] = (None, None)
            for _ in range(2):
                txid = os.urandom(12)
                req = struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + txid
                s.sendto(req, (ip, port))
                try:
                    pkt, _ = s.recvfrom(2048)
                    if len(pkt) >= 20 and pkt[8:20] == txid:
                        mapped = parse_stun_mapped(pkt)
                        if mapped[0]:
                            break
                except socket.timeout:
                    pass
            results.append({"server": host, "server_ip": ip, "port": port, "mapped_ip": mapped[0], "mapped_port": mapped[1]})

        m1, m2 = results[0], results[1]
        if not m1["mapped_port"] or not m2["mapped_port"]:
            return {"ok": False, "nat_type": "Blocked/Timeout", "local_port": local_port, "probes": results}
        if m1["mapped_ip"] == m2["mapped_ip"] and m1["mapped_port"] == m2["mapped_port"]:
            nat_type = "Cone (port preserved)"
        else:
            nat_type = "Symmetric (port changed)"
        return {
            "ok": True,
            "nat_type": nat_type,
            "local_port": local_port,
            "ext_ip": m1["mapped_ip"],
            "ports": [m1["mapped_port"], m2["mapped_port"]],
            "probes": results,
        }
    finally:
        s.close()


def run_remote_script(ssh_host: str, script_src: str) -> subprocess.Popen:
    """Launch a Python 3.9+ worker script on ssh_host via stdin with keepalive and unbuffered stdout."""
    proc = subprocess.Popen(
        [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=15",
            "-o", "ServerAliveInterval=5",
            "-o", "ServerAliveCountMax=3",
            ssh_host,
            "python3", "-u", "-",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert proc.stdin is not None
    proc.stdin.write(script_src)
    proc.stdin.close()
    return proc


def read_remote_until(proc: subprocess.Popen, prefix: str, timeout_s: float = 20.0) -> Tuple[Optional[str], List[str]]:
    """Read lines from remote Popen stdout until a line starts with prefix or EOF/timeout."""
    assert proc.stdout is not None
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout, selectors.EVENT_READ)
    logs: List[str] = []
    deadline = time.time() + timeout_s
    try:
        while time.time() < deadline:
            rem = max(0.05, deadline - time.time())
            events = sel.select(timeout=min(0.5, rem))
            if not events:
                if proc.poll() is not None:
                    break
                continue
            line = proc.stdout.readline()
            if not line:
                break
            s = line.strip()
            logs.append(s)
            if s.startswith(prefix):
                return s, logs
        return None, logs
    finally:
        sel.close()


def finish_remote(proc: subprocess.Popen, timeout_s: float = 15.0) -> List[str]:
    """Drain remaining lines from remote process and reap cleanly."""
    extra: List[str] = []
    if proc.stdout is not None:
        try:
            for line in proc.stdout:
                extra.append(line.strip())
        except Exception:
            pass
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    return extra


def free_local_port(family: int = socket.AF_INET, socktype: int = socket.SOCK_STREAM) -> int:
    """Ask OS for an unused ephemeral port."""
    s = socket.socket(family, socktype)
    try:
        s.bind(("127.0.0.1" if family == socket.AF_INET else "::1", 0))
        return int(s.getsockname()[1])
    finally:
        s.close()


def ping_summary(host: str, count: int = 15, interval: float = 0.08, iface: Optional[str] = None, v6: bool = False) -> Dict[str, Any]:
    """Run /sbin/ping or /sbin/ping6 on macOS and parse loss & RTT stats."""
    bin_path = "/sbin/ping6" if v6 else "/sbin/ping"
    cmd = [bin_path, "-c", str(count), "-i", str(interval)]
    if iface:
        cmd.extend(["-I", iface])
    cmd.append(host)
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=max(10, int(count * interval) + 8))
        out = p.stdout + "\n" + p.stderr
    except Exception as exc:
        return {"ok": False, "host": host, "error": str(exc)}

    m_loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", out)
    m_rtt = re.search(r"round-trip min/avg/max/std(?:dev|-dev)\s*=\s*([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", out)
    if not m_rtt:
        return {
            "ok": False,
            "host": host,
            "loss_pct": float(m_loss.group(1)) if m_loss else 100.0,
            "raw": out.strip()[-200:],
        }
    return {
        "ok": True,
        "host": host,
        "loss_pct": float(m_loss.group(1)) if m_loss else 0.0,
        "min_ms": float(m_rtt.group(1)),
        "avg_ms": float(m_rtt.group(2)),
        "max_ms": float(m_rtt.group(3)),
        "stdev_ms": float(m_rtt.group(4)),
    }
