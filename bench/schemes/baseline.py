"""Baseline network environment, ICMP sanity, STUN NAT4 probing, and Tailscale status."""

import json
import subprocess
from typing import Any, Dict

from bench.config import BenchConfig
from bench.net import (
    discover_local_env,
    discover_remote_env,
    ping_summary,
    stun_nat_probe,
)


def _remote_stun_and_pings(
    cfg: BenchConfig,
    remote_env: Dict[str, Any],
    local_env: Dict[str, Any],
) -> Dict[str, Any]:
    iface = remote_env.get("name") or "en0"
    gw = remote_env.get("gateway_v4") or ""
    local_v6 = local_env.get("ipv6_secured") or local_env.get("ipv6_temp") or ""
    relay_host = cfg.relay_host or ""
    dns_resolver = cfg.dns_resolver or "223.5.5.5"
    stun_hosts = [cfg.stun_host] + [h for h in ("stun.miwifi.com", "stun.cloudflare.com") if h != cfg.stun_host]

    script = f"""
import json, os, re, signal, socket, struct, subprocess
signal.alarm(45)

IP_BOUND_IF = 25
iface = {iface!r}
dns_ip = {dns_resolver!r}
stun_hosts = {stun_hosts!r}

def bind_v4(s):
    idx = socket.if_nametoindex(iface)
    s.setsockopt(socket.IPPROTO_IP, IP_BOUND_IF, struct.pack("I", idx))

def resolve_a(domain):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        bind_v4(s)
        s.settimeout(2.5)
        labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\\x00"
        txid = os.urandom(2)
        s.sendto(txid + b"\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00" + labels + b"\\x00\\x01\\x00\\x01", (dns_ip, 53))
        resp, _ = s.recvfrom(2048)
        ancount = struct.unpack("!H", resp[6:8])[0]
        pos = 12 + len(labels) + 4
        for _ in range(ancount):
            if (resp[pos] & 0xC0) == 0xC0: pos += 2
            else:
                while pos < len(resp) and resp[pos] != 0: pos += 1 + resp[pos]
                pos += 1
            rt, _rc, _t, rl = struct.unpack("!HHIH", resp[pos:pos+10])
            pos += 10
            if rt == 1 and rl == 4:
                ip = socket.inet_ntoa(resp[pos:pos+4])
                if not ip.startswith("198.18."):
                    return ip
            pos += rl
    except Exception:
        return None
    finally:
        s.close()

def parse_stun(pkt):
    pos = 20
    while pos + 4 <= len(pkt):
        at, al = struct.unpack("!HH", pkt[pos:pos+4])
        val = pkt[pos+4:pos+4+al]
        if at == 0x0020 and al >= 8 and val[1] == 0x01:
            return socket.inet_ntoa(struct.pack("!I", struct.unpack("!I", val[4:8])[0] ^ 0x2112A442)), struct.unpack("!H", val[2:4])[0] ^ 0x2112
        if at == 0x0001 and al >= 8 and val[1] == 0x01:
            return socket.inet_ntoa(val[4:8]), struct.unpack("!H", val[2:4])[0]
        pos += 4 + ((al + 3) // 4) * 4
    return None, None

def stun_probe():
    targets = []
    for h in stun_hosts:
        ip = resolve_a(h)
        if ip: targets.append((h, ip, 3478))
        if len(targets) >= 2: break
    if len(targets) < 2:
        return {{"ok": False, "nat_type": "Unknown"}}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        bind_v4(s)
        s.bind(("0.0.0.0", 0))
        s.settimeout(1.5)
        res = []
        for h, ip, port in targets[:2]:
            mp = (None, None)
            for _ in range(2):
                txid = os.urandom(12)
                s.sendto(struct.pack("!HHI", 0x0001, 0x0000, 0x2112A442) + txid, (ip, port))
                try:
                    pkt, _ = s.recvfrom(2048)
                    if len(pkt) >= 20 and pkt[8:20] == txid:
                        mp = parse_stun(pkt)
                        if mp[0]: break
                except socket.timeout:
                    pass
            res.append({{"server": h, "mapped_ip": mp[0], "mapped_port": mp[1]}})
        if not res[0]["mapped_port"] or not res[1]["mapped_port"]:
            return {{"ok": False, "nat_type": "Blocked/Timeout", "probes": res}}
        nt = "Cone (port preserved)" if (res[0]["mapped_ip"] == res[1]["mapped_ip"] and res[0]["mapped_port"] == res[1]["mapped_port"]) else "Symmetric (port changed)"
        return {{"ok": True, "nat_type": nt, "ext_ip": res[0]["mapped_ip"], "ports": [res[0]["mapped_port"], res[1]["mapped_port"]]}}
    finally:
        s.close()

def ping_one(host, cnt=15, v6=False, use_iface=False):
    cmd = ["/sbin/ping6" if v6 else "/sbin/ping", "-c", str(cnt), "-i", "0.08"]
    if use_iface:
        cmd.extend(["-I", iface])
    cmd.append(host)
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=15)
        out = p.stdout + "\\n" + p.stderr
    except Exception as e:
        return {{"ok": False, "host": host, "error": str(e)}}
    ml = re.search(r"(\\d+(?:\\.\\d+)?)% packet loss", out)
    mr = re.search(r"round-trip min/avg/max/std(?:dev|-dev)\\s*=\\s*([\\d.]+)/([\\d.]+)/([\\d.]+)/([\\d.]+)", out)
    if not mr:
        return {{"ok": False, "host": host, "loss_pct": float(ml.group(1)) if ml else 100.0}}
    return {{
        "ok": True, "host": host,
        "loss_pct": float(ml.group(1)) if ml else 0.0,
        "min_ms": float(mr.group(1)), "avg_ms": float(mr.group(2)),
        "max_ms": float(mr.group(3)), "stdev_ms": float(mr.group(4)),
    }}

out = {{"stun": stun_probe(), "pings": {{}}}}
gw = {gw!r}
if gw:
    out["pings"]["remote_to_gw"] = ping_one(gw, 15, False, False)
relay_host = {relay_host!r}
if relay_host:
    out["pings"]["remote_to_relay"] = ping_one(relay_host, 15, False, False)
local_v6 = {local_v6!r}
if local_v6:
    out["pings"]["remote_to_local_v6"] = ping_one(local_v6, 15, True, True)
print(json.dumps(out))
"""
    raw = subprocess.check_output(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", cfg.peer_ssh, "python3", "-"],
        input=script,
        text=True,
        timeout=50,
    )
    return json.loads(raw)


def run_baseline(cfg: BenchConfig) -> Dict[str, Any]:
    """Collect full baseline topology, NAT types, IPv6 reachability, and ICMP latencies."""
    local_env = discover_local_env(peer_hint=cfg.peer_ssh, peer_ts_ip=cfg.peer_tailscale_ip)
    remote_env = discover_remote_env(cfg.peer_ssh)

    stun_hosts = [cfg.stun_host] + [h for h in ("stun.miwifi.com", "stun.cloudflare.com") if h != cfg.stun_host]
    local_stun = stun_nat_probe(iface_name=local_env.get("name"), dns_ip=cfg.dns_resolver, stun_hosts=stun_hosts)
    local_pings: Dict[str, Any] = {}
    if local_env.get("gateway_v4"):
        local_pings["local_to_gw"] = ping_summary(local_env["gateway_v4"], count=15, interval=0.08)
    if cfg.relay_host:
        local_pings["local_to_relay"] = ping_summary(cfg.relay_host, count=15, interval=0.08)
    if local_env.get("name"):
        local_pings["local_to_alidns_v6"] = ping_summary("2400:3200::1", count=10, interval=0.08, iface=local_env["name"], v6=True)

    remote_diag = _remote_stun_and_pings(cfg, remote_env, local_env)

    return {
        "local": {**local_env, "stun": local_stun, "pings": local_pings},
        "remote": {**remote_env, "stun": remote_diag.get("stun", {}), "pings": remote_diag.get("pings", {})},
        "tailscale": local_env.get("tailscale", {}),
    }
