"""Command-line interface for p2p-link-bench."""

import argparse
import datetime
import json
import os
import sys
from typing import Any, Dict, List

from bench import __version__
from bench.config import BenchConfig, load_config
from bench.report import generate_markdown_report
from bench.schemes import (
    baseline,
    ipv4_udp,
    ipv6_tcp,
    ipv6_tcp_lowlat,
    ipv6_udp,
    relay_hy2,
    relay_trojan,
    tailscale,
)

ALL_SCHEMES = [
    "ipv6-p2p-tcp",
    "ipv6-p2p-tcp-drop",
    "ipv6-p2p-udp",
    "ipv4-p2p-udp",
    "tailscale-tcp",
    "tailscale-udp",
    "relay-trojan-tcp",
    "relay-hy2-udp",
]


def _default_output_dir() -> str:
    return os.path.join(os.getcwd(), "results")


def _run_scheme(scheme_id: str, base: Dict[str, Any], cfg: BenchConfig) -> Dict[str, Any]:
    if scheme_id == "ipv6-p2p-tcp":
        return ipv6_tcp.run(base, cfg)
    if scheme_id == "ipv6-p2p-tcp-drop":
        return ipv6_tcp_lowlat.run(base, cfg)
    if scheme_id == "ipv6-p2p-udp":
        return ipv6_udp.run(base, cfg)
    if scheme_id == "ipv4-p2p-udp":
        return ipv4_udp.run(base, cfg)
    if scheme_id == "tailscale-tcp":
        return tailscale.run_tcp(base, cfg)
    if scheme_id == "tailscale-udp":
        return tailscale.run_udp(base, cfg)
    if scheme_id == "relay-trojan-tcp":
        return relay_trojan.run(base, cfg)
    if scheme_id == "relay-hy2-udp":
        return relay_hy2.run(base, cfg)
    raise ValueError(f"Unknown scheme: {scheme_id}")


def _build_cfg_from_args(args: argparse.Namespace) -> BenchConfig:
    overrides = {
        "peer_ssh": getattr(args, "peer", None),
        "peer_tailscale_ip": getattr(args, "peer_tailscale_ip", None),
        "relay_host": getattr(args, "relay_ip", None),
        "relay_port": getattr(args, "relay_port", None),
        "relay_label": getattr(args, "relay_label", None),
        "relay_sni": getattr(args, "relay_sni", None),
        "relay_password_cmd": getattr(args, "relay_password_cmd", None),
        "peer_socks_port": getattr(args, "peer_socks_port", None),
        "peer_mihomo_sock": getattr(args, "peer_mihomo_sock", None),
        "stun_host": getattr(args, "stun_host", None),
    }
    return load_config(config_path=getattr(args, "config", None), cli_overrides=overrides)


def cmd_env(args: argparse.Namespace) -> int:
    cfg = _build_cfg_from_args(args)
    if not cfg.peer_ssh:
        print("Error: --peer (or peer_ssh in --config) is required.", file=sys.stderr)
        return 2
    base = baseline.run_baseline(cfg)
    print(json.dumps(base, ensure_ascii=False, indent=2))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    cfg = _build_cfg_from_args(args)
    if not cfg.peer_ssh:
        print("Error: --peer (or peer_ssh in --config) is required.", file=sys.stderr)
        return 2

    selected = ALL_SCHEMES if args.schemes == "all" else [s.strip() for s in args.schemes.split(",") if s.strip()]
    for s in selected:
        if s not in ALL_SCHEMES:
            print(f"Error: unknown scheme '{s}'. Valid: {', '.join(ALL_SCHEMES)}", file=sys.stderr)
            return 2

    os.makedirs(args.output_dir, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    ts_iso = datetime.datetime.now().astimezone().isoformat(timespec="seconds")

    print(f"[1/{len(selected)+1}] Collecting baseline network environment ({cfg.peer_ssh})...", flush=True)
    base = baseline.run_baseline(cfg)
    print(
        f"  Local={base['local'].get('name')} v4={base['local'].get('ipv4')} NAT={base['local'].get('stun', {}).get('nat_type')} | "
        f"Remote={base['remote'].get('name')} v4={base['remote'].get('ipv4')} NAT={base['remote'].get('stun', {}).get('nat_type')}",
        flush=True,
    )

    results: List[Dict[str, Any]] = []
    for idx, sc_id in enumerate(selected, start=2):
        print(f"[{idx}/{len(selected)+1}] Running {sc_id} ...", flush=True)
        res = _run_scheme(sc_id, base, cfg)
        results.append(res)
        if res.get("status") == "ok":
            rtt = res.get("rtt") or {}
            print(
                f"  -> OK | BW={res.get('max_bw_mbps')} Mbps | RTT p50={rtt.get('p50_ms')}ms p95={rtt.get('p95_ms')}ms stdev={rtt.get('stdev_ms')}ms | {res.get('verdict')}",
                flush=True,
            )
        else:
            print(f"  -> {res.get('status')} | {res.get('reason')}", flush=True)

    payload = {
        "meta": {
            "version": __version__,
            "timestamp": ts_iso,
            "peer_ssh": cfg.peer_ssh,
            "relay_label": cfg.relay_label,
            "relay_host": cfg.relay_host,
            "relay_port": cfg.relay_port,
            "schemes": selected,
        },
        "baseline": base,
        "schemes": results,
    }

    run_json_path = os.path.join(args.output_dir, f"run-{ts}.json")
    latest_json_path = os.path.join(args.output_dir, "latest-run.json")
    for p in (run_json_path, latest_json_path):
        with open(p, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)

    md_text = generate_markdown_report(payload, sanitize=bool(args.sanitize))
    run_md_path = os.path.join(args.output_dir, f"report-{ts}.md")
    latest_md_path = os.path.join(args.output_dir, "latest-report.md")
    for p in (run_md_path, latest_md_path):
        with open(p, "w", encoding="utf-8") as f:
            f.write(md_text)

    print(f"\nSaved JSON:   {run_json_path}")
    print(f"Saved Report: {run_md_path}")
    print(f"Latest Link:  {latest_md_path}")
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    with open(args.input, "r", encoding="utf-8") as f:
        data = json.load(f)
    md_text = generate_markdown_report(data, sanitize=bool(args.sanitize))
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(md_text)
        print(f"Report written to {args.output}")
    else:
        print(md_text)
    return 0


def _add_target_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", default=None, help="Path to JSON config file")
    p.add_argument("--peer", default=None, help="SSH host alias for remote peer Mac")
    p.add_argument("--peer-tailscale-ip", default=None, help="Explicit Tailscale IPv4 of remote peer")
    p.add_argument("--relay-ip", default=None, help="Public IP or hostname of relay server")
    p.add_argument("--relay-port", type=int, default=None, help="Relay Trojan/Hysteria2 port")
    p.add_argument("--relay-label", default=None, help="Human-readable label for relay server")
    p.add_argument("--relay-sni", default=None, help="TLS SNI for relay connection")
    p.add_argument("--relay-password-cmd", default=None, help="Optional shell command returning relay password")
    p.add_argument("--peer-socks-port", type=int, default=None, help="Remote SOCKS5 proxy port for relay tests")
    p.add_argument("--peer-mihomo-sock", default=None, help="Optional remote mihomo Unix socket path")
    p.add_argument("--stun-host", default=None, help="STUN server hostname")


def main() -> int:
    parser = argparse.ArgumentParser(prog="p2p-bench", description="Reusable P2P & relay transport benchmark suite")
    parser.add_argument("--version", action="version", version=f"p2p-link-bench {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_env = sub.add_parser("env", help="Inspect local & remote NICs, NAT type, IPv6, and Tailscale status")
    _add_target_flags(p_env)
    p_env.set_defaults(func=cmd_env)

    p_run = sub.add_parser("run", help="Execute transport benchmark schemes and generate report")
    _add_target_flags(p_run)
    p_run.add_argument("--schemes", default="all", help="Comma-separated scheme IDs or 'all'")
    p_run.add_argument("--output-dir", default=_default_output_dir(), help="Output directory")
    p_run.add_argument("--sanitize", action="store_true", help="Mask hostnames/IPs in generated Markdown report")
    p_run.set_defaults(func=cmd_run)

    p_rep = sub.add_parser("report", help="Regenerate Markdown report from saved run JSON")
    p_rep.add_argument("--input", default=os.path.join(_default_output_dir(), "latest-run.json"))
    p_rep.add_argument("--output", default=None)
    p_rep.add_argument("--sanitize", action="store_true", help="Mask hostnames and IPs to RFC 5737/3849 values")
    p_rep.set_defaults(func=cmd_report)

    args = parser.parse_args()
    return args.func(args)
