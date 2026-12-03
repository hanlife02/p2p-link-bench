"""Command-line interface for p2p-link (signal, agent, ssh-proxy, forward)."""

import argparse
import json
import sys
from typing import Any, Dict

from . import __version__
from .agent import run_agent_command
from .proxy import run_forward_command, run_ssh_proxy_command
from .signal_server import run_signal_command


def _load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("Config must be a JSON object")
    return data


def main() -> int:
    parser = argparse.ArgumentParser(prog="p2p-link", description="Automatic IPv6 P2P connection layer")
    parser.add_argument("--version", action="version", version=f"p2p-link {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sig = sub.add_parser("signal", help="Run signaling + fallback relay server")
    p_sig.add_argument("--config", required=True, help="Path to signal config JSON")

    p_ag = sub.add_parser("agent", help="Run persistent remote peer agent")
    p_ag.add_argument("--config", required=True, help="Path to agent config JSON")

    p_ssh = sub.add_parser("ssh-proxy", help="SSH ProxyCommand bridging stdio via IPv6 P2P or fallback")
    p_ssh.add_argument("--config", required=True, help="Path to client config JSON")
    p_ssh.add_argument("--peer", required=True, help="Registered remote peer name")
    p_ssh.add_argument("--port", type=int, default=22, help="Remote SSH port")
    p_ssh.add_argument("--fallback-host", default="", help="Fallback host (e.g. Tailscale IP)")
    p_ssh.add_argument("--fallback-socks", default="", help="Optional SOCKS5 host:port for fallback")

    p_fwd = sub.add_parser("forward", help="Local TCP port forwarder to peer service over P2P")
    p_fwd.add_argument("--config", required=True, help="Path to client config JSON")
    p_fwd.add_argument("--peer", required=True, help="Registered remote peer name")
    p_fwd.add_argument("--target-port", type=int, required=True, help="Remote port (e.g. 5900)")
    p_fwd.add_argument("--listen", required=True, help="Local listen host:port (e.g. 127.0.0.1:15900)")
    p_fwd.add_argument("--fallback-host", default="", help="Fallback host")
    p_fwd.add_argument("--fallback-socks", default="", help="Optional SOCKS5 host:port")

    args = parser.parse_args()
    cfg = _load_json(args.config)

    if args.cmd == "signal":
        return run_signal_command(cfg)
    if args.cmd == "agent":
        return run_agent_command(cfg)
    if args.cmd == "ssh-proxy":
        return run_ssh_proxy_command(
            cfg,
            peer=args.peer,
            target_port=args.port,
            fallback_host=args.fallback_host,
            fallback_socks=args.fallback_socks,
        )
    if args.cmd == "forward":
        return run_forward_command(
            cfg,
            peer=args.peer,
            target_port=args.target_port,
            listen_addr=args.listen,
            fallback_host=args.fallback_host,
            fallback_socks=args.fallback_socks,
        )
    return 2
