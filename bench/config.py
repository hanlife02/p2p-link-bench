"""Configuration loading and relay credential resolution for p2p-link-bench."""

import json
import os
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class BenchConfig:
    peer_ssh: str = ""
    peer_tailscale_ip: str = ""
    relay_label: str = "Cloud Relay"
    relay_host: str = ""
    relay_port: int = 9090
    relay_sni: str = ""
    relay_password_env: str = "P2P_BENCH_RELAY_PASSWORD"
    relay_password_cmd: str = ""
    peer_socks_port: int = 7890
    peer_mihomo_sock: str = ""
    stun_host: str = "stun.parsec.app"
    dns_resolver: str = "223.5.5.5"
    video_rates_p2p: List[float] = field(default_factory=lambda: [3, 15, 30])
    video_rates_relay: List[float] = field(default_factory=lambda: [3, 8])
    bw_seconds: float = 3.0


def load_config(config_path: Optional[str] = None, cli_overrides: Optional[Dict[str, Any]] = None) -> BenchConfig:
    """Load BenchConfig from optional JSON file and apply non-None CLI overrides."""
    data: Dict[str, Any] = {}
    if config_path:
        with open(config_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        if not isinstance(loaded, dict):
            raise ValueError("Config JSON root must be an object")
        data.update(loaded)

    if cli_overrides:
        for k, v in cli_overrides.items():
            if v is not None and v != "":
                data[k] = v

    cfg = BenchConfig()
    for fld in (
        "peer_ssh",
        "peer_tailscale_ip",
        "relay_label",
        "relay_host",
        "relay_sni",
        "relay_password_env",
        "relay_password_cmd",
        "peer_mihomo_sock",
        "stun_host",
        "dns_resolver",
    ):
        if fld in data and data[fld] is not None:
            setattr(cfg, fld, str(data[fld]))

    for int_fld in ("relay_port", "peer_socks_port"):
        if int_fld in data and data[int_fld] is not None:
            setattr(cfg, int_fld, int(data[int_fld]))

    if "bw_seconds" in data and data["bw_seconds"] is not None:
        cfg.bw_seconds = float(data["bw_seconds"])

    if "video_rates_p2p" in data and data["video_rates_p2p"]:
        cfg.video_rates_p2p = [float(x) for x in data["video_rates_p2p"]]
    if "video_rates_relay" in data and data["video_rates_relay"]:
        cfg.video_rates_relay = [float(x) for x in data["video_rates_relay"]]

    if not cfg.relay_sni and cfg.relay_host:
        cfg.relay_sni = cfg.relay_host
    return cfg


def resolve_relay_password(cfg: BenchConfig) -> Optional[str]:
    """Read relay secret from env var first, then optional password_cmd; never log or persist."""
    if cfg.relay_password_env:
        val = os.environ.get(cfg.relay_password_env, "").strip()
        if val:
            return val
    if cfg.relay_password_cmd:
        out = subprocess.check_output(cfg.relay_password_cmd, shell=True, text=True, timeout=20).strip()
        if out:
            return out
    return None
