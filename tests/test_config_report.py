import json
import os
import tempfile
import unittest

from bench.config import load_config
from bench.report import generate_markdown_report, sanitize_run_data


class TestConfigAndReport(unittest.TestCase):
    def test_config_file_and_cli_override(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "cfg.json")
            with open(p, "w", encoding="utf-8") as f:
                json.dump({"peer_ssh": "file-peer", "relay_host": "203.0.113.10", "relay_port": 9090}, f)
            cfg = load_config(p, {"peer_ssh": "cli-peer", "relay_port": None})
            self.assertEqual(cfg.peer_ssh, "cli-peer")
            self.assertEqual(cfg.relay_host, "203.0.113.10")
            self.assertEqual(cfg.relay_port, 9090)

    def test_report_generation_and_sanitize(self):
        sample = {
            "meta": {
                "timestamp": "2026-01-15T20:00:00+08:00",
                "peer_ssh": "secret-peer-alias",
                "relay_label": "Private Relay",
                "relay_host": "198.51.100.88",
                "relay_port": 9090,
            },
            "baseline": {
                "local": {
                    "hostname": "my-secret-laptop.local",
                    "name": "en0",
                    "ipv4": "192.168.50.10",
                    "ipv6_secured": "2001:db8:aaaa:1::2",
                    "stun": {"nat_type": "Symmetric (port changed)", "ext_ip": "198.51.100.77", "ports": [1001, 1002]},
                    "pings": {},
                },
                "remote": {
                    "hostname": "my-secret-mini.local",
                    "name": "en1",
                    "ipv4": "10.0.0.5",
                    "ipv6_secured": "2001:db8:bbbb:2::3",
                    "stun": {"nat_type": "Symmetric (port changed)", "ext_ip": "203.0.113.99", "ports": [2001, 2002]},
                    "pings": {},
                },
                "tailscale": {"available": False},
            },
            "schemes": [
                {
                    "id": "ipv6-p2p-tcp-drop",
                    "name": "IPv6 P2P 直连 TCP (防膨胀丢旧帧模式)",
                    "status": "ok",
                    "max_bw_mbps": 115.0,
                    "rtt": {"min_ms": 44.0, "p50_ms": 47.0, "p95_ms": 52.0, "max_ms": 54.0, "stdev_ms": 2.3, "loss_pct": 0.0},
                    "video": {
                        "30": {
                            "target_mbps": 30,
                            "achieved_mbps": 30.1,
                            "frames_sent": 180,
                            "frames_completed": 180,
                            "frame_delivery_pct": 100.0,
                            "stutter_gt33ms_pct": 0.0,
                            "stutter_gt33ms_cnt": 0,
                            "freeze_gt50ms_cnt": 0,
                            "jitter_p95_ms": 6.5,
                            "jitter_max_ms": 9.8,
                            "frame_rtt_p50_ms": 65.0,
                            "frame_rtt_p95_ms": 70.0,
                            "frame_rtt_max_ms": 84.0,
                        }
                    },
                    "path_note": "直连 P2P IPv6 (en1 -> en0，对端实见 2001:db8:cccc::1)",
                    "peer_observed_ip": "2001:db8:cccc::1",
                    "bw_dur_s": 3.0,
                    "verdict": "30Mbps+ 原画推荐",
                }
            ],
        }
        md = generate_markdown_report(sample, sanitize=True)
        self.assertIn("IPv6 P2P 直连 TCP", md)
        self.assertNotIn("secret-peer-alias", md)
        self.assertNotIn("my-secret-laptop.local", md)
        self.assertNotIn("192.168.50.10", md)
        self.assertNotIn("Private Relay", md)
        self.assertIn("Cloud Relay", md)


if __name__ == "__main__":
    unittest.main()
