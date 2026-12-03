import os
import socket
import threading
import time
import unittest
from unittest import mock

from link.agent import PeerAgent
from link.proxy import connect_to_peer
from link.signal_server import SignalServer


def _start_echo_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break

            def echo(c):
                try:
                    c.sendall(b"BANNER-ECHO-1.0\r\n")
                    while True:
                        d = c.recv(4096)
                        if not d:
                            break
                        c.sendall(b"ECHO:" + d)
                except OSError:
                    pass
                finally:
                    c.close()

            threading.Thread(target=echo, args=(conn,), daemon=True).start()
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, stop, t


class TestLinkEngine(unittest.TestCase):
    def setUp(self):
        self.token = "test-secret-token-123"
        self.echo_port, self.echo_stop, self.echo_thread = _start_echo_server()
        self.sig = SignalServer("127.0.0.1", 0, self.token)
        self.sig_port = self.sig.start()
        self.sig_thread = threading.Thread(target=self.sig.serve_forever, daemon=True)
        self.sig_thread.start()

        self.agent_cfg = {
            "peer": "test-mini",
            "auth_token": self.token,
            "allowed_ports": [self.echo_port],
            "signal_mode": "direct",
            "signal_host": "127.0.0.1",
            "signal_port": self.sig_port,
        }
        self.agent = PeerAgent(self.agent_cfg)
        self.agent_thread = threading.Thread(target=self.agent.run_forever, daemon=True)
        self.agent_thread.start()

        # Wait until agent registers with SignalServer
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with self.sig._lock:
                if "test-mini" in self.sig._agents:
                    break
            time.sleep(0.05)
        with self.sig._lock:
            self.assertIn("test-mini", self.sig._agents)

    def tearDown(self):
        self.agent.stop()
        self.sig.stop()
        self.echo_stop.set()
        self.agent_thread.join(timeout=2.0)
        self.sig_thread.join(timeout=2.0)
        self.echo_thread.join(timeout=2.0)

    def test_tier1_direct_ipv6_p2p_callback(self):
        cli_cfg = {
            "auth_token": self.token,
            "signal_mode": "direct",
            "signal_host": "127.0.0.1",
            "signal_port": self.sig_port,
            "local_ipv6_override": "::1",
        }
        sock, mode = connect_to_peer(cli_cfg, peer="test-mini", target_port=self.echo_port, p2p_timeout=2.0)
        try:
            self.assertEqual(mode, "direct-ipv6-p2p")
            banner = sock.recv(64)
            self.assertEqual(banner, b"BANNER-ECHO-1.0\r\n")
            sock.sendall(b"hello-p2p")
            resp = sock.recv(64)
            self.assertEqual(resp, b"ECHO:hello-p2p")
        finally:
            sock.close()

    def test_tier2_automatic_relay_fallback_when_no_ipv6(self):
        cli_cfg = {
            "auth_token": self.token,
            "signal_mode": "direct",
            "signal_host": "127.0.0.1",
            "signal_port": self.sig_port,
        }
        with mock.patch.dict(os.environ, {"P2P_LINK_NO_IPV6": "1"}):
            sock, mode = connect_to_peer(cli_cfg, peer="test-mini", target_port=self.echo_port, p2p_timeout=2.0)
        try:
            self.assertEqual(mode, "relay-tcp")
            banner = sock.recv(64)
            self.assertEqual(banner, b"BANNER-ECHO-1.0\r\n")
            sock.sendall(b"hello-relay")
            resp = sock.recv(64)
            self.assertEqual(resp, b"ECHO:hello-relay")
        finally:
            sock.close()

    def test_disallowed_port_rejected(self):
        cli_cfg = {
            "auth_token": self.token,
            "signal_mode": "direct",
            "signal_host": "127.0.0.1",
            "signal_port": self.sig_port,
            "local_ipv6_override": "::1",
        }
        # Disallowed port should not bridge; connect_to_peer raises RuntimeError without fallback
        with self.assertRaises(RuntimeError):
            connect_to_peer(cli_cfg, peer="test-mini", target_port=self.echo_port + 1, p2p_timeout=0.8)


if __name__ == "__main__":
    unittest.main()
