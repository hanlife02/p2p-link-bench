"""Persistent peer agent daemon supporting Direct IPv6 P2P callbacks and automatic relay fallback."""

import logging
import socket
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from .transport import (
    bind_socket_to_iface,
    dial_signal,
    discover_physical_nic,
    recv_json_line,
    send_json_line,
    set_tcp_low_latency,
    splice_sockets,
)

LOG = logging.getLogger("p2p-link.agent")


def _try_direct_ipv6_p2p(
    callback_ip: str,
    callback_port: int,
    session_id: str,
    timeout: float = 1.8,
) -> Optional[socket.socket]:
    if not callback_ip or callback_port <= 0:
        return None
    s: Optional[socket.socket] = None
    try:
        nic = discover_physical_nic().get("name")
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        if callback_ip not in ("::1", "::ffff:127.0.0.1"):
            bind_socket_to_iface(s, socket.AF_INET6, nic)
        set_tcp_low_latency(s)
        s.settimeout(timeout)
        s.connect((callback_ip, callback_port))
        send_json_line(s, {"op": "P2P_HELLO", "session_id": session_id})
        s.settimeout(1.5)
        ack = recv_json_line(s)
        if ack and ack.get("ok"):
            return s
    except Exception as exc:
        LOG.warning("Direct IPv6 P2P callback %s:%d failed: %s", callback_ip, callback_port, exc)
    if s is not None:
        try:
            s.close()
        except OSError:
            pass
    return None


def handle_incoming_session(cfg: Dict[str, Any], msg: Dict[str, Any]) -> None:
    session_id = str(msg.get("session_id", ""))
    target_port = int(msg.get("target_port", 22))
    cb_ip = str(msg.get("callback_ip", ""))
    cb_port = int(msg.get("callback_port", 0))
    allowed: List[int] = [int(p) for p in cfg.get("allowed_ports", [22])]

    if target_port not in allowed:
        LOG.warning("Rejected disallowed target_port=%d (session=%s)", target_port, session_id[:8])
        return

    # Tier 1: Direct IPv6 P2P callback
    remote_sock = _try_direct_ipv6_p2p(cb_ip, cb_port, session_id)
    mode = "direct-ipv6-p2p"

    # Tier 2: Automatic relay fallback
    if remote_sock is None:
        mode = "relay-tcp"
        try:
            rs = dial_signal(cfg, timeout=3.5)
            send_json_line(rs, {"op": "RELAY_ACCEPT", "session_id": session_id, "token": cfg.get("auth_token", "")})
            rs.settimeout(3.5)
            ack = recv_json_line(rs)
            if not ack or not ack.get("ok"):
                rs.close()
                return
            remote_sock = rs
        except Exception as exc:
            LOG.warning("Relay accept failed (session=%s): %s", session_id[:8], exc)
            return

    # Connect to local service (e.g. 127.0.0.1:22)
    try:
        local_sock = socket.create_connection(("127.0.0.1", target_port), timeout=3.0)
        set_tcp_low_latency(local_sock)
    except Exception as exc:
        LOG.warning("Local service 127.0.0.1:%d connect failed: %s", target_port, exc)
        remote_sock.close()
        return

    LOG.info("bridging session=%s port=%d mode=%s", session_id[:8], target_port, mode)
    splice_sockets(remote_sock, local_sock)


class PeerAgent:
    """Reconnecting agent worker."""

    def __init__(self, cfg: Dict[str, Any]) -> None:
        self.cfg = cfg
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def run_forever(self) -> None:
        backoffs = [1, 2, 5, 10]
        attempt = 0
        while not self._stop.is_set():
            sock: Optional[socket.socket] = None
            hb_stop = threading.Event()
            try:
                sock = dial_signal(self.cfg, timeout=5.0)
                send_json_line(
                    sock,
                    {
                        "op": "REGISTER",
                        "peer": self.cfg["peer"],
                        "token": self.cfg.get("auth_token", ""),
                    },
                )
                sock.settimeout(5.0)
                ack = recv_json_line(sock)
                if not ack or not ack.get("ok"):
                    raise RuntimeError(f"Register rejected: {ack}")

                LOG.info("registered peer=%s with signaling server", self.cfg["peer"])
                attempt = 0
                wlock = threading.Lock()

                def heartbeat() -> None:
                    while not hb_stop.wait(20.0):
                        try:
                            with wlock:
                                send_json_line(sock, {"op": "PING"})
                        except OSError:
                            break

                threading.Thread(target=heartbeat, daemon=True).start()
                sock.settimeout(45.0)

                while not self._stop.is_set():
                    msg = recv_json_line(sock)
                    if msg is None:
                        break
                    if msg.get("op") == "INCOMING":
                        t = threading.Thread(target=handle_incoming_session, args=(self.cfg, msg), daemon=True)
                        t.start()
            except Exception as exc:
                if not self._stop.is_set():
                    LOG.warning("signaling loop disconnected: %s", exc)
            finally:
                hb_stop.set()
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

            if self._stop.is_set():
                break
            wait_s = backoffs[min(attempt, len(backoffs) - 1)]
            attempt += 1
            self._stop.wait(wait_s)


def run_agent_command(cfg: Dict[str, Any]) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )
    PeerAgent(cfg).run_forever()
    return 0
