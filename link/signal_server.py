"""Lightweight TCP signaling and Tier-2 fallback relay server."""

import hmac
import logging
import selectors
import socket
import sys
import threading
import time
from typing import Any, Dict, Optional, Tuple

from .transport import recv_json_line, send_json_line, set_tcp_low_latency, splice_sockets

LOG = logging.getLogger("p2p-link.signal")


def _auth_ok(expected: str, provided: Any) -> bool:
    if not expected:
        return True
    if not isinstance(provided, str):
        return False
    return hmac.compare_digest(expected, provided)


class SignalServer:
    """Thread-per-connection signaling + fallback relay hub."""

    def __init__(self, listen_host: str, listen_port: int, auth_token: str) -> None:
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.auth_token = auth_token
        self._lock = threading.Lock()
        self._agents: Dict[str, Tuple[socket.socket, threading.Lock]] = {}
        self._pending: Dict[str, Dict[str, Any]] = {}
        self._srv: Optional[socket.socket] = None
        self._stop = threading.Event()

    def start(self) -> int:
        family = socket.AF_INET6 if ":" in self.listen_host else socket.AF_INET
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.listen_host, self.listen_port))
        srv.listen(64)
        srv.settimeout(1.0)
        self._srv = srv
        actual_port = int(srv.getsockname()[1])
        LOG.info("listening on %s:%d", self.listen_host, actual_port)
        return actual_port

    def serve_forever(self) -> None:
        assert self._srv is not None
        try:
            while not self._stop.is_set():
                try:
                    conn, addr = self._srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                set_tcp_low_latency(conn)
                t = threading.Thread(target=self._handle_conn, args=(conn, addr), daemon=True)
                t.start()
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
            self._srv = None
        with self._lock:
            for s, _ in list(self._agents.values()):
                try:
                    s.close()
                except OSError:
                    pass
            self._agents.clear()

    def _handle_conn(self, conn: socket.socket, addr: Any) -> None:
        should_close = True
        try:
            conn.settimeout(10.0)
            req = recv_json_line(conn)
            if not req or not _auth_ok(self.auth_token, req.get("token")):
                try:
                    send_json_line(conn, {"ok": False, "error": "unauthorized"})
                except OSError:
                    pass
                return

            op = req.get("op")
            if op == "REGISTER":
                self._handle_register(conn, req)
            elif op == "DIAL":
                should_close = False
                self._handle_dial(conn, req)
            elif op == "RELAY_ACCEPT":
                should_close = False
                self._handle_relay_accept(conn, req)
            else:
                send_json_line(conn, {"ok": False, "error": "unknown_op"})
        except Exception as exc:
            LOG.debug("conn %s error: %s", addr, exc)
        finally:
            if should_close:
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle_register(self, conn: socket.socket, req: Dict[str, Any]) -> None:
        peer = str(req.get("peer", "")).strip()
        if not peer:
            send_json_line(conn, {"ok": False, "error": "missing_peer"})
            return

        wlock = threading.Lock()
        with self._lock:
            old = self._agents.get(peer)
            self._agents[peer] = (conn, wlock)
        if old is not None and old[0] is not conn:
            try:
                old[0].close()
            except OSError:
                pass

        LOG.info("registered peer=%s", peer)
        with wlock:
            send_json_line(conn, {"ok": True})

        conn.settimeout(60.0)
        try:
            while not self._stop.is_set():
                msg = recv_json_line(conn)
                if msg is None:
                    break
                if msg.get("op") == "PING":
                    with wlock:
                        send_json_line(conn, {"op": "PONG"})
        finally:
            with self._lock:
                cur = self._agents.get(peer)
                if cur is not None and cur[0] is conn:
                    self._agents.pop(peer, None)
            LOG.info("disconnected peer=%s", peer)

    def _handle_dial(self, client_sock: socket.socket, req: Dict[str, Any]) -> None:
        peer = str(req.get("peer", "")).strip()
        session_id = str(req.get("session_id", "")).strip()
        target_port = int(req.get("target_port", 22))
        cb_ip = str(req.get("callback_ip", "")).strip()
        cb_port = int(req.get("callback_port", 0))

        with self._lock:
            agent_entry = self._agents.get(peer)
            if agent_entry is None or not session_id:
                agent_entry = None
            else:
                ev = threading.Event()
                self._pending[session_id] = {"event": ev, "agent_sock": None}

        if agent_entry is None:
            try:
                send_json_line(client_sock, {"ok": False, "error": "peer_offline"})
            except OSError:
                pass
            client_sock.close()
            return

        agent_sock, wlock = agent_entry
        try:
            with wlock:
                send_json_line(
                    agent_sock,
                    {
                        "op": "INCOMING",
                        "session_id": session_id,
                        "target_port": target_port,
                        "callback_ip": cb_ip,
                        "callback_port": cb_port,
                    },
                )
        except OSError:
            with self._lock:
                self._pending.pop(session_id, None)
            try:
                send_json_line(client_sock, {"ok": False, "error": "agent_write_failed"})
            except OSError:
                pass
            client_sock.close()
            return

        # Wait up to 4.0s for RELAY_ACCEPT, exiting early if client already accepted Direct P2P and closed
        sel = selectors.DefaultSelector()
        sel.register(client_sock, selectors.EVENT_READ)
        deadline = time.monotonic() + 4.0
        agent_relay_sock: Optional[socket.socket] = None
        client_closed = False
        try:
            while time.monotonic() < deadline:
                if ev.wait(timeout=0.05):
                    with self._lock:
                        slot = self._pending.pop(session_id, None)
                    if slot and slot.get("agent_sock") is not None:
                        agent_relay_sock = slot["agent_sock"]
                    break
                # Check if client already closed signaling connection (meaning P2P succeeded)
                if sel.select(timeout=0.0):
                    try:
                        peek = client_sock.recv(1, socket.MSG_PEEK)
                        if not peek:
                            client_closed = True
                            break
                    except OSError:
                        client_closed = True
                        break
        finally:
            sel.close()
            with self._lock:
                self._pending.pop(session_id, None)

        if agent_relay_sock is not None and not client_closed:
            LOG.info("relay session=%s peer=%s port=%d", session_id[:8], peer, target_port)
            try:
                send_json_line(client_sock, {"ok": True, "mode": "relay"})
                send_json_line(agent_relay_sock, {"ok": True})
                splice_sockets(client_sock, agent_relay_sock)
                return
            except OSError:
                pass

        for s in (client_sock, agent_relay_sock):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass

    def _handle_relay_accept(self, agent_relay_sock: socket.socket, req: Dict[str, Any]) -> None:
        session_id = str(req.get("session_id", "")).strip()
        with self._lock:
            slot = self._pending.get(session_id)
            if slot is None or slot.get("agent_sock") is not None:
                slot = None
            else:
                slot["agent_sock"] = agent_relay_sock
                slot["event"].set()

        if slot is None:
            try:
                send_json_line(agent_relay_sock, {"ok": False, "error": "session_expired"})
            except OSError:
                pass
            agent_relay_sock.close()


def run_signal_command(cfg: Dict[str, Any]) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )
    srv = SignalServer(
        listen_host=str(cfg.get("listen_host", "127.0.0.1")),
        listen_port=int(cfg.get("listen_port", 9443)),
        auth_token=str(cfg.get("auth_token", "")),
    )
    srv.start()
    srv.serve_forever()
    return 0
