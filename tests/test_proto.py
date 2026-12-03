import json
import socket
import struct
import threading
import unittest

from bench.proto import (
    ACK_MAGIC,
    MSG_CMD,
    MSG_RTT_REQ,
    REMOTE_TCP_HANDLER_SNIPPET,
    REMOTE_UDP_HANDLER_SNIPPET,
    TCP_ACK_FMT,
    pack_tcp_msg,
    run_tcp_client_suite,
    run_udp_client_suite,
)


def _load_snippet_ns(code: str) -> dict:
    ns = {}
    exec(compile(code, "<snippet>", "exec"), ns)
    return ns


class TestProtoLoopback(unittest.TestCase):
    def test_tcp_loopback_normal_and_drop_mode(self):
        ns = _load_snippet_ns(REMOTE_TCP_HANDLER_SNIPPET)
        serve_tcp_bench = ns["serve_tcp_bench"]

        for drop_mode in (False, True):
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]

            def server_thread():
                conn, _ = srv.accept()
                try:
                    serve_tcp_bench(conn)
                finally:
                    conn.close()
                    srv.close()

            t = threading.Thread(target=server_thread, daemon=True)
            t.start()

            cli = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            try:
                res = run_tcp_client_suite(
                    cli,
                    video_rates=[3.0],
                    drop_stale_pframes=drop_mode,
                    num_rtt=5,
                    num_frames=12,
                    bw_seconds=0.2,
                    sock_timeout=5.0,
                )
            finally:
                cli.close()
            t.join(timeout=5.0)

            self.assertEqual(res["rtt"]["recv"], 5)
            self.assertEqual(res["rtt"]["loss_pct"], 0.0)
            self.assertGreater(res["max_bw_mbps"], 5.0)
            self.assertEqual(res["video"]["3"]["frames_sent"], 12)
            self.assertGreater(res["video"]["3"]["frame_delivery_pct"], 90.0)

    def test_recv_tcp_msg_skips_trailing_ackf_frames(self):
        """Regression test: late ACKF bytes before a P2PT header must not desync stream framing."""
        ns = _load_snippet_ns(REMOTE_TCP_HANDLER_SNIPPET)
        recv_tcp_msg = ns["recv_tcp_msg"]

        s_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s_srv.bind(("127.0.0.1", 0))
        s_srv.listen(1)
        port = s_srv.getsockname()[1]

        cli = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        conn, _ = s_srv.accept()
        try:
            # Send 2 trailing ACKF packets followed by a genuine CMD packet
            cli.sendall(struct.pack(TCP_ACK_FMT, ACK_MAGIC, 10, 12345))
            cli.sendall(struct.pack(TCP_ACK_FMT, ACK_MAGIC, 11, 12346))
            cli.sendall(pack_tcp_msg(MSG_CMD, 0, 0, 0, json.dumps({"op": "QUIT"}).encode("utf-8")))

            mtype, _fl, _fid, _sts, pl = recv_tcp_msg(conn)
            self.assertEqual(mtype, MSG_CMD)
            self.assertEqual(json.loads(pl.decode("utf-8"))["op"], "QUIT")
        finally:
            conn.close()
            cli.close()
            s_srv.close()

    def test_udp_loopback_suite(self):
        ns = _load_snippet_ns(REMOTE_UDP_HANDLER_SNIPPET)
        serve_udp_bench = ns["serve_udp_bench"]

        rs = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rs.bind(("127.0.0.1", 0))
        rport = rs.getsockname()[1]

        def server_thread():
            def sfn(b, addr):
                rs.sendto(b, addr)

            def rfn(timeout_s):
                rs.settimeout(max(0.0, timeout_s))
                try:
                    d, a = rs.recvfrom(4096)
                    return d, a
                except (socket.timeout, BlockingIOError):
                    return None, None

            try:
                serve_udp_bench(sfn, rfn)
            finally:
                rs.close()

        t = threading.Thread(target=server_thread, daemon=True)
        t.start()

        ls = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ls.bind(("127.0.0.1", 0))

        def l_send(b):
            ls.sendto(b, ("127.0.0.1", rport))

        def l_recv(timeout_s):
            ls.settimeout(max(0.0, timeout_s))
            try:
                d, _a = ls.recvfrom(4096)
                return d
            except (socket.timeout, BlockingIOError):
                return None

        try:
            res = run_udp_client_suite(
                l_send,
                l_recv,
                video_rates=[3.0],
                num_rtt=5,
                num_frames=12,
                bw_seconds=0.2,
                bw_target_mbps=20.0,
            )
        finally:
            ls.close()
        t.join(timeout=5.0)

        self.assertEqual(res["rtt"]["recv"], 5)
        self.assertEqual(res["rtt"]["loss_pct"], 0.0)
        self.assertGreater(res["max_bw_mbps"], 1.0)
        self.assertEqual(res["video"]["3"]["frame_delivery_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
