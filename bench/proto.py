"""Shared TCP stream and UDP datagram benchmark protocols for local & remote runners."""

import json
import socket
import struct
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from .metrics import calc_rtt_stats, calc_video_stats

TCP_MAGIC = b"P2PT"
ACK_MAGIC = b"ACKF"
TCP_HDR_FMT = "!4sBBHQI"
TCP_HDR_LEN = struct.calcsize(TCP_HDR_FMT)
TCP_ACK_FMT = "!4sHQ"
TCP_ACK_LEN = struct.calcsize(TCP_ACK_FMT)

UDP_MAGIC = b"P2PU"
UDP_HDR_FMT = "!4sBBHHHQ"
UDP_HDR_LEN = struct.calcsize(UDP_HDR_FMT)
UDP_CHUNK_MAX = 1140

MSG_RTT_REQ = 1
MSG_RTT_RESP = 2
MSG_FRAME = 3
MSG_STAGE_DONE = 4
MSG_BW_DATA = 5
MSG_BW_END = 6
MSG_CMD = 8


def json_dumps_bytes(obj: Any) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _json_loads_bytes(b: bytes) -> Dict[str, Any]:
    return json.loads(b.decode("utf-8"))


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def pack_tcp_msg(msg_type: int, flags: int, frame_id: int, send_ts_us: int, payload: bytes) -> bytes:
    return struct.pack(TCP_HDR_FMT, TCP_MAGIC, msg_type, flags, frame_id, send_ts_us, len(payload)) + payload


def recv_tcp_msg(sock: socket.socket) -> Tuple[int, int, int, int, bytes]:
    hdr = recv_exact(sock, TCP_HDR_LEN)
    magic, msg_type, flags, frame_id, send_ts_us, plen = struct.unpack(TCP_HDR_FMT, hdr)
    if magic != TCP_MAGIC:
        raise ValueError("bad tcp magic: %r" % (magic,))
    payload = recv_exact(sock, plen) if plen > 0 else b""
    return msg_type, flags, frame_id, send_ts_us, payload


def run_tcp_client_suite(
    sock: socket.socket,
    video_rates: List[float],
    drop_stale_pframes: bool = False,
    num_rtt: int = 40,
    num_frames: int = 180,
    bw_seconds: float = 3.0,
    sock_timeout: float = 12.0,
) -> Dict[str, Any]:
    """Run Local-side TCP benchmark client against a connected peer running serve_tcp_bench."""
    rtts: List[float] = []
    payload_1k = b"R" * 1000
    sock.settimeout(sock_timeout)
    for i in range(num_rtt):
        t0 = time.monotonic()
        ts_us = int(t0 * 1_000_000)
        sock.sendall(pack_tcp_msg(MSG_RTT_REQ, 0, i, ts_us, payload_1k))
        mtype, _fl, _fid, _ts, _pl = recv_tcp_msg(sock)
        if mtype == MSG_RTT_RESP:
            rtts.append((time.monotonic() - t0) * 1000.0)
        time.sleep(0.02)
    rtt_stats = calc_rtt_stats(rtts, num_rtt)

    video_results: Dict[str, Any] = {}
    for mbps in video_rates:
        cmd = json_dumps_bytes({"op": "VIDEO", "mbps": mbps, "frames": num_frames, "fps": 60, "drop_mode": drop_stale_pframes})
        sock.sendall(pack_tcp_msg(MSG_CMD, 0, 0, 0, cmd))

        frame_records: List[Tuple[int, int, int, int, float]] = []
        app_dropped = 0
        sock.settimeout(sock_timeout)
        while True:
            mtype, _fl, fid, sts, pl = recv_tcp_msg(sock)
            now_us = int(time.monotonic() * 1_000_000)
            if mtype == MSG_FRAME:
                sock.sendall(struct.pack(TCP_ACK_FMT, ACK_MAGIC, fid, sts))
                frame_records.append((fid, sts, now_us, len(pl), -1.0))
            elif mtype == MSG_STAGE_DONE:
                info = _json_loads_bytes(pl)
                app_dropped = int(info.get("app_dropped", 0))
                ack_map = info.get("ack_rtts", {})
                updated: List[Tuple[int, int, int, int, float]] = []
                for f_id, f_sts, f_rts, f_len, _ in frame_records:
                    updated.append((f_id, f_sts, f_rts, f_len, float(ack_map.get(str(f_id), -1.0))))
                frame_records = updated
                break
        key = str(int(mbps) if float(mbps).is_integer() else mbps)
        video_results[key] = calc_video_stats(
            frame_records,
            target_mbps=mbps,
            total_frames=num_frames,
            fps=60,
            app_dropped_frames=app_dropped,
        )

    cmd = json_dumps_bytes({"op": "BW", "seconds": bw_seconds})
    sock.sendall(pack_tcp_msg(MSG_CMD, 0, 0, 0, cmd))
    total_bytes = 0
    t_first: Optional[float] = None
    t_last: Optional[float] = None
    sock.settimeout(sock_timeout)
    while True:
        mtype, _fl, _fid, _sts, pl = recv_tcp_msg(sock)
        now = time.monotonic()
        if mtype == MSG_BW_DATA:
            if t_first is None:
                t_first = now
            t_last = now
            total_bytes += len(pl)
        elif mtype == MSG_BW_END:
            break
    dur = max((t_last - t_first) if (t_first is not None and t_last is not None and t_last > t_first) else bw_seconds, 0.05)
    max_bw_mbps = round((total_bytes * 8.0 / dur / 1_000_000.0), 2)

    sock.sendall(pack_tcp_msg(MSG_CMD, 0, 0, 0, json_dumps_bytes({"op": "QUIT"})))
    return {
        "rtt": rtt_stats,
        "video": video_results,
        "max_bw_mbps": max_bw_mbps,
        "bw_bytes": total_bytes,
        "bw_dur_s": round(dur, 2),
    }


REMOTE_TCP_HANDLER_SNIPPET = r'''
import json, select, socket, struct, time

TCP_MAGIC = b"P2PT"
ACK_MAGIC = b"ACKF"
TCP_HDR_FMT = "!4sBBHQI"
TCP_HDR_LEN = struct.calcsize(TCP_HDR_FMT)
TCP_ACK_FMT = "!4sHQ"
TCP_ACK_LEN = struct.calcsize(TCP_ACK_FMT)

MSG_RTT_REQ = 1
MSG_RTT_RESP = 2
MSG_FRAME = 3
MSG_STAGE_DONE = 4
MSG_BW_DATA = 5
MSG_BW_END = 6
MSG_CMD = 8

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        c = sock.recv(n - len(buf))
        if not c:
            raise EOFError("closed")
        buf.extend(c)
    return bytes(buf)

def pack_tcp_msg(mtype, flags, fid, sts, pl):
    return struct.pack(TCP_HDR_FMT, TCP_MAGIC, mtype, flags, fid, sts, len(pl)) + pl

def recv_tcp_msg(sock):
    while True:
        magic = recv_exact(sock, 4)
        if magic == ACK_MAGIC:
            recv_exact(sock, TCP_ACK_LEN - 4)
            continue
        if magic != TCP_MAGIC:
            raise ValueError("bad tcp magic")
        rest = recv_exact(sock, TCP_HDR_LEN - 4)
        mtype, flags, fid, sts, plen = struct.unpack("!BBHQI", rest)
        pl = recv_exact(sock, plen) if plen > 0 else b""
        return mtype, flags, fid, sts, pl

def build_60fps_sizes(target_mbps, num_frames=180, fps=60):
    dur = num_frames / float(fps)
    total = int(target_mbps * 1_000_000 / 8.0 * dur)
    weights = [3.0 if (i % 60 == 0) else 1.0 for i in range(num_frames)]
    wsum = sum(weights)
    return [max(256, int(total * (w / wsum))) for w in weights]

def serve_tcp_bench(conn):
    conn.settimeout(25.0)
    while True:
        mtype, flags, fid, sts, pl = recv_tcp_msg(conn)
        if mtype == MSG_RTT_REQ:
            conn.sendall(pack_tcp_msg(MSG_RTT_RESP, 0, fid, sts, pl))
        elif mtype == MSG_CMD:
            cmd = json.loads(pl.decode("utf-8"))
            op = cmd.get("op")
            if op == "QUIT":
                break
            elif op == "VIDEO":
                mbps = float(cmd["mbps"])
                nframes = int(cmd.get("frames", 180))
                fps = int(cmd.get("fps", 60))
                drop_mode = bool(cmd.get("drop_mode", False))
                sizes = build_60fps_sizes(mbps, nframes, fps)
                interval = 1.0 / float(fps)
                ack_rtts = {}
                ack_buf = bytearray()
                app_dropped = 0
                sent_frames = 0
                try:
                    conn.setsockopt(socket.IPPROTO_TCP, 0x201, 65536 if drop_mode else 131072)
                except OSError:
                    pass

                def drain_acks():
                    while True:
                        r, _, _ = select.select([conn], [], [], 0)
                        if not r:
                            break
                        try:
                            chunk = conn.recv(4096)
                            if not chunk:
                                break
                            ack_buf.extend(chunk)
                        except BlockingIOError:
                            break
                    while len(ack_buf) >= TCP_ACK_LEN:
                        magic, afid, asts = struct.unpack(TCP_ACK_FMT, bytes(ack_buf[:TCP_ACK_LEN]))
                        if magic != ACK_MAGIC:
                            del ack_buf[0]
                            continue
                        del ack_buf[:TCP_ACK_LEN]
                        ack_rtts[str(afid)] = round((time.monotonic() * 1_000_000 - asts) / 1000.0, 2)

                t_start = time.monotonic()
                for i, sz in enumerate(sizes):
                    target_t = t_start + i * interval
                    now = time.monotonic()
                    if target_t > now:
                        time.sleep(target_t - now)
                    drain_acks()
                    is_iframe = (i % 60 == 0)
                    if drop_mode and not is_iframe:
                        if (sent_frames - len(ack_rtts)) > 5:
                            app_dropped += 1
                            continue
                    ts_us = int(time.monotonic() * 1_000_000)
                    pkt = pack_tcp_msg(MSG_FRAME, 1 if is_iframe else 0, i, ts_us, b"V" * sz)
                    conn.sendall(pkt)
                    sent_frames += 1

                end_wait = time.monotonic() + 1.5
                while time.monotonic() < end_wait and len(ack_rtts) < (nframes - app_dropped):
                    drain_acks()
                    time.sleep(0.01)
                if len(ack_buf) % TCP_ACK_LEN != 0:
                    ack_buf.extend(recv_exact(conn, TCP_ACK_LEN - (len(ack_buf) % TCP_ACK_LEN)))
                while len(ack_buf) >= TCP_ACK_LEN:
                    magic, afid, asts = struct.unpack(TCP_ACK_FMT, bytes(ack_buf[:TCP_ACK_LEN]))
                    del ack_buf[:TCP_ACK_LEN]
                    if magic == ACK_MAGIC:
                        ack_rtts[str(afid)] = round((time.monotonic() * 1_000_000 - asts) / 1000.0, 2)

                done_pl = json.dumps({"app_dropped": app_dropped, "ack_rtts": ack_rtts}).encode("utf-8")
                conn.sendall(pack_tcp_msg(MSG_STAGE_DONE, 0, 0, 0, done_pl))
            elif op == "BW":
                try:
                    conn.setsockopt(socket.IPPROTO_TCP, 0x201, 1048576)
                except OSError:
                    pass
                secs = float(cmd.get("seconds", 3.0))
                chunk = b"B" * 65536
                t0 = time.monotonic()
                while time.monotonic() - t0 < secs:
                    conn.sendall(pack_tcp_msg(MSG_BW_DATA, 0, 0, 0, chunk))
                conn.sendall(pack_tcp_msg(MSG_BW_END, 0, 0, 0, b""))
'''


def run_udp_client_suite(
    send_fn: Callable[[bytes], None],
    recv_fn: Callable[[float], Optional[bytes]],
    video_rates: List[float],
    num_rtt: int = 40,
    num_frames: int = 180,
    bw_seconds: float = 3.0,
    bw_target_mbps: float = 55.0,
) -> Dict[str, Any]:
    """Run Local-side UDP benchmark using generic send_fn/recv_fn callbacks."""
    while recv_fn(0.05) is not None:
        pass

    rtts: List[float] = []
    pad = b"U" * 980
    for i in range(num_rtt):
        t0 = time.monotonic()
        ts_us = int(t0 * 1_000_000)
        pkt = struct.pack(UDP_HDR_FMT, UDP_MAGIC, 1, 0, i, 0, 1, ts_us) + pad
        send_fn(pkt)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            d = recv_fn(max(0.05, deadline - time.monotonic()))
            if d is None:
                break
            if len(d) >= UDP_HDR_LEN and d[:4] == UDP_MAGIC:
                _mg, mt, _fl, fid, _ci, _tc, _sts = struct.unpack(UDP_HDR_FMT, d[:UDP_HDR_LEN])
                if mt == 2 and fid == i:
                    rtts.append((time.monotonic() - t0) * 1000.0)
                    break
        time.sleep(0.02)
    rtt_stats = calc_rtt_stats(rtts, num_rtt)

    video_results: Dict[str, Any] = {}
    for mbps in video_rates:
        while recv_fn(0.03) is not None:
            pass
        cmd = json_dumps_bytes({"op": "VIDEO", "mbps": mbps, "frames": num_frames, "fps": 60})
        for _ in range(2):
            send_fn(struct.pack(UDP_HDR_FMT, UDP_MAGIC, 8, 0, 0, 0, 1, 0) + cmd)
            time.sleep(0.01)

        inflight: Dict[int, Dict[str, Any]] = {}
        completed_ids = set()
        frame_records: List[Tuple[int, int, int, int, float]] = []
        pkts_recv = 0
        pkts_sent_reported: Optional[int] = None
        ack_map: Dict[str, float] = {}

        idle_deadline = time.monotonic() + 6.0
        while time.monotonic() < idle_deadline:
            d = recv_fn(0.5)
            if d is None:
                if completed_ids or pkts_recv > 0:
                    d2 = recv_fn(0.4)
                    if d2 is None:
                        break
                    d = d2
                else:
                    continue
            if len(d) < UDP_HDR_LEN or d[:4] != UDP_MAGIC:
                continue
            _mg, mt, _fl, fid, cidx, ctot, sts = struct.unpack(UDP_HDR_FMT, d[:UDP_HDR_LEN])
            pl = d[UDP_HDR_LEN:]
            if mt == 3:
                pkts_recv += 1
                idle_deadline = time.monotonic() + 2.5
                if fid in completed_ids:
                    continue
                entry = inflight.get(fid)
                if entry is None:
                    entry = {"chunks": {}, "total": ctot, "sts": sts, "bytes": 0}
                    inflight[fid] = entry
                    if len(inflight) > 40:
                        oldest = min(inflight.keys())
                        if oldest < fid - 20:
                            inflight.pop(oldest, None)
                if cidx not in entry["chunks"]:
                    entry["chunks"][cidx] = True
                    entry["bytes"] += len(pl)
                if len(entry["chunks"]) >= entry["total"]:
                    now_us = int(time.monotonic() * 1_000_000)
                    completed_ids.add(fid)
                    inflight.pop(fid, None)
                    ack_pkt = struct.pack(UDP_HDR_FMT, UDP_MAGIC, 4, 0, fid, 0, 1, sts)
                    send_fn(ack_pkt)
                    frame_records.append((fid, sts, now_us, entry["bytes"], -1.0))
            elif mt == 5:
                info = _json_loads_bytes(pl)
                pkts_sent_reported = int(info.get("pkts_sent", pkts_recv))
                ack_map = info.get("ack_rtts", {})
                break

        updated = []
        for f_id, f_sts, f_rts, f_len, _ in frame_records:
            updated.append((f_id, f_sts, f_rts, f_len, float(ack_map.get(str(f_id), -1.0))))
        key = str(int(mbps) if float(mbps).is_integer() else mbps)
        video_results[key] = calc_video_stats(
            updated,
            target_mbps=mbps,
            total_frames=num_frames,
            fps=60,
            total_pkts_sent=pkts_sent_reported,
            total_pkts_recv=pkts_recv,
        )

    while recv_fn(0.03) is not None:
        pass
    cmd = json_dumps_bytes({"op": "BW", "seconds": bw_seconds, "target_mbps": bw_target_mbps})
    send_fn(struct.pack(UDP_HDR_FMT, UDP_MAGIC, 8, 0, 0, 0, 1, 0) + cmd)

    rx_pkts = 0
    rx_bytes = 0
    tx_pkts: Optional[int] = None
    t_first: Optional[float] = None
    t_last: Optional[float] = None
    deadline = time.monotonic() + bw_seconds + 3.0
    while time.monotonic() < deadline:
        d = recv_fn(0.5)
        if d is None:
            if rx_pkts > 0:
                break
            continue
        if len(d) < UDP_HDR_LEN or d[:4] != UDP_MAGIC:
            continue
        _mg, mt, _fl, _fid, _ci, _tc, sts = struct.unpack(UDP_HDR_FMT, d[:UDP_HDR_LEN])
        pl = d[UDP_HDR_LEN:]
        if mt == 6:
            now = time.monotonic()
            if t_first is None:
                t_first = now
            t_last = now
            rx_pkts += 1
            rx_bytes += len(pl)
        elif mt == 7:
            tx_pkts = sts
            break

    dur = max((t_last - t_first) if (t_first is not None and t_last is not None and t_last > t_first) else bw_seconds, 0.05)
    max_bw_mbps = round((rx_bytes * 8.0 / dur / 1_000_000.0), 2)
    bw_loss_pct = round(max(0.0, (1.0 - rx_pkts / float(tx_pkts)) * 100.0), 2) if tx_pkts else None

    for _ in range(2):
        send_fn(struct.pack(UDP_HDR_FMT, UDP_MAGIC, 8, 0, 0, 0, 1, 0) + json_dumps_bytes({"op": "QUIT"}))
        time.sleep(0.01)

    return {
        "rtt": rtt_stats,
        "video": video_results,
        "max_bw_mbps": max_bw_mbps,
        "bw_loss_pct": bw_loss_pct,
        "bw_rx_pkts": rx_pkts,
        "bw_tx_pkts": tx_pkts,
        "bw_dur_s": round(dur, 2),
    }


REMOTE_UDP_HANDLER_SNIPPET = r'''
import json, math, struct, time

UDP_MAGIC = b"P2PU"
UDP_HDR_FMT = "!4sBBHHHQ"
UDP_HDR_LEN = struct.calcsize(UDP_HDR_FMT)
UDP_CHUNK_MAX = 1140

def build_60fps_sizes(target_mbps, num_frames=180, fps=60):
    dur = num_frames / float(fps)
    total = int(target_mbps * 1_000_000 / 8.0 * dur)
    weights = [3.0 if (i % 60 == 0) else 1.0 for i in range(num_frames)]
    wsum = sum(weights)
    return [max(256, int(total * (w / wsum))) for w in weights]

def serve_udp_bench(send_to_peer, recv_from_peer):
    while True:
        d, addr = recv_from_peer(8.0)
        if d is None:
            break
        if len(d) < UDP_HDR_LEN or d[:4] != UDP_MAGIC:
            continue
        _mg, mt, fl, fid, _ci, _tc, sts = struct.unpack(UDP_HDR_FMT, d[:UDP_HDR_LEN])
        pl = d[UDP_HDR_LEN:]
        if mt == 1:
            resp = struct.pack(UDP_HDR_FMT, UDP_MAGIC, 2, fl, fid, 0, 1, sts) + pl
            send_to_peer(resp, addr)
        elif mt == 8:
            cmd = json.loads(pl.decode("utf-8"))
            op = cmd.get("op")
            if op == "QUIT":
                break
            elif op == "VIDEO":
                mbps = float(cmd["mbps"])
                nframes = int(cmd.get("frames", 180))
                fps = int(cmd.get("fps", 60))
                sizes = build_60fps_sizes(mbps, nframes, fps)
                interval = 1.0 / float(fps)
                pkts_sent = 0
                ack_rtts = {}

                def poll_acks():
                    while True:
                        ad, _ = recv_from_peer(0.0)
                        if ad is None:
                            break
                        if len(ad) >= UDP_HDR_LEN and ad[:4] == UDP_MAGIC:
                            _m, amt, _af, afid, _ac, _at, asts = struct.unpack(UDP_HDR_FMT, ad[:UDP_HDR_LEN])
                            if amt == 4:
                                ack_rtts[str(afid)] = round((time.monotonic() * 1_000_000 - asts) / 1000.0, 2)

                t_start = time.monotonic()
                for i, sz in enumerate(sizes):
                    target_t = t_start + i * interval
                    now = time.monotonic()
                    if target_t > now:
                        time.sleep(target_t - now)
                    poll_acks()
                    nchunks = max(1, math.ceil(sz / float(UDP_CHUNK_MAX)))
                    ts_us = int(time.monotonic() * 1_000_000)
                    rem = sz
                    for cidx in range(nchunks):
                        csz = min(UDP_CHUNK_MAX, rem)
                        rem -= csz
                        pkt = struct.pack(UDP_HDR_FMT, UDP_MAGIC, 3, 1 if (i % 60 == 0) else 0, i, cidx, nchunks, ts_us) + (b"V" * csz)
                        try:
                            send_to_peer(pkt, addr)
                            pkts_sent += 1
                        except BlockingIOError:
                            pass

                end_w = time.monotonic() + 0.45
                while time.monotonic() < end_w:
                    poll_acks()
                    time.sleep(0.01)

                done_pl = json.dumps({"pkts_sent": pkts_sent, "ack_rtts": ack_rtts}).encode("utf-8")
                for _ in range(3):
                    send_to_peer(struct.pack(UDP_HDR_FMT, UDP_MAGIC, 5, 0, 0, 0, 1, 0) + done_pl, addr)
                    time.sleep(0.015)
            elif op == "BW":
                secs = float(cmd.get("seconds", 3.0))
                target_mbps = float(cmd.get("target_mbps", 55.0))
                pkts_per_tick = max(1, int(round(target_mbps * 1_000_000 / 8.0 / 1200.0 * 0.01)))
                payload = b"X" * 1200
                sent = 0
                t0 = time.monotonic()
                while time.monotonic() - t0 < secs:
                    bt = time.monotonic()
                    for _ in range(pkts_per_tick):
                        pkt = struct.pack(UDP_HDR_FMT, UDP_MAGIC, 6, 0, sent & 0xFFFF, 0, 1, 0) + payload
                        try:
                            send_to_peer(pkt, addr)
                            sent += 1
                        except BlockingIOError:
                            pass
                    dt = time.monotonic() - bt
                    if dt < 0.01:
                        time.sleep(0.01 - dt)
                time.sleep(0.04)
                for _ in range(3):
                    send_to_peer(struct.pack(UDP_HDR_FMT, UDP_MAGIC, 7, 0, 0, 0, 1, sent), addr)
                    time.sleep(0.02)
'''
