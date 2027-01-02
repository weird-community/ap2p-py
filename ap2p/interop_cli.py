from __future__ import annotations

import asyncio
import base64
import json
import socket
import struct
import sys
import threading
from pathlib import Path
from typing import Optional

from .crypto import (
    HybridIdentity,
    NamespaceConfig,
    PrivateBundle,
    RoomSecret,
    Session,
    parse_public_bundle_b64url,
)
from .mailbox import MailboxClient, MailboxRotation
from .room import IceCandidatePayload, Room, RoomOptions, RtcCallbacks

DTLS_FP = (
    "00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:"
    "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F"
)


def _arg(name: str) -> str:
    flag = f"--{name}"
    if flag not in sys.argv:
        raise SystemExit(f"missing flag {flag}")
    return sys.argv[sys.argv.index(flag) + 1]


def _bin_payload() -> bytes:
    return bytes((i * 17 + 0x42) & 0xFF for i in range(512))


def _chunk_payload() -> bytes:
    return bytes((i * 37 + 13) & 0xFF for i in range(70_000))


class TcpDcStats:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.text_frames = 0
        self.binary_frames = 0
        self.dc_open = False
        self.peer_verified = False
        self.bundle_sent = False
        self.on_ready = None

    def mark_open(self) -> None:
        cb = None
        with self.lock:
            self.dc_open = True
            if self.peer_verified and not self.bundle_sent:
                self.bundle_sent = True
                cb = self.on_ready
        if cb:
            cb()

    def mark_peer_verified(self) -> None:
        cb = None
        with self.lock:
            self.peer_verified = True
            if self.dc_open and not self.bundle_sent:
                self.bundle_sent = True
                cb = self.on_ready
        if cb:
            cb()

    def set_on_ready(self, cb) -> None:
        fire = False
        with self.lock:
            self.on_ready = cb
            if self.dc_open and self.peer_verified and not self.bundle_sent:
                self.bundle_sent = True
                fire = True
        if fire:
            cb()


class TcpDcAdapter:
    def __init__(self, cbs: RtcCallbacks, stats: TcpDcStats) -> None:
        self._cbs = cbs
        self._stats = stats
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._lsock: Optional[socket.socket] = None
        self._closed = False

    def _make_sdp(self, role: str, port: int) -> str:
        return (
            f"v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nt=0 0\r\n"
            f"c=IN IP4 192.0.2.10\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
            f"a=fingerprint:sha-256 {DTLS_FP}\r\na=setup:{role}\r\n"
            f"a=mid:0\r\na=sctp-port:{port}\r\n"
        )

    def create_offer(self) -> None:
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind(("127.0.0.1", 0))
        port = lsock.getsockname()[1]
        lsock.listen(1)
        with self._lock:
            self._lsock = lsock

        def _accept() -> None:
            try:
                conn, _ = lsock.accept()
                lsock.close()
                self._attach(conn)
            except OSError:
                pass

        threading.Thread(target=_accept, daemon=True).start()
        self._cbs.on_local_offer(self._make_sdp("actpass", port))
        self._cbs.on_local_ice_candidate(
            IceCandidatePayload("candidate:1 1 udp 2122260223 192.0.2.10 54321 typ host", "0", 0)
        )
        self._cbs.on_local_ice_candidate(
            IceCandidatePayload(
                "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54321",
                "0",
                0,
            )
        )

    def create_answer(self, remote_sdp: str) -> None:
        if "192.0.2.10" in remote_sdp or "c=IN IP4 0.0.0.0" not in remote_sdp:
            raise SystemExit(f"FAIL: leaked IP in remote offer SDP: {remote_sdp}")
        port = None
        for ln in remote_sdp.split("\r\n"):
            if ln.startswith("a=sctp-port:"):
                port = int(ln.split(":", 1)[1])
        assert port is not None
        conn = socket.create_connection(("127.0.0.1", port))
        self._cbs.on_local_answer(self._make_sdp("active", port))
        self._cbs.on_local_ice_candidate(
            IceCandidatePayload("candidate:1 1 udp 2122260223 192.0.2.10 54322 typ host", "0", 0)
        )
        self._cbs.on_local_ice_candidate(
            IceCandidatePayload(
                "candidate:2 1 udp 41885439 203.0.113.10 3478 typ relay raddr 192.0.2.10 rport 54322",
                "0",
                0,
            )
        )
        self._attach(conn)

    def set_remote_answer(self, remote_sdp: str) -> None:
        if "192.0.2.10" in remote_sdp or "c=IN IP4 0.0.0.0" not in remote_sdp:
            raise SystemExit(f"FAIL: leaked IP in remote answer SDP: {remote_sdp}")

    def add_ice_candidate(self, candidate: Optional[IceCandidatePayload]) -> None:
        if candidate and ("192.0.2.10" in candidate.candidate or "typ host" in candidate.candidate):
            raise SystemExit(f"FAIL: unscrubbed ICE candidate: {candidate.candidate}")

    def _attach(self, conn: socket.socket) -> None:
        with self._lock:
            if self._closed:
                conn.close()
                return
            self._sock = conn
        # Fire on_dc_open BEFORE starting read loop.
        self._cbs.on_dc_open()
        self._stats.mark_open()
        threading.Thread(target=self._read_loop, args=(conn,), daemon=True).start()

    def _read_exact(self, conn: socket.socket, n: int) -> Optional[bytes]:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf.extend(chunk)
        return bytes(buf)

    def _read_loop(self, conn: socket.socket) -> None:
        try:
            while True:
                hdr = self._read_exact(conn, 5)
                if hdr is None:
                    break
                kind = hdr[0]
                ln = struct.unpack("!I", hdr[1:5])[0]
                payload = self._read_exact(conn, ln)
                if payload is None:
                    break
                with self._stats.lock:
                    if kind == 0:
                        self._stats.text_frames += 1
                    else:
                        self._stats.binary_frames += 1
                if kind == 0:
                    self._cbs.on_dc_text(payload.decode("utf-8"))
                else:
                    self._cbs.on_dc_binary(payload)
        except OSError:
            pass
        finally:
            self._cbs.on_dc_closed()

    def _send_frame(self, kind: int, payload: bytes) -> None:
        with self._lock:
            if self._closed or self._sock is None:
                return
            try:
                self._sock.sendall(bytes([kind]) + struct.pack("!I", len(payload)) + payload)
            except OSError:
                pass

    def send_text(self, text: str) -> None:
        self._send_frame(0, text.encode("utf-8"))

    def send_binary(self, data: bytes) -> None:
        self._send_frame(1, data)

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._sock:
                try:
                    self._sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
            if self._lsock:
                try:
                    self._lsock.close()
                except OSError:
                    pass
                self._lsock = None


async def _main() -> None:
    role = _arg("role")
    url = _arg("url").rstrip("/")
    host = _arg("host")
    namespace = _arg("namespace")
    channel_label = _arg("channel-label")
    secret_b64 = _arg("secret")
    out_file = Path(_arg("out"))
    label = _arg("label")

    cfg = NamespaceConfig(namespace, channel_label=channel_label)
    secret = RoomSecret.from_b64url(secret_b64)
    identity = HybridIdentity.generate(cfg)
    my_fp = identity.fingerprint()
    my_bundle = PrivateBundle.generate()
    my_bid = my_bundle.sign_with_identity(identity, cfg)
    my_pub_b64 = my_bundle.public_bundle_b64url(my_bid)

    stats = TcpDcStats()
    loop = asyncio.get_running_loop()

    ws_url = url.replace("http://", "ws://").replace("https://", "wss://") + "/ws"
    room = await Room.connect(
        RoomOptions(
            ws_url=ws_url,
            config=cfg,
            secret=secret,
            identity=identity,
            ip_privacy="trusted_direct",
            has_turn_servers=True,
            host_header=host,
            rtc_factory=lambda _p, _l, _r, _ir, cbs: TcpDcAdapter(cbs, stats),
        )
    )
    mbx = MailboxClient(
        url,
        cfg,
        secret,
        rotation=MailboxRotation(mode="daily_utc", lookback_days=1),
        host_header=host,
    )
    context = "interop-session/v1"

    async def _run_role() -> None:
        if role == "sender":
            peer_fp = None
            sess = None
            safety = ""
            sent_data = False
            got_s2 = False
            async for ev in room:
                if ev.type == "peer_verified":
                    peer_fp = ev.identity
                elif ev.type == "message" and isinstance(ev.payload, dict):
                    t = ev.payload.get("t")
                    if t == "bundle":
                        pb = parse_public_bundle_b64url(ev.payload["b"])
                        assert pb is not None
                        if not sent_data:
                            sent_data = True
                            await mbx.deposit_json({"kind_tag": "mailbox", "from": label})
                            await room.send_json({"t": "msg", "from": label})
                            await room.send_binary(_bin_payload())
                            await room.send_binary(_chunk_payload())
                        sess = Session.begin(cfg, my_bundle, pb, context, my_id_json=my_bid)
                        s1 = sess.seal(
                            f"pq-start-{label}".encode("utf-8"),
                            their_bundle_json=pb,
                            context=context,
                        )
                        safety = sess.safety_number()
                        await room.send_json(
                            {"t": "s1", "env": base64.b64encode(s1).decode("ascii")}
                        )
                    elif t == "s2" and sess is not None:
                        out = sess.open(base64.b64decode(ev.payload["env"]))
                        assert out.status == "opened" and out.plaintext is not None
                        assert out.plaintext.decode("utf-8").startswith("pq-reply-")
                        got_s2 = True
                if got_s2:
                    break
            assert peer_fp is not None
            report = {
                "role": "sender",
                "label": label,
                "self_fp_hex": my_fp.hex,
                "self_fp_emoji": my_fp.emoji,
                "peer_fp_hex": peer_fp.hex,
                "peer_fp_emoji": peer_fp.emoji,
                "safety_number": safety,
                "dc_text_frames": stats.text_frames,
                "dc_binary_frames": stats.binary_frames,
            }
            out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
            try:
                async def _wait_peer_left() -> None:
                    async for wev in room:
                        if wev.type in ("peer_left", "ws_closed"):
                            break

                await asyncio.wait_for(_wait_peer_left(), timeout=0.5)
            except asyncio.TimeoutError:
                pass
        else:
            peer_fp = None
            got_msg = False
            got_bin = False
            got_chunk = False
            got_mbx = False
            got_s1 = False
            safety = ""
            want_bin = _bin_payload()
            want_chunk = _chunk_payload()

            stats.set_on_ready(
                lambda: loop.call_soon_threadsafe(
                    lambda: asyncio.create_task(
                        room.send_json({"t": "bundle", "b": my_pub_b64})
                    )
                )
            )

            async for ev in room:
                if ev.type == "peer_verified":
                    peer_fp = ev.identity
                    stats.mark_peer_verified()
                elif ev.type == "message" and isinstance(ev.payload, dict):
                    t = ev.payload.get("t")
                    if t == "msg":
                        got_msg = True
                        for _ in range(20):
                            polled = await mbx.poll()
                            if any(
                                isinstance(m, dict)
                                and (m.get("payload") or {}).get("kind_tag") == "mailbox"
                                for m in polled
                            ):
                                got_mbx = True
                                break
                            await asyncio.sleep(0.1)
                        assert got_mbx, "missing mailbox deposit"
                    elif t == "s1":
                        acc = Session.accept(
                            cfg,
                            my_bundle,
                            base64.b64decode(ev.payload["env"]),
                            context,
                            my_id_json=my_bid,
                        )
                        assert acc is not None
                        rs, pt = acc
                        assert pt.decode("utf-8").startswith("pq-start-")
                        safety = rs.safety_number()
                        rs.prepare_responder_turn()
                        s2 = rs.seal(f"pq-reply-{label}".encode("utf-8"))
                        await room.send_json(
                            {"t": "s2", "env": base64.b64encode(s2).decode("ascii")}
                        )
                        got_s1 = True
                elif ev.type == "binary" and ev.data is not None:
                    if len(ev.data) == len(want_bin):
                        assert ev.data == want_bin
                        got_bin = True
                    elif len(ev.data) == len(want_chunk):
                        assert ev.data == want_chunk
                        got_chunk = True
                    else:
                        raise AssertionError(f"unexpected bin len {len(ev.data)}")
                if got_msg and got_bin and got_chunk and got_mbx and got_s1:
                    break
            assert peer_fp is not None
            report = {
                "role": "receiver",
                "label": label,
                "self_fp_hex": my_fp.hex,
                "self_fp_emoji": my_fp.emoji,
                "peer_fp_hex": peer_fp.hex,
                "peer_fp_emoji": peer_fp.emoji,
                "safety_number": safety,
                "dc_text_frames": stats.text_frames,
                "dc_binary_frames": stats.binary_frames,
            }
            out_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
            try:
                async def _wait_peer_left() -> None:
                    async for wev in room:
                        if wev.type in ("peer_left", "ws_closed"):
                            break

                await asyncio.wait_for(_wait_peer_left(), timeout=0.5)
            except asyncio.TimeoutError:
                pass

    try:
        await asyncio.wait_for(_run_role(), timeout=25.0)
    finally:
        await room.close()


if __name__ == "__main__":
    asyncio.run(_main())
