from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from ap2p import (
    Ap2pError,
    CustomMailboxTokenProvider,
    HybridIdentity,
    MailboxClient,
    MailboxEndpoint,
    MailboxToken,
    NamespaceConfig,
    OpenMintMailboxTokenProvider,
    PeerNotFoundError,
    Room,
    RoomOptions,
    RoomSecret,
    TurnCredentialsProvider,
    generate_peer_id,
)
from ap2p.pins import DEFAULT_MAX_STREAM_BLOB_BYTES

WS_MAGIC = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def _ws_send_text(w: asyncio.StreamWriter, text: str) -> None:
    data = text.encode("utf-8")
    n = len(data)
    hdr = bytearray([0x81])
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126)
        hdr.extend(n.to_bytes(2, "big"))
    else:
        hdr.append(127)
        hdr.extend(n.to_bytes(8, "big"))
    w.write(bytes(hdr) + data)
    await w.drain()


async def _ws_recv_text(r: asyncio.StreamReader) -> str | None:
    hdr = await r.readexactly(2)
    opcode = hdr[0] & 0x0F
    if opcode == 0x8:
        return None
    masked = (hdr[1] & 0x80) != 0
    length = hdr[1] & 0x7F
    if length == 126:
        length = int.from_bytes(await r.readexactly(2), "big")
    elif length == 127:
        length = int.from_bytes(await r.readexactly(8), "big")
    mask = await r.readexactly(4) if masked else b""
    payload = bytearray(await r.readexactly(length))
    if masked:
        for i in range(length):
            payload[i] ^= mask[i & 3]
    if opcode == 0x1:
        return payload.decode("utf-8")
    return ""


class _TestRelay:
    def __init__(self) -> None:
        self.rooms: dict[str, dict[str, asyncio.StreamWriter]] = {}
        self.server: asyncio.base_events.Server | None = None
        self.url = ""
        self.reject_next_code: str | None = None
        self.close_on_reject: bool = True
        self.join_count = 0

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.url = f"ws://127.0.0.1:{port}/ws"

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        joined: tuple[str, str] | None = None
        try:
            head = (await r.readuntil(b"\r\n\r\n")).decode("latin1")
            key = ""
            for line in head.split("\r\n")[1:]:
                if line.lower().startswith("sec-websocket-key:"):
                    key = line.split(":", 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + WS_MAGIC).encode()).digest()).decode()
            w.write(
                f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            await w.drain()
            while True:
                txt = await _ws_recv_text(r)
                if txt is None:
                    break
                if not txt:
                    continue
                msg = json.loads(txt)
                t = msg.get("t")
                if t == "join":
                    self.join_count += 1
                    if self.reject_next_code is not None:
                        code = self.reject_next_code
                        self.reject_next_code = None
                        await _ws_send_text(w, json.dumps({"t": "error", "code": code, "message": "denied"}))
                        if self.close_on_reject:
                            break
                        continue
                    rid = msg["room"]
                    pid = msg["peer"]
                    joined = (rid, pid)
                    rm = self.rooms.setdefault(rid, {})
                    existing = list(rm.keys())
                    rm[pid] = w
                    await _ws_send_text(w, json.dumps({"t": "peers", "peers": existing}))
                    for opid, ow in list(rm.items()):
                        if opid != pid:
                            await _ws_send_text(ow, json.dumps({"t": "peer-joined", "peer": pid}))
                elif t == "signal" and joined is not None:
                    rid, pid = joined
                    target = self.rooms.get(rid, {}).get(msg.get("to", ""))
                    if target is not None:
                        await _ws_send_text(
                            target,
                            json.dumps({"t": "signal", "from": pid, "payload": msg.get("payload")}),
                        )
                elif t == "ping":
                    await _ws_send_text(w, '{"t":"pong"}')
                elif t == "leave":
                    break
        except Exception:
            pass
        finally:
            if joined is not None:
                rid, pid = joined
                rm = self.rooms.get(rid, {})
                if rm.get(pid) is w:
                    del rm[pid]
                    for ow in list(rm.values()):
                        try:
                            await _ws_send_text(ow, json.dumps({"t": "peer-left", "peer": pid}))
                        except Exception:
                            pass
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


async def _wait_for_event(room: Room, pred, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise AssertionError("timed out waiting for room event")
        ev = await asyncio.wait_for(room.next_event(), timeout=rem)
        if ev is None:
            raise AssertionError("room event stream closed unexpectedly")
        if pred(ev):
            return ev


class TestParityUpgrade(unittest.IsolatedAsyncioTestCase):
    async def test_default_stream_blob_limit_and_key_seeds(self) -> None:
        self.assertEqual(DEFAULT_MAX_STREAM_BLOB_BYTES, 64 * 1024 * 1024)
        cfg = NamespaceConfig("parity-py-seeds")
        try:
            ed_seed = bytes(range(1, 33))
            ml_seed = bytes((i * 7 + 3) & 0xFF for i in range(32))
            id1 = HybridIdentity.from_key_seeds(ed_seed, ml_seed)
            id2 = HybridIdentity.from_key_seeds_b64url(
                base64.urlsafe_b64encode(ed_seed).decode("ascii").rstrip("="),
                base64.urlsafe_b64encode(ml_seed).decode("ascii").rstrip("="),
            )
            self.assertEqual(id1.ed_pub(), id2.ed_pub())
            self.assertEqual(id1.mldsa_pub(), id2.mldsa_pub())
            self.assertEqual(len(id1.ed_pub()), 32)
            self.assertEqual(len(id1.mldsa_pub()), 1952)
            with self.assertRaises(Ap2pError):
                HybridIdentity.from_key_seeds(bytes(32), ml_seed)
            with self.assertRaises(Ap2pError):
                HybridIdentity.from_key_seeds(ed_seed, bytes(32))
        finally:
            cfg.dispose()

    async def test_unicast_peer_keys_transport_and_missing_peer(self) -> None:
        relay = _TestRelay()
        await relay.start()
        cfg = NamespaceConfig("parity-py-room")
        sec = RoomSecret.generate()
        id_a = HybridIdentity.generate(cfg)
        id_b = HybridIdentity.generate(cfg)
        id_c = HybridIdentity.generate(cfg)
        ra = rb = rc = None
        try:
            ra = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=relay.url, identity=id_a, peer_id=generate_peer_id()))
            rb = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=relay.url, identity=id_b, peer_id=generate_peer_id()))
            rc = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=relay.url, identity=id_c, peer_id=generate_peer_id()))

            seen_events: list = []

            async def _wait_for_ra(pred, timeout: float = 5.0):
                for i, e in enumerate(seen_events):
                    if pred(e):
                        return seen_events.pop(i)
                deadline = time.monotonic() + timeout
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise AssertionError("timed out waiting for room event")
                    ev = await asyncio.wait_for(ra.next_event(), timeout=rem)
                    if ev is None:
                        raise AssertionError("room event stream closed unexpectedly")
                    if pred(ev):
                        return ev
                    seen_events.append(ev)

            ev_b = await _wait_for_ra(lambda e: e.type == "peer_verified" and e.peer_id == rb.peer_id)
            ev_c = await _wait_for_ra(lambda e: e.type == "peer_verified" and e.peer_id == rc.peer_id)
            self.assertIsNotNone(ev_b.public_keys)
            self.assertEqual(ev_b.public_keys.ed25519, id_b.ed_pub())
            self.assertEqual(ev_b.public_keys.mldsa65, id_b.mldsa_pub())
            self.assertEqual(ev_c.public_keys.ed25519, id_c.ed_pub())

            pks = ra.peer_public_keys(rb.peer_id)
            self.assertIsNotNone(pks)
            self.assertEqual(pks.ed25519, id_b.ed_pub())
            info = ra.peer_identity(rb.peer_id)
            self.assertIsNotNone(info)
            self.assertEqual(info.public_keys.mldsa65, id_b.mldsa_pub())
            self.assertEqual(ra.peer_transport(rb.peer_id), "signaling")
            await _wait_for_ra(lambda e: e.type == "peer_transport_changed" and e.peer_id == rb.peer_id and e.transport == "signaling")

            await _wait_for_event(rb, lambda e: e.type == "peer_verified" and e.peer_id == ra.peer_id)
            await _wait_for_event(rc, lambda e: e.type == "peer_verified" and e.peer_id == ra.peer_id)

            await ra.send_json_to(rb.peer_id, {"only": "b"})
            msg_b = await _wait_for_event(rb, lambda e: e.type == "message")
            self.assertEqual(msg_b.payload, {"only": "b"})

            await ra.send_binary_to(rb.peer_id, b"\x01\x02\x03\x04")
            bin_b = await _wait_for_event(rb, lambda e: e.type == "binary")
            self.assertEqual(bin_b.data, b"\x01\x02\x03\x04")

            with self.assertRaises((TimeoutError, AssertionError)):
                await _wait_for_event(rc, lambda e: e.type in ("message", "binary"), timeout=0.3)

            with self.assertRaises(PeerNotFoundError):
                await ra.send_json_to("0" * 32, {"nope": True})
            with self.assertRaises(PeerNotFoundError):
                await ra.send_binary_to("0" * 32, b"x")
        finally:
            for r in (ra, rb, rc):
                if r is not None:
                    await r.close()
            sec.dispose()
            cfg.dispose()
            await relay.stop()

    async def test_relay_error_fatal_pause_and_wake(self) -> None:
        for close_on_reject in (True, False):
            relay = _TestRelay()
            relay.reject_next_code = "room-full"
            relay.close_on_reject = close_on_reject
            await relay.start()
            cfg = NamespaceConfig("parity-py-wake")
            sec = RoomSecret.generate()
            room = None
            try:
                room = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=relay.url, peer_id=generate_peer_id()))
                # Drain initial connecting/joined status events before testing wake reconnect.
                await _wait_for_event(
                    room,
                    lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "joined",
                )
                ev = await _wait_for_event(room, lambda e: e.type == "relay_error")
                self.assertEqual(ev.code, "room-full")
                if close_on_reject:
                    await _wait_for_event(room, lambda e: e.type == "ws_closed")
                await asyncio.sleep(0.25)
                self.assertEqual(relay.join_count, 1)
                await room.wake()
                await _wait_for_event(
                    room,
                    lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "joined" and e.status.active_endpoints == 1,
                )
                for _ in range(50):
                    if relay.join_count >= 2:
                        break
                    await asyncio.sleep(0.02)
                self.assertGreaterEqual(relay.join_count, 2)
            finally:
                if room is not None:
                    await room.close()
                sec.dispose()
                cfg.dispose()
                await relay.stop()

    async def test_wake_cancels_stalled_in_flight_connect(self) -> None:
        relay = _TestRelay()
        await relay.start()
        relay_port = int(relay.url.rsplit(":", 1)[1].split("/")[0])
        stall = False
        active: list[asyncio.StreamWriter] = []
        handler_tasks: set[asyncio.Task] = set()

        async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await reader.read(16384)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            cur = asyncio.current_task()
            if cur is not None:
                handler_tasks.add(cur)
            active.append(writer)
            up_w: asyncio.StreamWriter | None = None
            try:
                if stall:
                    try:
                        await asyncio.sleep(30.0)
                    except asyncio.CancelledError:
                        pass
                    return
                up_r, up_w = await asyncio.open_connection("127.0.0.1", relay_port)
                active.append(up_w)
                await asyncio.gather(_pipe(reader, up_w), _pipe(up_r, writer))
            except Exception:
                pass
            finally:
                for w in (up_w, writer):
                    if w is not None:
                        try:
                            w.close()
                            await w.wait_closed()
                        except Exception:
                            pass
                if cur is not None:
                    handler_tasks.discard(cur)

        fwd = await asyncio.start_server(_handle, "127.0.0.1", 0)
        fwd_port = fwd.sockets[0].getsockname()[1]
        cfg = NamespaceConfig("parity-py-stall")
        sec = RoomSecret.generate()
        room = None
        try:
            room = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=f"ws://127.0.0.1:{fwd_port}/ws", peer_id=generate_peer_id()))
            await _wait_for_event(
                room,
                lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "joined",
            )
            stall = True
            for w in list(active):
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass
            active.clear()
            await asyncio.sleep(0.9)
            stall = False
            t0 = asyncio.get_running_loop().time()
            await room.wake()
            await _wait_for_event(
                room,
                lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "joined" and e.status.active_endpoints == 1,
                timeout=2.5,
            )
            self.assertLess(asyncio.get_running_loop().time() - t0, 2.5)
        finally:
            if room is not None:
                await room.close()
            for t in list(handler_tasks):
                t.cancel()
            if handler_tasks:
                await asyncio.gather(*list(handler_tasks), return_exceptions=True)
            for w in list(active):
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass
            fwd.close()
            await fwd.wait_closed()
            sec.dispose()
            cfg.dispose()
            await relay.stop()

    async def test_mailbox_cursors_replay_shared_provider_origin_401_and_turn(self) -> None:
        lock = threading.Lock()
        state: dict = {
            "mint_calls": 0,
            "mint_origins": [],
            "valid_token": "tok-1",
            "rooms": {},
            "turn_calls": 0,
            "turn_origins": [],
        }

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send_json(self, code: int, obj: dict) -> None:
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                u = urlparse(self.path)
                origin = self.headers.get("Origin")
                if u.path == "/mailbox-credentials":
                    time.sleep(0.05)
                    with lock:
                        state["mint_calls"] += 1
                        state["mint_origins"].append(origin)
                        tok = f"tok-{state['mint_calls']}"
                        state["valid_token"] = tok
                    self._send_json(200, {"token": tok, "ttl": 3600})
                    return
                if u.path == "/turn-credentials":
                    with lock:
                        state["turn_calls"] += 1
                        state["turn_origins"].append(origin)
                    self._send_json(
                        200,
                        {
                            "urls": ["stun:ignored.example:3478", "turns:turn.example:5349?transport=tcp"],
                            "username": "u1",
                            "credential": "secret-cred",
                            "ttl": 3600,
                        },
                    )
                    return
                if u.path.startswith("/mailbox/v1/rooms/") and u.path.endswith("/messages"):
                    auth = self.headers.get("Authorization", "")
                    with lock:
                        expected = f"Bearer {state['valid_token']}"
                    if auth != expected:
                        self._send_json(401, {"error": "unauthorized"})
                        return
                    rid = u.path.split("/")[4]
                    qs = parse_qs(u.query)
                    after = int(qs.get("after", ["0"])[0]) if qs.get("after") else 0
                    before = int(qs.get("before", ["0"])[0]) if qs.get("before") else None
                    limit = int(qs.get("limit", ["50"])[0])
                    with lock:
                        all_items = list(state["rooms"].get(rid, []))
                    if not all_items:
                        self._send_json(404, {"error": "not_found"})
                        return
                    oldest = all_items[0][0]
                    latest = all_items[-1][0]
                    filtered = [
                        (seq, b64)
                        for seq, b64 in all_items
                        if seq > after and (before is None or seq < before)
                    ]
                    page = filtered[:limit]
                    has_more = len(filtered) > limit
                    self._send_json(
                        200,
                        {
                            "messages": [{"seq": str(s), "payload": p} for s, p in page],
                            "oldest_seq": str(oldest),
                            "latest_seq": str(latest),
                            "has_more": has_more,
                        },
                    )
                    return
                self._send_json(404, {"error": "unknown"})

            def do_POST(self):
                u = urlparse(self.path)
                if u.path.startswith("/mailbox/v1/rooms/") and u.path.endswith("/messages"):
                    auth = self.headers.get("Authorization", "")
                    with lock:
                        expected = f"Bearer {state['valid_token']}"
                    if auth != expected:
                        self._send_json(401, {"error": "unauthorized"})
                        return
                    cl = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(cl)
                    rid = u.path.split("/")[4]
                    with lock:
                        lst = state["rooms"].setdefault(rid, [])
                        seq = (lst[-1][0] + 1) if lst else 5
                        lst.append((seq, base64.b64encode(body).decode("ascii")))
                    self._send_json(200, {"seq": str(seq)})
                    return
                self._send_json(404, {"error": "unknown"})

        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        base_url = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        cfg = NamespaceConfig("parity-py-mbx")
        sec = RoomSecret.generate()
        try:
            provider = OpenMintMailboxTokenProvider(origin_header="https://app.example")
            self.assertIn("redacted", repr(MailboxToken(token="top-secret", expires_at=time.time() + 60)))

            # 15 concurrent rooms share 1 mint
            clients = [
                MailboxClient(
                    base_url,
                    cfg,
                    RoomSecret.generate(),
                    endpoints=[MailboxEndpoint(base_url=base_url, origin_header="https://app.example", token_provider=provider)],
                )
                for _ in range(15)
            ]
            await asyncio.gather(*(c.poll_messages() for c in clients))
            with lock:
                self.assertEqual(state["mint_calls"], 1)
                self.assertEqual(state["mint_origins"], ["https://app.example"])
            for c in clients:
                c.dispose()

            # Envelopes, cursor export/import, replay + gap detection, 401 refresh
            c1 = MailboxClient(
                base_url,
                cfg,
                sec,
                endpoints=[MailboxEndpoint(base_url=base_url, origin_header="https://app.example", token_provider=provider)],
            )
            await c1.deposit_json({"n": 1})
            await c1.deposit_json({"n": 2})
            await c1.deposit_json({"n": 3})

            # Force server token rotation -> client invalidates and retries on 401
            with lock:
                state["valid_token"] = "tok-rotated"
            envs = await c1.poll_messages()
            self.assertEqual(len(envs), 3)
            self.assertEqual([e.seq for e in envs], ["5", "6", "7"])
            self.assertTrue(all(e.bucket for e in envs))
            self.assertEqual(envs[0].payload.get("payload"), {"n": 1})
            saved = c1.export_cursors_json()
            self.assertTrue(saved)

            c2 = MailboxClient(
                base_url,
                cfg,
                sec,
                cursors_json=saved,
                endpoints=[MailboxEndpoint(base_url=base_url, origin_header="https://app.example", token_provider=provider)],
            )
            self.assertEqual(await c2.poll_messages(), [])

            page = await c2.replay(bucket=envs[0].bucket, after="4", limit=2)
            self.assertEqual([e.seq for e in page.items], ["5", "6"])
            self.assertTrue(page.has_more)
            self.assertFalse(page.gap)

            gap_page = await c2.replay(bucket=envs[0].bucket, after="2", limit=10)
            self.assertTrue(gap_page.gap)
            self.assertEqual([e.seq for e in gap_page.items], ["5", "6", "7"])

            # Custom provider redaction & caching
            custom_calls = 0

            async def _fetch(_url: str, _room: str | None) -> MailboxToken:
                nonlocal custom_calls
                custom_calls += 1
                return MailboxToken(token="custom-tok", expires_at=time.time() + 300)

            cp = CustomMailboxTokenProvider(_fetch)
            t1 = await cp.token(base_url)
            t2 = await cp.token(base_url)
            self.assertEqual(t1.token, t2.token)
            self.assertEqual(custom_calls, 1)
            await cp.invalidate(base_url, failed_token="other")
            await cp.token(base_url)
            self.assertEqual(custom_calls, 1)

            # Cancelled mint leader must not poison concurrent live waiter
            async def _slow_fetch(_url: str, _room: str | None) -> MailboxToken:
                await asyncio.sleep(0.1)
                return MailboxToken(token="live-tok", expires_at=time.time() + 300)

            cp2 = CustomMailboxTokenProvider(_slow_fetch)
            t_leader = asyncio.create_task(cp2.token(base_url))
            t_waiter = asyncio.create_task(cp2.token(base_url))
            await asyncio.sleep(0.02)
            t_leader.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await t_leader
            self.assertEqual((await t_waiter).token, "live-tok")

            # Huge decimal seq comparison and ASCII digit validation
            from ap2p.mailbox import _cmp_dec_seq, _inc_dec_seq, _is_ascii_digits
            self.assertFalse(_is_ascii_digits("²"))
            huge = "9" * 4500
            self.assertEqual(_inc_dec_seq(huge), "1" + "0" * 4500)
            self.assertEqual(_cmp_dec_seq(_inc_dec_seq(huge), huge), 1)
            self.assertEqual(_cmp_dec_seq("005", "5"), 0)
            self.assertNotIn("secret", repr(c1))

            c1.dispose()
            c2.dispose()

            # TURN credentials provider
            tp = TurnCredentialsProvider(base_url, origin_header="https://app.example")
            s1 = await tp.servers()
            s2 = await tp.servers()
            self.assertEqual(len(s1), 1)
            self.assertEqual(s1[0].urls, ["turns:turn.example:5349?transport=tcp"])
            self.assertNotIn("secret-cred", repr(s1[0]))
            self.assertNotIn("secret-cred", repr(tp))
            self.assertEqual(len(s2), 1)
            with lock:
                self.assertEqual(state["turn_calls"], 1)
                self.assertEqual(state["turn_origins"], ["https://app.example"])
        finally:
            sec.dispose()
            cfg.dispose()
            srv.shutdown()
            srv.server_close()

    async def test_direct_trust_withdraw_and_regrant_emits_transport_events_both_roles(self) -> None:
        from ap2p.room import RtcPeerAdapter
        offer_sdp = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n"
        ans_sdp = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n"
        relay = _TestRelay()
        await relay.start()
        cfg = NamespaceConfig("parity-py-retrust")
        try:
            for x_is_offerer in (True, False):
                sec = RoomSecret.generate()
                id_x = "0000000000000000000000000000001a" if x_is_offerer else "0000000000000000000000000000002b"
                id_y = "0000000000000000000000000000002b" if x_is_offerer else "0000000000000000000000000000001a"
                hub: dict[str, list] = {}

                class _Adapter(RtcPeerAdapter):
                    def __init__(self, owner: str, remote: str, cb):
                        self.owner = owner
                        self.remote = remote
                        self.cb = cb
                        self.entry = [False, cb, None]
                        hub[f"{owner}->{remote}"] = self.entry

                    def create_offer(self) -> None:
                        if not self.entry[0]:
                            self.cb.on_local_offer(offer_sdp)

                    def create_answer(self, remote_sdp: str) -> None:
                        if self.entry[0]:
                            return
                        other = hub.get(f"{self.remote}->{self.owner}")
                        if other and not other[0]:
                            self.entry[2] = other
                            other[2] = self.entry
                        self.cb.on_local_answer(ans_sdp)
                        def _open(expected=other, key=f"{self.remote}->{self.owner}"):
                            if self.entry[0]:
                                return
                            self.cb.on_dc_open()
                            if expected and hub.get(key) is expected and not expected[0]:
                                expected[1].on_dc_open()
                        asyncio.get_running_loop().call_later(0.02, _open)

                    def set_remote_answer(self, remote_sdp: str) -> None:
                        pass

                    def add_ice_candidate(self, candidate) -> None:
                        pass

                    def send_text(self, text: str) -> None:
                        pass

                    def send_binary(self, data: bytes) -> None:
                        pass

                    def close(self) -> None:
                        if self.entry[0]:
                            return
                        self.entry[0] = True
                        if hub.get(f"{self.owner}->{self.remote}") is self.entry:
                            hub.pop(f"{self.owner}->{self.remote}", None)
                        other = self.entry[2]
                        self.entry[2] = None
                        if other and not other[0]:
                            def _close_peer(expected=other, key=f"{self.remote}->{self.owner}"):
                                if hub.get(key) is expected and not expected[0]:
                                    expected[1].on_dc_closed()
                            try:
                                asyncio.get_running_loop().call_later(0.005, _close_peer)
                            except RuntimeError:
                                pass

                mk = lambda o: (lambda r, _l, _ro, _ir, cb: _Adapter(o, r, cb))
                r_x = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=relay.url, peer_id=id_x, ip_privacy="trusted_direct", has_turn_servers=False, rtc_factory=mk(id_x), allows_direct=lambda _p, _f: True))
                r_y = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=relay.url, peer_id=id_y, ip_privacy="trusted_direct", has_turn_servers=False, rtc_factory=mk(id_y), allows_direct=lambda _p, _f: True))
                try:
                    for r, other, want in ((r_x, id_y, "signaling"), (r_x, id_y, "direct_rtc"), (r_y, id_x, "signaling"), (r_y, id_x, "direct_rtc")):
                        await _wait_for_event(r, lambda e, o=other, w=want: e.type == "peer_transport_changed" and e.peer_id == o and e.transport == w)
                    await r_x.set_peer_direct_trust(id_y, False)
                    await _wait_for_event(r_x, lambda e: e.type == "peer_transport_changed" and e.peer_id == id_y and e.transport == "signaling")
                    await _wait_for_event(r_y, lambda e: e.type == "peer_transport_changed" and e.peer_id == id_x and e.transport == "signaling")
                    await asyncio.sleep(0.7)
                    await r_x.set_peer_direct_trust(id_y, True)
                    await _wait_for_event(r_x, lambda e: e.type == "peer_transport_changed" and e.peer_id == id_y and e.transport == "direct_rtc")
                    await _wait_for_event(r_y, lambda e: e.type == "peer_transport_changed" and e.peer_id == id_x and e.transport == "direct_rtc")
                finally:
                    await r_x.close()
                    await r_y.close()
                    sec.dispose()
        finally:
            cfg.dispose()
            await relay.stop()

    async def test_silent_relay_wake_probe_fifo_events_and_dskey_rotation(self) -> None:
        relay = _TestRelay()
        await relay.start()
        target_port = int(relay.url.rsplit(":", 1)[1].split("/", 1)[0])
        blackhole = {"on": False}
        fwd_writers: list[asyncio.StreamWriter] = []
        open_rooms: list[Room] = []
        open_secrets: list[RoomSecret] = []

        async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            try:
                while True:
                    d = await r.read(4096)
                    if not d:
                        break
                    if blackhole["on"]:
                        continue
                    w.write(d)
                    await w.drain()
            except Exception:
                pass

        async def _handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
            ur, uw = await asyncio.open_connection("127.0.0.1", target_port)
            fwd_writers.extend([cw, uw])
            t1 = asyncio.create_task(_pipe(cr, uw))
            t2 = asyncio.create_task(_pipe(ur, cw))
            await asyncio.wait([t1, t2], return_when=asyncio.FIRST_COMPLETED)
            t1.cancel(); t2.cancel()
            cw.close(); uw.close()

        fwd = await asyncio.start_server(_handle, "127.0.0.1", 0)
        fwd_port = fwd.sockets[0].getsockname()[1]
        cfg = NamespaceConfig("org.example.py-v014/v1")
        try:
            # 1) Silent blackholed relay detected quickly by wake() probe.
            sec = RoomSecret.generate()
            open_secrets.append(sec)
            r_a = await Room.connect(RoomOptions(
                config=cfg, secret=sec, ws_url=f"ws://127.0.0.1:{fwd_port}/ws",
                ip_privacy="ws_only", ping_timeout_s=0.5, wake_probe_timeout_s=0.25,
            ))
            open_rooms.append(r_a)
            r_b = await Room.connect(RoomOptions(config=cfg, secret=sec, ws_url=relay.url, ip_privacy="ws_only"))
            open_rooms.append(r_b)
            await _wait_for_event(r_a, lambda e: e.type == "peer_verified" and e.peer_id == r_b.peer_id)
            # 1a) Passive ping timeout WITHOUT wake() (ping_timeout_s=0.5 => ping_interval=1.0).
            blackhole["on"] = True
            await _wait_for_event(r_a, lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "reconnecting", timeout=3.5)
            blackhole["on"] = False
            await _wait_for_event(r_a, lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "joined", timeout=4.0)
            await _wait_for_event(r_a, lambda e: e.type == "peer_verified" and e.peer_id == r_b.peer_id, timeout=4.0)
            # 1b) Active wake() probe detects silent blackhole quickly.
            blackhole["on"] = True
            t0 = time.monotonic()
            await r_a.wake()
            await _wait_for_event(r_a, lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "reconnecting", timeout=2.5)
            self.assertLess(time.monotonic() - t0, 2.0)
            blackhole["on"] = False
            await _wait_for_event(r_a, lambda e: e.type == "connection_status" and e.status is not None and e.status.state == "joined", timeout=4.0)
            await _wait_for_event(r_a, lambda e: e.type == "peer_verified" and e.peer_id == r_b.peer_id, timeout=4.0)
            await r_a.send_json_to(r_b.peer_id, {"after": "wake"})
            await _wait_for_event(r_b, lambda e: e.type == "message" and isinstance(e.payload, dict) and e.payload.get("after") == "wake", timeout=4.0)
            await r_a.close(); await r_b.close(); sec.dispose()
            open_rooms.clear(); open_secrets.clear()

            # 2) Slow consumer FIFO causal ordering across disconnect + reconnect with same peer_id.
            sec2 = RoomSecret.generate()
            open_secrets.append(sec2)
            fixed_b = "000000000000000000000000000000b9"
            r_a2 = await Room.connect(RoomOptions(config=cfg, secret=sec2, ws_url=relay.url, ip_privacy="ws_only"))
            open_rooms.append(r_a2)
            r_b_reconn = await Room.connect(RoomOptions(config=cfg, secret=sec2, ws_url=f"ws://127.0.0.1:{fwd_port}/ws", peer_id=fixed_b, ip_privacy="ws_only"))
            open_rooms.append(r_b_reconn)
            await _wait_for_event(r_b_reconn, lambda e: e.type == "peer_verified" and e.peer_id == r_a2.peer_id, timeout=4.0)
            await asyncio.sleep(0.05)
            await r_b_reconn.send_json({"seq": 1})
            await r_b_reconn.send_json({"seq": 2})
            await asyncio.sleep(0.15)
            for w in list(fwd_writers):
                try: w.close()
                except Exception: pass
            fwd_writers.clear()
            await asyncio.sleep(0.1)
            await r_b_reconn.wake()
            await _wait_for_event(r_b_reconn, lambda e: e.type == "peer_verified" and e.peer_id == r_a2.peer_id, timeout=4.0)
            await asyncio.sleep(0.05)
            await r_b_reconn.send_json({"seq": 3})
            await asyncio.sleep(0.2)
            order: list[str] = []
            while True:
                try:
                    ev = await asyncio.wait_for(r_a2.next_event(), timeout=0.1)
                except asyncio.TimeoutError:
                    break
                if ev is None:
                    break
                if ev.type == "peer_verified" and ev.peer_id == fixed_b:
                    order.append("V")
                elif ev.type == "peer_left" and ev.peer_id == fixed_b:
                    order.append("L")
                elif ev.type == "message" and isinstance(ev.payload, dict):
                    order.append(f"M{ev.payload['seq']}")
            self.assertEqual(order, ["V", "M1", "M2", "L", "V", "M3"])
            await r_a2.close(); await r_b_reconn.close(); sec2.dispose()
            open_rooms.clear(); open_secrets.clear()

            # 3) dskey rotation over DataChannel with skey_rotate_frames = 2 delivers 8/8 binary frames.
            offer_sdp = "v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\na=ice-ufrag:aaaa\r\na=ice-pwd:aaaaaaaaaaaaaaaaaaaaaa\r\na=fingerprint:sha-256 00:01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F\r\na=setup:actpass\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.1\r\na=candidate:1 1 udp 2122260223 198.51.100.1 54321 typ host\r\n"
            ans_sdp = "v=0\r\no=- 2 1 IN IP4 198.51.100.2\r\ns=-\r\nt=0 0\r\na=ice-ufrag:bbbb\r\na=ice-pwd:bbbbbbbbbbbbbbbbbbbbbb\r\na=fingerprint:sha-256 20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F\r\na=setup:active\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 198.51.100.2\r\na=candidate:1 1 udp 2122260223 198.51.100.2 54322 typ host\r\n"
            sec3 = RoomSecret.generate()
            open_secrets.append(sec3)
            id_a, id_b = "000000000000000000000000000000a9", "000000000000000000000000000000b9"
            hub: dict[str, list] = {}

            class _DataAdapter:
                def __init__(self, owner: str, remote: str, cb) -> None:
                    self.owner, self.remote, self.cb = owner, remote, cb
                    self.entry: list = [cb, None]
                    hub[f"{owner}->{remote}"] = self.entry

                def create_offer(self) -> None:
                    self.cb.on_local_offer(offer_sdp)

                def create_answer(self, _sdp: str) -> None:
                    peer = hub.get(f"{self.remote}->{self.owner}")
                    if peer:
                        self.entry[1] = peer
                        peer[1] = self.entry
                    self.cb.on_local_answer(ans_sdp)
                    loop = asyncio.get_running_loop()
                    loop.call_later(0.02, self.cb.on_dc_open)
                    if peer:
                        loop.call_later(0.02, peer[0].on_dc_open)

                def set_remote_answer(self, _sdp: str) -> None: pass
                def add_ice_candidate(self, _c) -> None: pass
                def send_text(self, t: str) -> None:
                    if self.entry[1]: self.entry[1][0].on_dc_text(t)
                def send_binary(self, d: bytes) -> None:
                    if self.entry[1]: self.entry[1][0].on_dc_binary(d)
                def close(self) -> None: pass

            mk = lambda o: (lambda r, _l, _ro, _ir, cb: _DataAdapter(o, r, cb))
            r_a3 = await Room.connect(RoomOptions(config=cfg, secret=sec3, ws_url=relay.url, peer_id=id_a, ip_privacy="trusted_direct", limits_json='{"skey_rotate_frames":2}', rtc_factory=mk(id_a), allows_direct=lambda _p, _f: True))
            open_rooms.append(r_a3)
            r_b3 = await Room.connect(RoomOptions(config=cfg, secret=sec3, ws_url=relay.url, peer_id=id_b, ip_privacy="trusted_direct", limits_json='{"skey_rotate_frames":2}', rtc_factory=mk(id_b), allows_direct=lambda _p, _f: True))
            open_rooms.append(r_b3)
            await _wait_for_event(r_a3, lambda e: e.type == "peer_transport_changed" and e.transport == "direct_rtc")
            await _wait_for_event(r_b3, lambda e: e.type == "peer_transport_changed" and e.transport == "direct_rtc")
            for i in range(8):
                await r_a3.send_binary_to(id_b, bytes([i]) * 10)
            got: list[int] = []
            while len(got) < 8:
                ev = await _wait_for_event(r_b3, lambda e: e.type == "binary", timeout=3.0)
                assert ev.data is not None
                got.append(ev.data[0])
            self.assertEqual(got, list(range(8)))
            await r_a3.close(); await r_b3.close(); sec3.dispose()
            open_rooms.clear(); open_secrets.clear()
        finally:
            for rm in open_rooms:
                try: await rm.close()
                except Exception: pass
            for sc in open_secrets:
                try: sc.dispose()
                except Exception: pass
            for w in fwd_writers:
                try: w.close()
                except Exception: pass
            fwd.close()
            cfg.dispose()
            await relay.stop()


if __name__ == "__main__":
    unittest.main()
