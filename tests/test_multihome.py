from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import unittest
from urllib.parse import parse_qs, urlsplit

from ap2p import (
    Ap2pError,
    MailboxClient,
    MailboxEndpoint,
    MailboxRotation,
    NamespaceConfig,
    ProxyConfig,
    Room,
    RoomEndpoint,
    RoomOptions,
    RoomSecret,
    encode_multi_invite_fragment,
    parse_invite_fragment,
    parse_multi_invite_fragment,
)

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


class _RelayServer:
    def __init__(self) -> None:
        self.rooms: dict[str, dict[str, asyncio.StreamWriter]] = {}
        self.clients: set[asyncio.StreamWriter] = set()
        self.server: asyncio.base_events.Server | None = None
        self.url = ""

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.url = f"ws://127.0.0.1:{port}/ws"

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.clients.add(w)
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
                    rm = msg["room"]
                    pr = msg["peer"]
                    m = self.rooms.setdefault(rm, {})
                    existing = list(m.keys())
                    for pws in list(m.values()):
                        try:
                            await _ws_send_text(pws, json.dumps({"t": "peer-joined", "peer": pr}))
                        except Exception:
                            pass
                    m[pr] = w
                    joined = (rm, pr)
                    await _ws_send_text(w, json.dumps({"t": "peers", "peers": existing}))
                elif t == "signal" and joined is not None:
                    target = self.rooms.get(joined[0], {}).get(msg["to"])
                    if target is not None:
                        await _ws_send_text(
                            target,
                            json.dumps({"t": "signal", "from": joined[1], "payload": msg["payload"]}),
                        )
                elif t == "leave":
                    break
        except Exception:
            pass
        finally:
            self.clients.discard(w)
            if joined is not None:
                m = self.rooms.get(joined[0], {})
                m.pop(joined[1], None)
                for pws in list(m.values()):
                    try:
                        await _ws_send_text(pws, json.dumps({"t": "peer-left", "peer": joined[1]}))
                    except Exception:
                        pass
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass

    async def close(self) -> None:
        for c in list(self.clients):
            try:
                c.close()
                await c.wait_closed()
            except Exception:
                pass
        self.clients.clear()
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


class _MailboxServer:
    def __init__(self, start_seq: int) -> None:
        self.online = True
        self.seq = start_seq
        self.store: dict[str, list[tuple[int, bytes]]] = {}
        self.server: asyncio.base_events.Server | None = None
        self.url = ""

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        port = self.server.sockets[0].getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            if not self.online:
                w.write(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await w.drain()
                return
            head = (await r.readuntil(b"\r\n\r\n")).decode("latin1")
            lines = head.split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            cl = 0
            for ln in lines[1:]:
                if ln.lower().startswith("content-length:"):
                    cl = int(ln.split(":", 1)[1].strip())
            body = await r.readexactly(cl) if cl > 0 else b""
            parts = urlsplit(target)
            if method == "GET" and parts.path == "/mailbox-credentials":
                status = "200 OK"
                rb = json.dumps({"token": "tok-mock", "ttl": 3600}).encode()
            elif method == "POST" and parts.path.startswith("/mailbox/v1/rooms/"):
                rm = parts.path.split("/")[4]
                cur = self.seq
                self.seq += 1
                self.store.setdefault(rm, []).append((cur, body))
                status = "201 Created"
                rb = json.dumps({"seq": str(cur)}).encode()
            elif method == "GET" and parts.path.startswith("/mailbox/v1/rooms/"):
                rm = parts.path.split("/")[4]
                after = int(parse_qs(parts.query).get("after", ["0"])[0])
                xs = self.store.get(rm, [])
                oldest = str(xs[0][0]) if xs else "0"
                msgs = [
                    {"seq": str(sq), "payload": base64.b64encode(b).decode("ascii")}
                    for sq, b in xs
                    if sq > after
                ]
                status = "200 OK"
                rb = json.dumps({"oldest_seq": oldest, "messages": msgs}).encode()
            else:
                status = "404 Not Found"
                rb = b"{}"
            w.write(
                f"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {len(rb)}\r\nConnection: close\r\n\r\n".encode()
                + rb
            )
            await w.drain()
        except Exception:
            pass
        finally:
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()


class MultihomeTest(unittest.IsolatedAsyncioTestCase):
    def test_multi_invite_fragment_roundtrip(self) -> None:
        sec = RoomSecret.generate()
        eps = ["wss://op1.example/ws", "ws://examplehiddenserviceaddress.onion/ws"]
        frag = encode_multi_invite_fragment(sec, eps, param="r")
        parsed = parse_multi_invite_fragment(frag, param="r")
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed.secret.to_b64url(), sec.to_b64url())
        self.assertEqual(parsed.endpoints, eps)
        self.assertEqual(parse_invite_fragment(frag, param="r").to_b64url(), sec.to_b64url())

    async def test_room_striping_failover_and_dedup(self) -> None:
        cfg = NamespaceConfig("org.example.py-multi/v1")
        sec = RoomSecret.generate()
        with self.assertRaises(Ap2pError):
            await Room.connect(
                RoomOptions(
                    endpoints=[
                        RoomEndpoint(ws_url="ws://127.0.0.1:1/ws"),
                        RoomEndpoint(
                            ws_url="ws://hidden.example.invalid/ws",
                            proxy=ProxyConfig(url="socks5://127.0.0.1:9050"),
                        ),
                    ],
                    config=cfg,
                    secret=sec,
                )
            )
        r1 = _RelayServer()
        r2 = _RelayServer()
        await r1.start()
        await r2.start()
        ra = await Room.connect(
            RoomOptions(
                endpoints=[RoomEndpoint(r1.url), RoomEndpoint(r2.url)],
                config=cfg,
                secret=sec,
                ip_privacy="ws_only",
            )
        )
        rb = await Room.connect(
            RoomOptions(
                endpoints=[RoomEndpoint(r1.url), RoomEndpoint(r2.url)],
                config=cfg,
                secret=sec,
                ip_privacy="ws_only",
            )
        )
        rc = await Room.connect(
            RoomOptions(ws_url=r2.url, config=cfg, secret=sec, ip_privacy="ws_only")
        )
        for _ in range(100):
            if (
                rb.peer_id in ra.verified_peers()
                and rc.peer_id in ra.verified_peers()
                and ra.peer_id in rb.verified_peers()
                and ra.peer_id in rc.verified_peers()
            ):
                break
            await asyncio.sleep(0.025)
        self.assertIn(rb.peer_id, ra.verified_peers())
        self.assertIn(rc.peer_id, ra.verified_peers())

        await ra.send_json({"hello": "striped"})
        b_msgs: list[dict] = []
        c_msg = None
        for _ in range(10):
            try:
                ev = await asyncio.wait_for(rb.next_event(), timeout=0.25)
                if ev and ev.type == "message":
                    b_msgs.append(ev.payload)
            except asyncio.TimeoutError:
                break
        for _ in range(10):
            ev = await asyncio.wait_for(rc.next_event(), timeout=2.0)
            if ev and ev.type == "message":
                c_msg = ev.payload
                break
        self.assertEqual(len([m for m in b_msgs if m.get("hello") == "striped"]), 1)
        self.assertEqual(c_msg, {"hello": "striped"})

        await r1.close()
        await asyncio.sleep(0.15)
        await rb.send_json({"after": 1})
        saw_after = False
        for _ in range(15):
            ev = await asyncio.wait_for(ra.next_event(), timeout=2.0)
            self.assertNotEqual(ev.type, "ws_closed")
            if ev and ev.type == "message" and ev.payload.get("after") == 1:
                saw_after = True
                break
        self.assertTrue(saw_after)

        await rc.close()
        await rb.close()
        await ra.close()
        await r2.close()

    async def test_mailbox_striping_skewed_clocks_and_failover(self) -> None:
        cfg = NamespaceConfig("org.example.py-multi-mbx/v1")
        sec = RoomSecret.generate()
        m1 = _MailboxServer(5_000_000)
        m2 = _MailboxServer(1)
        await m1.start()
        await m2.start()

        sender_both = MailboxClient(
            "",
            cfg,
            sec,
            endpoints=[MailboxEndpoint(m1.url), MailboxEndpoint(m2.url)],
            rotation=MailboxRotation(mode="static"),
        )
        sender_m2 = MailboxClient(
            m2.url, cfg, sec, rotation=MailboxRotation(mode="static")
        )
        reader = MailboxClient(
            "",
            cfg,
            sec,
            endpoints=[MailboxEndpoint(m1.url), MailboxEndpoint(m2.url)],
            rotation=MailboxRotation(mode="static"),
        )

        await sender_both.deposit_json({"msg": "shared"})
        p1 = await reader.poll()
        self.assertEqual(len(p1), 1)
        self.assertEqual(p1[0]["payload"]["msg"], "shared")

        await sender_m2.deposit_json({"msg": "m2-only"})
        p2 = await reader.poll()
        self.assertEqual(len(p2), 1)
        self.assertEqual(p2[0]["payload"]["msg"], "m2-only")

        m1.online = False
        await sender_both.deposit_json({"msg": "failover"})
        p3 = await reader.poll()
        self.assertEqual(len(p3), 1)
        self.assertEqual(p3[0]["payload"]["msg"], "failover")

        sender_both.dispose()
        sender_m2.dispose()
        reader.dispose()
        await m1.close()
        await m2.close()

    async def test_multi_endpoint_proxy_guards_and_token_isolation(self) -> None:
        cfg = NamespaceConfig("org.example.py-multi-guard/v1")
        sec = RoomSecret.generate()
        with self.assertRaises(Ap2pError):
            await Room.connect(
                RoomOptions(
                    ws_url="ws://examplehiddenserviceaddress.onion/ws",
                    config=cfg,
                    secret=sec,
                    ip_privacy="ws_only",
                )
            )
        with self.assertRaises(Ap2pError):
            await Room.connect(
                RoomOptions(
                    endpoints=[
                        RoomEndpoint("wss://a.example/ws", proxy=ProxyConfig("socks5://127.0.0.1:9050")),
                        RoomEndpoint("wss://b.example/ws"),
                    ],
                    config=cfg,
                    secret=sec,
                    ip_privacy="ws_only",
                )
            )
        with self.assertRaises(ValueError):
            MailboxClient("http://examplehiddenserviceaddress.onion", cfg, sec)
        with self.assertRaises(ValueError):
            MailboxClient(
                "",
                cfg,
                sec,
                endpoints=[
                    MailboxEndpoint("https://a.example", proxy=ProxyConfig("socks5://127.0.0.1:9050")),
                    MailboxEndpoint("https://b.example"),
                ],
            )
        self.assertNotIn("secret-tok", repr(MailboxEndpoint("https://a.example", token="secret-tok")))
        self.assertNotIn("socks5://user:pass", repr(ProxyConfig("socks5://user:pass@127.0.0.1:9050")))

    async def test_cover_traffic_emits_chaff_with_zero_spurious_events(self) -> None:
        from ap2p import CoverTrafficConfig

        relay = _RelayServer()
        await relay.start()
        sig_count = 0
        orig_handle = relay._handle

        async def _counting_handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            nonlocal sig_count
            relay.clients.add(w)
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
                        rm, pr = msg["room"], msg["peer"]
                        m = relay.rooms.setdefault(rm, {})
                        existing = list(m.keys())
                        for pws in list(m.values()):
                            try:
                                await _ws_send_text(pws, json.dumps({"t": "peer-joined", "peer": pr}))
                            except Exception:
                                pass
                        m[pr] = w
                        joined = (rm, pr)
                        await _ws_send_text(w, json.dumps({"t": "peers", "peers": existing}))
                    elif t == "signal" and joined is not None:
                        sig_count += 1
                        target = relay.rooms.get(joined[0], {}).get(msg["to"])
                        if target is not None:
                            await _ws_send_text(
                                target,
                                json.dumps({"t": "signal", "from": joined[1], "payload": msg["payload"]}),
                            )
                    elif t == "leave":
                        break
            except Exception:
                pass
            finally:
                relay.clients.discard(w)
                if joined is not None:
                    relay.rooms.get(joined[0], {}).pop(joined[1], None)
                try:
                    w.close()
                except Exception:
                    pass

        del orig_handle
        relay._handle = _counting_handle  # type: ignore[method-assign]
        if relay.server is not None:
            relay.server.close()
            await relay.server.wait_closed()
        relay.server = await asyncio.start_server(_counting_handle, "127.0.0.1", 0)
        port = relay.server.sockets[0].getsockname()[1]
        relay.url = f"ws://127.0.0.1:{port}/ws"

        cfg = NamespaceConfig("org.example.py-cover/v1")
        sec = RoomSecret.generate()
        ra = await Room.connect(
            RoomOptions(
                ws_url=relay.url,
                config=cfg,
                secret=sec,
                ip_privacy="ws_only",
                cover_traffic=CoverTrafficConfig(
                    enabled=True,
                    schedule="steady",
                    interval_ms=100,
                    jitter_ms=0,
                    min_pad_bytes=256,
                    max_pad_bytes=512,
                ),
            )
        )
        rb = await Room.connect(
            RoomOptions(ws_url=relay.url, config=cfg, secret=sec, ip_privacy="ws_only")
        )
        try:
            await asyncio.sleep(0.65)
            self.assertGreaterEqual(sig_count, 6)
            await ra.send_json({"real": "py-ok"})

            got_real = False
            for _ in range(12):
                ev = await asyncio.wait_for(rb.__anext__(), timeout=1.0)
                self.assertNotEqual(ev.type, "binary")
                if ev.type == "message":
                    self.assertEqual(ev.payload, {"real": "py-ok"})
                    got_real = True
                    break
            self.assertTrue(got_real)
        finally:
            await ra.close()
            await rb.close()
            await relay.close()
            sec.dispose()
            cfg.dispose()
