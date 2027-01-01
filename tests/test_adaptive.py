from __future__ import annotations

import asyncio
import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from ap2p.crypto import NamespaceConfig, RoomSecret
from ap2p.mailbox import MailboxClient, MailboxRotation
from ap2p.pins import PinClient, _pin_block_timeout, _pin_transfer_timeout


def _enc_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)


def _dec_varint(data: bytes, off: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while True:
        b = data[off]
        off += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, off
        shift += 7


def _b32_enc(raw: bytes) -> str:
    return "b" + base64.b32encode(raw).decode("ascii").lower().rstrip("=")


def _b32_dec(s: str) -> bytes:
    raw = s[1:] if s.startswith("b") else s
    pad = "=" * ((8 - len(raw) % 8) % 8)
    return base64.b32decode((raw + pad).upper())


def _pack_car(root_cid: str, blocks: list[tuple[str, bytes]]) -> bytes:
    hdr = bytes([0xA2, 0x65, *b"roots", 0x81, 0xD8, 42, 0x58, 37, 0x00]) + _b32_dec(root_cid) + bytes([0x67, *b"version", 0x01])
    out = bytearray(_enc_varint(len(hdr)) + hdr)
    for cid, data in blocks:
        cb = _b32_dec(cid)
        out.extend(_enc_varint(len(cb) + len(data)))
        out.extend(cb)
        out.extend(data)
    return bytes(out)


def _unpack_car(data: bytes) -> tuple[str, list[tuple[str, bytes]]]:
    hlen, off = _dec_varint(data, 0)
    root = _b32_enc(data[off + 13 : off + 49])
    off += hlen
    blocks: list[tuple[str, bytes]] = []
    while off < len(data):
        slen, off = _dec_varint(data, off)
        cid = _b32_enc(data[off : off + 36])
        body = data[off + 36 : off + slen]
        off += slen
        blocks.append((cid, body))
    return root, blocks


def test_adaptive_pins_and_timeouts() -> None:
    assert _pin_transfer_timeout(0) == 45.0
    assert _pin_transfer_timeout(64 * 1024 * 1024) == 1039.0
    assert _pin_block_timeout(0) == 45.0
    assert _pin_block_timeout(65_536) == 79.0

    lock = threading.Lock()
    state: dict = {
        "blocks": {},
        "pins": {},
        "force_car_post": 0,
        "force_car_get": 0,
        "force_409": False,
        "drop_missing_once": False,
        "tamper_cid": "",
        "head_probes": 0,
        "car_posts": 0,
        "car_gets": 0,
        "commits": 0,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _read_body(self) -> bytes:
            cl = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(cl) if cl > 0 else b""

        def _send(self, code: int, body: bytes = b"", ct: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_POST(self):
            body = self._read_body()
            with lock:
                if self.path == "/pins/v1/car":
                    state["car_posts"] += 1
                    if state["force_car_post"]:
                        self._send(state["force_car_post"], b'{"error":"car_too_large"}')
                        return
                    root, blks = _unpack_car(body)
                    for c, d in blks:
                        state["blocks"][c] = d
                    state["pins"][root] = [c for c, _ in blks]
                    self._send(201, json.dumps({"cid": root}).encode())
                    return
                if self.path.startswith("/pins/v1/pins/"):
                    state["commits"] += 1
                    if state["force_409"]:
                        self._send(409, b'{"error":"pin_exists"}')
                        return
                    cid = self.path[len("/pins/v1/pins/") :]
                    parsed = json.loads(body.decode("utf-8"))
                    chunks = parsed["chunks"]
                    if state["drop_missing_once"]:
                        state["drop_missing_once"] = False
                        state["blocks"].pop(chunks[0], None)
                        self._send(400, json.dumps({"error": "missing_blocks", "missing": [chunks[0]]}).encode())
                        return
                    missing = [c for c in chunks if c not in state["blocks"]]
                    if missing:
                        self._send(400, json.dumps({"error": "missing_blocks", "missing": missing}).encode())
                        return
                    state["blocks"][cid] = body
                    state["pins"][cid] = [cid] + list(dict.fromkeys(chunks))
                    self._send(201, json.dumps({"cid": cid, "deduped": False}).encode())
                    return
            self._send(404)

        def do_PUT(self):
            body = self._read_body()
            if self.path.startswith("/pins/v1/blocks/"):
                cid = self.path[len("/pins/v1/blocks/") :]
                with lock:
                    state["blocks"][cid] = body
                self._send(201, json.dumps({"cid": cid}).encode())
                return
            self._send(404)

        def do_HEAD(self):
            if self.path.startswith("/pins/v1/blocks/"):
                cid = self.path[len("/pins/v1/blocks/") :]
                with lock:
                    state["head_probes"] += 1
                    ok = cid in state["blocks"]
                self._send(200 if ok else 404, b"")
                return
            self._send(404)

        def do_GET(self):
            with lock:
                if self.path.startswith("/pins/v1/car/"):
                    state["car_gets"] += 1
                    if state["force_car_get"]:
                        self._send(state["force_car_get"], b'{"error":"car_too_large"}')
                        return
                    cid = self.path[len("/pins/v1/car/") :]
                    refs = state["pins"].get(cid)
                    if not refs:
                        self._send(404)
                        return
                    car = _pack_car(cid, [(c, state["blocks"][c]) for c in refs])
                    self._send(200, car, "application/vnd.ipld.car")
                    return
                if self.path.startswith("/pins/v1/blocks/"):
                    cid = self.path[len("/pins/v1/blocks/") :]
                    d = state["blocks"].get(cid)
                    if d is None:
                        self._send(404)
                        return
                    out = bytearray(d)
                    if state["tamper_cid"] and cid == state["tamper_cid"]:
                        out[-1] ^= 1
                    self._send(200, bytes(out), "application/octet-stream")
                    return
            self._send(404)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        client = PinClient(base, token="tok")
        payload = bytes(i % 251 for i in range(20_000))

        async def _run():
            d_car = await client.put_blob(payload, 4096)
            assert await client.get_blob(d_car) == payload
            assert state["car_posts"] == 1
            assert state["car_gets"] == 1

            d_ch = await client.put_blob_chunked(payload, chunk_size=4096)
            assert await client.get_blob(d_ch) == payload
            assert await client.get_blob_chunked(d_car) == payload
            assert state["commits"] >= 1

            state["force_car_post"] = 413
            state["force_car_get"] = 413
            state["drop_missing_once"] = True
            d_fb = await client.put_blob(payload, 4096)
            assert await client.get_blob(d_fb) == payload
            assert state["head_probes"] > 0

            state["force_409"] = True
            with pytest.raises(Exception, match="409"):
                await client.put_blob_chunked(payload, chunk_size=4096)

            state["force_409"] = False
            state["tamper_cid"] = state["pins"][d_car["cid"]][1]
            with pytest.raises(Exception):
                await client.get_blob_chunked(d_car)

        asyncio.run(_run())
    finally:
        srv.shutdown()
        srv.server_close()


def test_mailbox_adaptive_poll_limit_fallback() -> None:
    lock = threading.Lock()
    msgs: list[dict[str, str]] = []
    limits_seen: list[int] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_POST(self):
            cl = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(cl) if cl > 0 else b""
            with lock:
                seq = str(len(msgs) + 1)
                msgs.append({"seq": seq, "payload": base64.b64encode(body).decode("ascii")})
            out = json.dumps({"seq": seq}).encode()
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def do_GET(self):
            qs = parse_qs(urlparse(self.path).query)
            after = int(qs.get("after", ["0"])[0])
            lim = int(qs.get("limit", ["50"])[0])
            with lock:
                limits_seen.append(lim)
            if lim > 5:
                time.sleep(0.35)
                try:
                    out = b'{"messages":[],"has_more":false}'
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(out)))
                    self.end_headers()
                    self.wfile.write(out)
                except Exception:
                    pass
                return
            with lock:
                filtered = [m for m in msgs if int(m["seq"]) > after]
                page = filtered[:lim]
                oldest = msgs[0]["seq"] if msgs else "0"
                has_more = len(filtered) > lim
            out = json.dumps({"oldest_seq": oldest, "messages": page, "has_more": has_more}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        cfg = NamespaceConfig("app-a")
        sec = RoomSecret.from_bytes(bytes([7] * 32))
        mb = MailboxClient(
            f"http://127.0.0.1:{srv.server_address[1]}",
            cfg,
            sec,
            token="tok",
            rotation=MailboxRotation(mode="daily_utc", lookback_days=0),
            poll_timeout=0.12,
        )

        async def _run():
            for i in range(7):
                await mb.deposit_json({"n": i})
            got = await mb.poll()
            assert len(got) == 7
            assert limits_seen[0] == 50
            assert all(l == 5 for l in limits_seen[1:])

        try:
            asyncio.run(_run())
        finally:
            mb.dispose()
    finally:
        srv.shutdown()
        srv.server_close()
