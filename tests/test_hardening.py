from __future__ import annotations

import asyncio
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path

from ap2p import (
    Ap2pError,
    HybridIdentity,
    KeyfileCustody,
    LoopbackRtcRegistry,
    MailboxClient,
    NamespaceConfig,
    PrivateBundle,
    ProxyConfig,
    RoomSecret,
    SealedStateGuard,
    Session,
)
from ap2p._ffi import ffi
from ap2p.crypto import SealedExport, SessionOpenOutcome
from ap2p.room import RoomEvent
from ap2p.transport import _parse_proxy, _read_chunked, _xor_mask


def _sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


class HardeningTest(unittest.IsolatedAsyncioTestCase):
    def test_no_ffi_seal_control_and_redacted(self) -> None:
        self.assertFalse(hasattr(ffi, "ffi_seal_control"))
        cfg = NamespaceConfig("org.example.py/v1")
        sec = RoomSecret.generate()
        ident = HybridIdentity.generate(cfg)
        bundle = PrivateBundle.generate()
        for obj in (sec, ident, bundle):
            self.assertEqual(repr(obj), "<redacted>")
            self.assertEqual(str(obj), "<redacted>")
        self.assertEqual(repr(SealedExport(b"secret", 1, b"tok")), "<redacted>")
        self.assertNotIn("secret", repr(SessionOpenOutcome(status="opened", plaintext=b"secret")))
        self.assertNotIn("secret", repr(RoomEvent(type="message", peer_id="a", payload="secret")))
        self.assertNotIn("secret", repr(RoomEvent(type="binary", peer_id="a", data=b"secret")))
        sec.dispose()
        with self.assertRaises(Ap2pError):
            sec.to_b64url()

    async def test_keyfile_custody_0600_and_anti_rollback(self) -> None:
        cfg = NamespaceConfig("org.example.py-cust/v1", storage_prefix="acme-py")
        a_b = PrivateBundle.generate()
        b_b = PrivateBundle.generate()
        b_pub = b_b.public_bundle_json()
        alice = Session.begin(cfg, a_b, b_pub, "ctx")
        with tempfile.TemporaryDirectory(prefix="ap2p-py-fc-") as td:
            cdir = Path(td) / "custody"
            kc = KeyfileCustody.open(cdir, cfg)
            self.assertEqual(stat.S_IMODE(cdir.stat().st_mode), 0o700)
            g = SealedStateGuard()
            await kc.seal_and_save("../s1", alice, g, b"m1", their_bundle_json=b_pub, context="ctx")
            s_path = cdir / f"{_sha256_hex('../s1')}.sealed"
            self.assertTrue(s_path.exists())
            gen1 = s_path.read_bytes()
            await kc.seal_and_save("../s1", alice, g, b"m2", their_bundle_json=b_pub, context="ctx")
            latest = SealedStateGuard.with_expected(g.last_generation, g.last_save_token)
            s_path.write_bytes(gen1)
            with self.assertRaises(Ap2pError):
                await kc.load_session("../s1", latest)
            wrong_slot = SealedStateGuard.for_slot("session:other")
            with self.assertRaises(Ap2pError):
                await kc.load_session("../s1", wrong_slot)

            key_path = cdir / f"{_sha256_hex('acme-py')}.key"
            self.assertEqual(stat.S_IMODE(key_path.stat().st_mode), 0o600)
            os.chmod(key_path, 0o644)
            with self.assertRaises(PermissionError):
                KeyfileCustody.open(cdir, cfg)
            os.chmod(key_path, 0o600)
            os.chmod(cdir, 0o755)
            with self.assertRaises(PermissionError):
                KeyfileCustody.open(cdir, cfg)
            os.chmod(cdir, 0o700)
            kc.close()
            with self.assertRaises(Ap2pError):
                await kc.load_session("../s1", g)

    async def test_proxy_validation_and_chunked(self) -> None:
        for bad in ("", "   ", "ftp://127.0.0.1:21", "socks5://", "socks5://127.0.0.1:99999", "socks5://127.0.0.1\r\n"):
            with self.assertRaises(ValueError):
                _parse_proxy(bad)
        self.assertEqual(_parse_proxy("socks5://127.0.0.1")[2], 1080)
        self.assertEqual(_parse_proxy("http://[::1]:8080")[1], "::1")

        # Test chunked decoder rejects negative / non-hex / oversized
        for bad_chunk in (b"-5\r\n", b"zzzz\r\n", b"10000000\r\n"):
            r = asyncio.StreamReader()
            r.feed_data(bad_chunk)
            r.feed_eof()
            with self.assertRaises(RuntimeError):
                await _read_chunked(r, max_bytes=1024)
        r = asyncio.StreamReader()
        r.feed_data(b"5\r\nhello\r\n0\r\n\r\n")
        r.feed_eof()
        self.assertEqual(await _read_chunked(r), b"hello")

        # Bulk XOR masking correctness
        raw = bytes(range(256))
        mask = b"\xaa\x55\x0f\xf0"
        self.assertEqual(_xor_mask(_xor_mask(raw, mask), mask), raw)

    async def test_socks5_atyp03_proxy(self) -> None:
        saw_atyp03 = False

        async def handle_target(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            await r.readuntil(b"\r\n\r\n")
            body = b'{"seq":"1"}'
            w.write(
                b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            await w.drain()
            w.close()
            await w.wait_closed()

        target = await asyncio.start_server(handle_target, "127.0.0.1", 0)
        t_port = target.sockets[0].getsockname()[1]

        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while data := await src.read(4096):
                    dst.write(data)
                    await dst.drain()
            except Exception:
                pass
            finally:
                dst.close()

        async def handle_proxy(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            nonlocal saw_atyp03
            await r.readexactly(3)
            w.write(bytes([0x05, 0x00]))
            await w.drain()
            hdr = await r.readexactly(4)
            if hdr[3] == 0x03:
                saw_atyp03 = True
                ln = (await r.readexactly(1))[0]
                await r.readexactly(ln + 2)
            ur, uw = await asyncio.open_connection("127.0.0.1", t_port)
            w.write(bytes([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
            await w.drain()
            await asyncio.gather(pipe(r, uw), pipe(ur, w))

        proxy = await asyncio.start_server(handle_proxy, "127.0.0.1", 0)
        p_port = proxy.sockets[0].getsockname()[1]

        try:
            cfg = NamespaceConfig("org.example.py-proxy/v1")
            sec = RoomSecret.generate()
            mbx = MailboxClient(
                f"http://hidden.example.invalid:{t_port}",
                cfg,
                sec,
                token="preset",
                proxy=ProxyConfig(url=f"socks5://127.0.0.1:{p_port}"),
            )
            seq = await mbx.deposit_json({"via": "socks5"})
            self.assertEqual(seq, "1")
            self.assertTrue(saw_atyp03)
            mbx.dispose()
        finally:
            proxy.close()
            target.close()
            await proxy.wait_closed()
            await target.wait_closed()

    def test_loopback_registry(self) -> None:
        reg = LoopbackRtcRegistry()
        self.assertEqual(reg.recorded, {})
