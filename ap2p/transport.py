from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import os
import re
import ssl
import struct
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import unquote, urlparse

MAX_HTTP_BODY_BYTES = 8 * 1024 * 1024
MAX_WS_MESSAGE_BYTES = 1024 * 1024
MAX_HEADER_BYTES = 32 * 1024
IO_TIMEOUT_S = 30.0

_HEX_RE = re.compile(r"^[0-9a-fA-F]{1,16}$")
_DIGITS_RE = re.compile(r"^[0-9]+$")
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _has_ctl(s: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in s)


def _validate_header(name: str, value: str) -> None:
    if not name or ":" in name or _has_ctl(name) or _has_ctl(value):
        raise ValueError("invalid HTTP header")


def _xor_mask(data: bytes, mask: bytes) -> bytes:
    if not data:
        return b""
    n = len(data)
    full_mask = (mask * ((n + 3) // 4))[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(full_mask, "big")).to_bytes(n, "big")


@dataclass(frozen=True)
class ProxyConfig:
    url: str = field(repr=False)


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes


def _parse_proxy(proxy_url: str) -> tuple[str, str, int, Optional[str], Optional[str]]:
    if not proxy_url or not proxy_url.strip() or _has_ctl(proxy_url):
        raise ValueError("invalid or empty proxy URL")
    pu = urlparse(proxy_url.strip())
    scheme = (pu.scheme or "").lower()
    if scheme not in ("socks5", "socks5h", "http"):
        raise ValueError(f"unsupported proxy scheme: {scheme}")
    host = pu.hostname
    if not host or _has_ctl(host):
        raise ValueError("missing or invalid proxy host")
    try:
        port = pu.port
    except ValueError as exc:
        raise ValueError("invalid proxy port") from exc
    if port is None:
        port = 1080 if scheme.startswith("socks5") else 8080
    if not (1 <= port <= 65535):
        raise ValueError("proxy port out of range")
    user = unquote(pu.username) if pu.username is not None else None
    password = unquote(pu.password) if pu.password is not None else None
    if (user is not None and _has_ctl(user)) or (password is not None and _has_ctl(password)):
        raise ValueError("control character in proxy credentials")
    return scheme, host, port, user, password


async def _socks5_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    user: Optional[str] = None,
    password: Optional[str] = None,
) -> None:
    has_auth = user is not None or password is not None
    if has_auth:
        writer.write(bytes([0x05, 0x02, 0x00, 0x02]))
    else:
        writer.write(bytes([0x05, 0x01, 0x00]))
    await writer.drain()
    greet = await reader.readexactly(2)
    if greet[0] != 0x05:
        raise RuntimeError("SOCKS5 bad version")
    if greet[1] == 0x02:
        ub = (user or "").encode("utf-8")
        pb = (password or "").encode("utf-8")
        if len(ub) > 255 or len(pb) > 255:
            raise ValueError("SOCKS5 credentials too long")
        writer.write(bytes([0x01, len(ub)]) + ub + bytes([len(pb)]) + pb)
        await writer.drain()
        aresp = await reader.readexactly(2)
        if aresp[0] != 0x01 or aresp[1] != 0x00:
            raise RuntimeError("SOCKS5 authentication failed")
    elif greet[1] != 0x00:
        raise RuntimeError("SOCKS5 rejected auth methods")

    req = bytearray([0x05, 0x01, 0x00])
    try:
        ip = ipaddress.ip_address(target_host)
        if isinstance(ip, ipaddress.IPv4Address):
            req.append(0x01)
            req.extend(ip.packed)
        else:
            req.append(0x04)
            req.extend(ip.packed)
    except ValueError:
        hb = target_host.encode("utf-8")
        if len(hb) > 255:
            raise ValueError("SOCKS5 hostname too long")
        req.append(0x03)
        req.append(len(hb))
        req.extend(hb)
    req.extend(struct.pack("!H", target_port))
    writer.write(bytes(req))
    await writer.drain()
    hdr = await reader.readexactly(4)
    if hdr[0] != 0x05 or hdr[1] != 0x00:
        raise RuntimeError(f"SOCKS5 connect failed: {hdr[1]}")
    atyp = hdr[3]
    if atyp == 0x01:
        await reader.readexactly(6)
    elif atyp == 0x04:
        await reader.readexactly(18)
    elif atyp == 0x03:
        ln = (await reader.readexactly(1))[0]
        await reader.readexactly(ln + 2)
    else:
        raise RuntimeError(f"SOCKS5 unknown ATYP: {atyp}")


async def _http_connect_handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    user: Optional[str] = None,
    password: Optional[str] = None,
) -> None:
    formatted = f"[{target_host}]" if ":" in target_host else target_host
    lines = [
        f"CONNECT {formatted}:{target_port} HTTP/1.1",
        f"Host: {formatted}:{target_port}",
    ]
    if user is not None or password is not None:
        creds = base64.b64encode(f"{user or ''}:{password or ''}".encode("utf-8")).decode("ascii")
        lines.append(f"Proxy-Authorization: Basic {creds}")
    req = ("\r\n".join(lines) + "\r\n\r\n").encode("latin1")
    writer.write(req)
    await writer.drain()
    head = await _read_until_limited(reader, b"\r\n\r\n", MAX_HEADER_BYTES)
    line = head.split(b"\r\n", 1)[0].decode("latin1")
    parts = line.split(" ")
    if len(parts) < 2 or not parts[1].isdigit() or not (200 <= int(parts[1]) < 300):
        raise RuntimeError(f"HTTP CONNECT rejected: {line}")


async def _read_until_limited(
    reader: asyncio.StreamReader, needle: bytes, max_bytes: int
) -> bytes:
    buf = bytearray()
    while True:
        chunk = await reader.readuntil(needle) if len(buf) == 0 else await reader.read(4096)
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise RuntimeError(f"header exceeded {max_bytes} bytes")
        if needle in buf:
            idx = buf.index(needle) + len(needle)
            return bytes(buf[:idx])


async def open_proxied_connection(
    target_host: str,
    target_port: int,
    tls: bool,
    proxy: Optional[ProxyConfig] = None,
    *,
    timeout: float = IO_TIMEOUT_S,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    ssl_ctx = ssl.create_default_context() if tls else None
    if proxy is None:
        return await asyncio.wait_for(
            asyncio.open_connection(
                target_host, target_port, ssl=ssl_ctx, server_hostname=target_host if tls else None
            ),
            timeout=timeout,
        )
    scheme, p_host, p_port, p_user, p_pass = _parse_proxy(proxy.url)
    reader, writer = await asyncio.wait_for(asyncio.open_connection(p_host, p_port), timeout=timeout)
    try:
        if scheme in ("socks5", "socks5h"):
            await asyncio.wait_for(
                _socks5_handshake(reader, writer, target_host, target_port, p_user, p_pass),
                timeout=timeout,
            )
        elif scheme == "http":
            await asyncio.wait_for(
                _http_connect_handshake(reader, writer, target_host, target_port, p_user, p_pass),
                timeout=timeout,
            )
        if tls:
            await asyncio.wait_for(
                writer.start_tls(ssl_ctx, server_hostname=target_host),
                timeout=timeout,
            )
        return reader, writer
    except BaseException:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        except Exception:
            pass
        raise


def _target_parts(url: str) -> tuple[str, int, str, str, bool]:
    if not url or _has_ctl(url):
        raise ValueError("invalid URL")
    u = urlparse(url)
    scheme = (u.scheme or "").lower()
    if scheme not in ("http", "https", "ws", "wss"):
        raise ValueError(f"unsupported URL scheme: {scheme}")
    tls = scheme in ("https", "wss")
    host = u.hostname
    if not host or _has_ctl(host):
        raise ValueError(f"invalid URL: {url}")
    try:
        port = u.port or (443 if tls else 80)
    except ValueError as exc:
        raise ValueError("invalid URL port") from exc
    if not (1 <= port <= 65535):
        raise ValueError("URL port out of range")
    path = u.path or "/"
    if u.query:
        path = f"{path}?{u.query}"
    formatted = f"[{host}]" if ":" in host else host
    host_hdr = f"{formatted}:{u.port}" if u.port else formatted
    return host, port, path, host_hdr, tls


async def _read_chunked(reader: asyncio.StreamReader, max_bytes: int = MAX_HTTP_BODY_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        raw_line = await reader.readuntil(b"\r\n")
        if len(raw_line) > 128:
            raise RuntimeError("chunk size line too long")
        line = raw_line.decode("latin1").strip()
        hex_part = line.split(";", 1)[0].strip()
        if not _HEX_RE.match(hex_part):
            raise RuntimeError("invalid chunk size")
        size = int(hex_part, 16)
        if size > max_bytes:
            raise RuntimeError("chunk exceeds body limit")
        if size == 0:
            crlf = await reader.readexactly(2)
            if crlf != b"\r\n":
                raise RuntimeError("malformed trailing CRLF")
            return b"".join(chunks)
        total += size
        if total > max_bytes:
            raise RuntimeError("chunked body exceeds limit")
        chunks.append(await reader.readexactly(size))
        crlf = await reader.readexactly(2)
        if crlf != b"\r\n":
            raise RuntimeError("malformed chunk terminator")


async def _read_body_limited(reader: asyncio.StreamReader, max_bytes: int = MAX_HTTP_BODY_BYTES) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        data = await reader.read(65536)
        if not data:
            break
        total += len(data)
        if total > max_bytes:
            raise RuntimeError("response body exceeds limit")
        chunks.append(data)
    return b"".join(chunks)


async def http_request(
    method: str,
    url: str,
    *,
    host_header: Optional[str] = None,
    headers: Optional[dict[str, str]] = None,
    body: Optional[bytes] = None,
    proxy: Optional[ProxyConfig] = None,
    timeout: float = IO_TIMEOUT_S,
    max_body_bytes: int = MAX_HTTP_BODY_BYTES,
) -> HttpResponse:
    host, port, path, default_host, tls = _target_parts(url)
    effective_host = host_header if host_header is not None else default_host
    _validate_header("Host", effective_host)
    for k, v in (headers or {}).items():
        _validate_header(k, v)
    connect_timeout = min(timeout, IO_TIMEOUT_S)
    reader, writer = await open_proxied_connection(host, port, tls, proxy, timeout=connect_timeout)
    try:
        async def _exchange() -> HttpResponse:
            req_lines = [
                f"{method} {path} HTTP/1.1",
                f"Host: {effective_host}",
                "Connection: close",
            ]
            for k, v in (headers or {}).items():
                if k.lower() not in ("host", "connection"):
                    req_lines.append(f"{k}: {v}")
            if body is not None:
                req_lines.append(f"Content-Length: {len(body)}")
            writer.write(("\r\n".join(req_lines) + "\r\n\r\n").encode("latin1"))
            if body:
                writer.write(body)
            await writer.drain()

            head = await reader.readuntil(b"\r\n\r\n")
            if len(head) > MAX_HEADER_BYTES:
                raise RuntimeError("HTTP response headers too large")
            lines = head[:-4].decode("latin1").split("\r\n")
            status_parts = lines[0].split(" ", 2)
            if len(status_parts) < 2 or not status_parts[1].isdigit():
                raise RuntimeError(f"malformed HTTP status line: {lines[0]}")
            status = int(status_parts[1])
            resp_hdrs: dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            if "chunked" in resp_hdrs.get("transfer-encoding", "").lower():
                resp_body = await _read_chunked(reader, max_body_bytes)
            elif "content-length" in resp_hdrs:
                cl_raw = resp_hdrs["content-length"].strip()
                if not _DIGITS_RE.match(cl_raw):
                    raise RuntimeError("invalid Content-Length")
                cl = int(cl_raw)
                if cl > max_body_bytes:
                    raise RuntimeError("response body exceeds limit")
                resp_body = await reader.readexactly(cl)
            else:
                resp_body = await _read_body_limited(reader, max_body_bytes)
            return HttpResponse(status=status, headers=resp_hdrs, body=resp_body)

        return await asyncio.wait_for(_exchange(), timeout=timeout)
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        except Exception:
            pass


class AsyncWebSocket:
    """RFC 6455 client WebSocket with accept-key validation, strict framing, and bulk masking."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._write_lock = asyncio.Lock()
        self._closed = False

    @classmethod
    async def connect(
        cls,
        url: str,
        *,
        host_header: Optional[str] = None,
        origin_header: Optional[str] = None,
        proxy: Optional[ProxyConfig] = None,
        timeout: float = IO_TIMEOUT_S,
    ) -> AsyncWebSocket:
        host, port, path, default_host, tls = _target_parts(url)
        effective_host = host_header if host_header is not None else default_host
        _validate_header("Host", effective_host)
        if origin_header is not None:
            _validate_header("Origin", origin_header)
        connect_timeout = min(timeout, IO_TIMEOUT_S)
        reader, writer = await open_proxied_connection(host, port, tls, proxy, timeout=connect_timeout)
        try:
            async def _upgrade() -> AsyncWebSocket:
                key = base64.b64encode(os.urandom(16)).decode("ascii")
                expected_accept = base64.b64encode(
                    hashlib.sha1((key + _WS_GUID).encode("ascii")).digest()
                ).decode("ascii")
                lines = [
                    f"GET {path} HTTP/1.1",
                    f"Host: {effective_host}",
                    "Upgrade: websocket",
                    "Connection: Upgrade",
                    f"Sec-WebSocket-Key: {key}",
                    "Sec-WebSocket-Version: 13",
                ]
                if origin_header:
                    lines.append(f"Origin: {origin_header}")
                writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin1"))
                await writer.drain()
                head = await reader.readuntil(b"\r\n\r\n")
                if len(head) > MAX_HEADER_BYTES:
                    raise RuntimeError("WebSocket upgrade headers too large")
                hdr_lines = head[:-4].decode("latin1").split("\r\n")
                status_line = hdr_lines[0]
                if " 101 " not in status_line:
                    raise RuntimeError(f"WebSocket upgrade rejected: {status_line}")
                accept_val: Optional[str] = None
                for ln in hdr_lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        if k.strip().lower() == "sec-websocket-accept":
                            accept_val = v.strip()
                if accept_val != expected_accept:
                    raise RuntimeError("invalid Sec-WebSocket-Accept")
                return cls(reader, writer)

            return await asyncio.wait_for(_upgrade(), timeout=timeout)
        except BaseException:
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
            except Exception:
                pass
            raise

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        async with self._write_lock:
            if self._closed:
                return
            header = bytearray([0x80 | opcode])
            ln = len(payload)
            if ln < 126:
                header.append(0x80 | ln)
            elif ln <= 0xFFFF:
                header.append(0x80 | 126)
                header.extend(struct.pack("!H", ln))
            else:
                header.append(0x80 | 127)
                header.extend(struct.pack("!Q", ln))
            mask = os.urandom(4)
            header.extend(mask)
            masked = _xor_mask(payload, mask)
            self._writer.write(bytes(header) + masked)
            await asyncio.wait_for(self._writer.drain(), timeout=IO_TIMEOUT_S)

    async def send_text(self, text: str) -> None:
        await self._send_frame(0x01, text.encode("utf-8"))

    async def recv_text(self) -> Optional[str]:
        assembled = bytearray()
        assembling = False
        while True:
            hdr = await self._reader.readexactly(2)
            fin = (hdr[0] & 0x80) != 0
            rsv = hdr[0] & 0x70
            opcode = hdr[0] & 0x0F
            masked = (hdr[1] & 0x80) != 0
            if rsv != 0:
                raise RuntimeError("non-zero WebSocket RSV bits")
            if masked:
                raise RuntimeError("masked server WebSocket frame rejected")
            ln = hdr[1] & 0x7F
            if ln == 126:
                ln = struct.unpack("!H", await self._reader.readexactly(2))[0]
            elif ln == 127:
                ext = struct.unpack("!Q", await self._reader.readexactly(8))[0]
                if ext & (1 << 63):
                    raise RuntimeError("invalid 64-bit WebSocket frame length")
                ln = ext
            if opcode >= 0x08 and (not fin or ln > 125):
                raise RuntimeError("invalid WebSocket control frame")
            if ln > MAX_WS_MESSAGE_BYTES:
                raise RuntimeError("WebSocket frame too large")
            payload = await self._reader.readexactly(ln) if ln > 0 else b""
            if opcode == 0x08:
                return None
            if opcode == 0x09:
                await self._send_frame(0x0A, payload)
                continue
            if opcode == 0x0A:
                continue
            if opcode == 0x01:
                if assembling:
                    raise RuntimeError("unexpected text frame during fragmentation")
                if fin:
                    return payload.decode("utf-8")
                assembling = True
                assembled = bytearray(payload)
            elif opcode == 0x00:
                if not assembling:
                    raise RuntimeError("unexpected continuation frame")
                if len(assembled) + len(payload) > MAX_WS_MESSAGE_BYTES:
                    raise RuntimeError("WebSocket message too large")
                assembled.extend(payload)
                if fin:
                    return assembled.decode("utf-8")
            else:
                raise RuntimeError(f"unsupported WebSocket opcode: {opcode}")

    def abort(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._writer.close()
        except Exception:
            pass
        tr = getattr(self._writer, "transport", None)
        if tr is not None:
            try:
                tr.abort()
            except Exception:
                pass

    async def close(self) -> None:
        if self._closed:
            return
        try:
            await asyncio.wait_for(self._send_frame(0x08, b""), timeout=2.0)
        except Exception:
            pass
        self._closed = True
        self._writer.close()
        try:
            await asyncio.wait_for(self._writer.wait_closed(), timeout=2.0)
        except Exception:
            pass
