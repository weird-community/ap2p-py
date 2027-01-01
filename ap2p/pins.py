from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence
from urllib.parse import quote, urlparse

from ._ffi import ffi
from .crypto import _wrap
from .transport import ProxyConfig, _has_ctl, http_request

DEFAULT_BLOB_CHUNK_SIZE = 65_536
MIN_BLOB_CHUNK_SIZE = 4_096
MAX_BLOB_CHUNK_SIZE = 1_048_576
DEFAULT_MAX_CAR_BYTES = 64 * 1024 * 1024
MAX_BLOB_BYTES = 256 * 1024 * 1024
MAX_BLOCK_RESPONSE_BYTES = 1_052_672
DEFAULT_MAX_STREAM_BLOB_BYTES = 64 * 1024 * 1024
DEFAULT_STREAM_WINDOW_CHUNKS = 8
DEFAULT_MAX_CONCURRENT_TRANSFERS = 8
DEFAULT_CHUNKED_CONCURRENCY = 4
_PIN_META_TIMEOUT_S = 30.0
_PIN_MIN_TRANSFER_TIMEOUT_S = 30.0
_PIN_CALL_HEADROOM_S = 15.0
_PIN_MIN_BYTES_PER_SEC = 65_536
_PIN_BLOCK_MIN_BYTES_PER_SEC = 1_024


def _pin_transfer_timeout(num_bytes: int) -> float:
    n = max(0, int(num_bytes))
    return float(max(30, (n + _PIN_MIN_BYTES_PER_SEC - 1) // _PIN_MIN_BYTES_PER_SEC)) + _PIN_CALL_HEADROOM_S


def _pin_block_timeout(num_bytes: int) -> float:
    n = max(0, int(num_bytes))
    return float(max(30, (n + _PIN_BLOCK_MIN_BYTES_PER_SEC - 1) // _PIN_BLOCK_MIN_BYTES_PER_SEC)) + _PIN_CALL_HEADROOM_S


def _estimated_car_bytes(size: int, chunk_size: int) -> int:
    cs = max(MIN_BLOB_CHUNK_SIZE, int(chunk_size))
    n = 1 if size == 0 else (size + cs - 1) // cs
    return size + n * 128 + 256


def _ap2b_merkle_root(enc_chunks: Sequence[bytes]) -> bytes:
    if not enc_chunks:
        return hashlib.sha256(b"ap2b-v1-empty").digest()
    level = [hashlib.sha256(b"\x00" + ct).digest() for ct in enc_chunks]
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest())
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


class _PinStatusError(RuntimeError):
    def __init__(self, op: str, status: int, body: bytes) -> None:
        self.status = status
        self.code = ""
        self.missing: list[str] = []
        try:
            obj = json.loads(body.decode("utf-8"))
            if isinstance(obj, dict):
                if isinstance(obj.get("error"), str):
                    self.code = obj["error"]
                if isinstance(obj.get("missing"), list):
                    self.missing = [x for x in obj["missing"] if isinstance(x, str)]
        except Exception:
            pass
        msg = f"{op} returned status {status} ({self.code})" if self.code else f"{op} returned status {status}"
        super().__init__(msg)


def _is_transport_err(exc: BaseException) -> bool:
    if isinstance(exc, (asyncio.CancelledError, ValueError, TypeError, KeyError, json.JSONDecodeError)):
        return False
    msg = str(exc).lower()
    if "redirect" in msg or "digest" in msg or "merkle" in msg or "size limit" in msg or "exceeded" in msg:
        return False
    return isinstance(exc, (OSError, asyncio.TimeoutError, TimeoutError, ConnectionError)) or any(
        k in msg for k in ("timed out", "timeout", "connection", "broken pipe", "reset", "eof", "closed")
    )


def _is_car_fallback_err(exc: BaseException) -> bool:
    if isinstance(exc, _PinStatusError):
        return exc.status in (408, 413, 502, 503, 504)
    return _is_transport_err(exc)


def _is_transient_pin_err(exc: BaseException) -> bool:
    if isinstance(exc, _PinStatusError):
        return exc.status in (408, 429, 500, 502, 503, 504)
    return _is_transport_err(exc)


def _pin_backoff_s(status: Optional[int], attempt: int) -> float:
    if status == 429:
        return float(min(32, 1 << min(5, attempt)))
    return float(min(4, 1 << min(2, attempt)))


_MAX_BLOB_CHUNKS = 16_384


def _build_canonical_manifest(chunk_size: int, total_size: int, root_b64u: str, chunk_cids: list[str]) -> tuple[str, bytes]:
    expected = _wrap(ffi.canonical_manifest_cid, chunk_size, total_size, root_b64u, chunk_cids)
    chunks_json = ",".join(f'"{c}"' for c in chunk_cids)
    raw = f'{{"v":1,"chunk_size":{chunk_size},"size":{total_size},"merkle_root":"{root_b64u}","chunks":[{chunks_json}]}}'.encode("utf-8")
    actual = cidv1_to_base32(cidv1_raw_from_bytes(raw))
    if actual != expected:
        raise ValueError("manifest canonical CID mismatch")
    return actual, raw


def _is_onion_url(raw: str) -> bool:
    try:
        return (urlparse(raw).hostname or "").rstrip(".").lower().endswith(".onion")
    except Exception:
        return ".onion" in raw.lower()


def _b64u_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode("ascii"))


def _b64u_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def generate_blob_key() -> str:
    return _wrap(ffi.generate_blob_key)


def pack_encrypted_blob_to_car(plaintext: bytes, key_b64url: str, chunk_size: int = DEFAULT_BLOB_CHUNK_SIZE) -> tuple[dict[str, Any], bytes]:
    res = _wrap(ffi.pack_encrypted_blob_to_car, plaintext, key_b64url, chunk_size)
    return json.loads(res.descriptor_json), bytes(res.car_bytes)


def unpack_and_decrypt_car(car_bytes: bytes, desc: dict[str, Any], max_car_bytes: int = DEFAULT_MAX_CAR_BYTES) -> bytes:
    return bytes(_wrap(ffi.unpack_and_decrypt_car, car_bytes, json.dumps(desc), max_car_bytes))


def verify_blob_plaintext(desc: dict[str, Any], plaintext: bytes) -> bool:
    return bool(ffi.verify_blob_plaintext(json.dumps(desc), plaintext))


def cidv1_raw_from_bytes(data: bytes) -> bytes:
    return bytes(ffi.cidv1_raw_from_bytes(data))


def cidv1_to_base32(cid_bytes: bytes) -> str:
    return _wrap(ffi.cidv1_to_base32, cid_bytes)


def cidv1_from_base32(cid_str: str) -> bytes:
    return bytes(_wrap(ffi.cidv1_from_base32, cid_str))


def cidv1_verify_bytes(cid_bytes: bytes, data: bytes) -> bool:
    return bool(ffi.cidv1_verify_bytes(cid_bytes, data))


def verify_blob_merkle_proof(leaf_bytes: bytes, proof_bytes: bytes, expected_root: bytes) -> bool:
    return bool(ffi.verify_blob_merkle_proof(leaf_bytes, proof_bytes, expected_root))


def encode_ap2f_frame(kind: int, transfer_id: bytes, index: int, total: int, target_peer: Optional[str], body: bytes) -> bytes:
    f = ffi.FfiAp2fFrame(kind=kind, transfer_id=transfer_id, index=index, total=total, target_peer=target_peer, body=body)
    return bytes(_wrap(ffi.encode_ap2f_frame, f))


def decode_ap2f_frame(data: bytes):
    return ffi.decode_ap2f_frame(data)


@dataclass(frozen=True)
class PinEndpoint:
    base_url: str
    token: Optional[str] = field(default=None, repr=False)
    host_header: Optional[str] = None
    origin_header: Optional[str] = None
    proxy: Optional[ProxyConfig] = field(default=None, repr=False)


@dataclass
class _PinEndpointState:
    base_url: str
    host_header: Optional[str]
    origin_header: Optional[str]
    proxy: Optional[ProxyConfig]
    token: Optional[str]
    token_expires_ms: float


class PinClient:
    def __init__(
        self,
        base_url: str = "",
        *,
        endpoints: Optional[Sequence[PinEndpoint]] = None,
        token: Optional[str] = None,
        host_header: Optional[str] = None,
        origin_header: Optional[str] = None,
        proxy: Optional[ProxyConfig] = None,
        allow_wire_url: bool = False,
    ) -> None:
        if endpoints:
            multi = len(endpoints) > 1
            raw_eps = [
                PinEndpoint(
                    base_url=ep.base_url,
                    token=ep.token if multi else (ep.token if ep.token is not None else token),
                    host_header=ep.host_header if multi else (ep.host_header if ep.host_header is not None else host_header),
                    origin_header=ep.origin_header if ep.origin_header is not None else origin_header,
                    proxy=ep.proxy if ep.proxy is not None else proxy,
                )
                for ep in endpoints
            ]
        elif base_url:
            raw_eps = [PinEndpoint(base_url=base_url, token=token, host_header=host_header, origin_header=origin_header, proxy=proxy)]
        else:
            raise ValueError("at least one pin endpoint is required")

        any_proxy = any(ep.proxy is not None for ep in raw_eps)
        for ep in raw_eps:
            if not ep.base_url or not ep.base_url.strip():
                raise ValueError("pin endpoint base_url must not be empty")
            if not ffi.validate_blob_url(ep.base_url):
                raise ValueError("pin endpoint base_url must be https:// (or http:// for .onion or loopback) without userinfo")
            if _is_onion_url(ep.base_url) and ep.proxy is None:
                raise ValueError(".onion pin endpoint requires a proxy")
            if any_proxy and ep.proxy is None:
                raise ValueError("cannot mix proxied and direct pin endpoints")
            if ep.host_header is not None and _has_ctl(ep.host_header):
                raise ValueError("control character in host_header")
            if ep.origin_header is not None and _has_ctl(ep.origin_header):
                raise ValueError("control character in origin_header")
            if ep.token is not None and _has_ctl(ep.token):
                raise ValueError("control character in token")

        self._endpoints = [
            _PinEndpointState(
                base_url=ep.base_url.rstrip("/"),
                host_header=ep.host_header,
                origin_header=ep.origin_header,
                proxy=ep.proxy,
                token=ep.token,
                token_expires_ms=float("inf") if ep.token else 0.0,
            )
            for ep in raw_eps
        ]
        self._allow_wire_url = allow_wire_url

    def __repr__(self) -> str:
        return "PinClient(<redacted>)"

    async def _ensure_token(self, ep: _PinEndpointState) -> str:
        now_ms = time.time() * 1000.0
        if ep.token and now_ms + 30_000.0 < ep.token_expires_ms:
            return ep.token
        hdrs: dict[str, str] = {}
        if ep.origin_header:
            hdrs["Origin"] = ep.origin_header
        resp = await http_request(
            "GET",
            f"{ep.base_url}/pin-credentials",
            host_header=ep.host_header,
            headers=hdrs,
            proxy=ep.proxy,
            timeout=_PIN_META_TIMEOUT_S,
            max_body_bytes=65_536,
        )
        if resp.status != 200:
            raise RuntimeError(f"pin-credentials returned status {resp.status}")
        obj = json.loads(resp.body.decode("utf-8"))
        tok = obj.get("token")
        if not isinstance(tok, str) or not tok.strip() or _has_ctl(tok):
            raise RuntimeError("pin-credentials returned invalid token")
        ttl = obj.get("ttl")
        ttl_s = ttl if isinstance(ttl, (int, float)) and ttl > 0 else 3600
        ep.token = tok
        ep.token_expires_ms = now_ms + ttl_s * 1000.0
        return tok

    def _invalidate_token(self, ep: _PinEndpointState, used: str) -> bool:
        if ep.token_expires_ms == float("inf"):
            return False
        if ep.token == used:
            ep.token = None
            ep.token_expires_ms = 0.0
        return True

    def _prepare_chunked(self, plaintext: bytes, key: str, chunk_size: int) -> tuple[dict[str, Any], bytes, list[tuple[str, bytes]]]:
        total_size = len(plaintext)
        count = 1 if total_size == 0 else (total_size + chunk_size - 1) // chunk_size
        chunks: list[tuple[str, bytes]] = []
        enc_only: list[bytes] = []
        cids: list[str] = []
        for i in range(count):
            sl = b"" if total_size == 0 else plaintext[i * chunk_size : min(total_size, (i + 1) * chunk_size)]
            ct = bytes(_wrap(ffi.encrypt_blob_chunk, key, chunk_size, total_size, i, i + 1 == count, sl))
            cid = cidv1_to_base32(cidv1_raw_from_bytes(ct))
            chunks.append((cid, ct))
            enc_only.append(ct)
            cids.append(cid)
        root_b64u = _b64u_encode(_ap2b_merkle_root(enc_only))
        manifest_cid, manifest_bytes = _build_canonical_manifest(chunk_size, total_size, root_b64u, cids)
        desc: dict[str, Any] = {
            "v": 1,
            "cid": manifest_cid,
            "key": key,
            "size": total_size,
            "merkle_root": root_b64u,
            "chunk_size": chunk_size,
        }
        return desc, manifest_bytes, chunks

    async def _has_block_on(self, ep: _PinEndpointState, cid_str: str) -> bool:
        try:
            tok = await self._ensure_token(ep)
            hdrs = {"Authorization": f"Bearer {tok}"}
            if ep.origin_header:
                hdrs["Origin"] = ep.origin_header
            r = await http_request(
                "HEAD",
                f"{ep.base_url}/pins/v1/blocks/{cid_str}",
                host_header=ep.host_header,
                headers=hdrs,
                proxy=ep.proxy,
                timeout=_PIN_META_TIMEOUT_S,
                max_body_bytes=4096,
            )
            return r.status == 200
        except Exception:
            return False

    async def _put_block_on(self, ep: _PinEndpointState, cid_str: str, data: bytes) -> None:
        last_err: Optional[BaseException] = None
        refreshed = False
        attempt = 0
        while attempt < 7:
            tok = await self._ensure_token(ep)
            hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/octet-stream"}
            if ep.origin_header:
                hdrs["Origin"] = ep.origin_header
            try:
                r = await http_request(
                    "PUT",
                    f"{ep.base_url}/pins/v1/blocks/{cid_str}",
                    host_header=ep.host_header,
                    headers=hdrs,
                    body=data,
                    proxy=ep.proxy,
                    timeout=_pin_block_timeout(len(data)),
                    max_body_bytes=65_536,
                )
                if r.status in (200, 201):
                    return
                if r.status == 401 and not refreshed and self._invalidate_token(ep, tok):
                    refreshed = True
                    continue
                err = _PinStatusError("PUT /pins/v1/blocks", r.status, r.body)
                if r.status == 429 and attempt < 6:
                    last_err = err
                    await asyncio.sleep(_pin_backoff_s(429, attempt))
                    attempt += 1
                    continue
                if _is_transient_pin_err(err) and attempt < 2:
                    last_err = err
                    await asyncio.sleep(_pin_backoff_s(r.status, attempt))
                    attempt += 1
                    continue
                raise err
            except Exception as exc:
                if not isinstance(exc, _PinStatusError) and _is_transient_pin_err(exc) and attempt < 2:
                    last_err = exc
                    await asyncio.sleep(_pin_backoff_s(None, attempt))
                    attempt += 1
                    continue
                raise
        raise last_err or RuntimeError("PUT /pins/v1/blocks failed")

    async def _commit_manifest_on(self, ep: _PinEndpointState, root_cid: str, manifest_bytes: bytes) -> None:
        last_err: Optional[BaseException] = None
        refreshed = False
        attempt = 0
        while attempt < 7:
            tok = await self._ensure_token(ep)
            hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/octet-stream"}
            if ep.origin_header:
                hdrs["Origin"] = ep.origin_header
            r = await http_request(
                "POST",
                f"{ep.base_url}/pins/v1/pins/{root_cid}",
                host_header=ep.host_header,
                headers=hdrs,
                body=manifest_bytes,
                proxy=ep.proxy,
                timeout=_pin_block_timeout(len(manifest_bytes)),
                max_body_bytes=262_144,
            )
            if r.status in (200, 201):
                return
            if r.status == 401 and not refreshed and self._invalidate_token(ep, tok):
                refreshed = True
                continue
            err = _PinStatusError("POST /pins/v1/pins", r.status, r.body)
            if r.status == 429 and attempt < 6:
                last_err = err
                await asyncio.sleep(_pin_backoff_s(429, attempt))
                attempt += 1
                continue
            raise err
        raise last_err or RuntimeError("POST /pins/v1/pins failed")

    async def commit_manifest(self, root_cid: str, manifest_bytes: bytes) -> None:
        expected = cidv1_from_base32(root_cid)
        if not cidv1_verify_bytes(expected, manifest_bytes):
            raise ValueError("manifest bytes do not match root_cid")
        ok = 0
        last_err: Optional[Exception] = None
        for ep in self._endpoints:
            try:
                await self._commit_manifest_on(ep, root_cid, manifest_bytes)
                ok += 1
            except Exception as exc:
                last_err = exc
        if ok == 0:
            raise last_err or RuntimeError("commit_manifest failed")

    async def _upload_chunked_to(
        self,
        ep: _PinEndpointState,
        root_cid: str,
        manifest_bytes: bytes,
        chunks: list[tuple[str, bytes]],
        concurrency: int,
        probe_first: bool,
    ) -> None:
        seen: set[str] = set()
        unique: list[tuple[str, bytes]] = []
        for cid, data in chunks:
            if cid not in seen:
                seen.add(cid)
                unique.append((cid, data))
        confirmed: set[str] = set()
        conc = max(1, min(8, concurrency))
        for repair in range(2):
            todo = [(c, d) for c, d in unique if c not in confirmed]
            do_probe = probe_first or repair > 0
            for off in range(0, len(todo), conc):
                batch = todo[off : off + conc]

                async def _send_one(cid: str, data: bytes) -> str:
                    if do_probe and await self._has_block_on(ep, cid):
                        return cid
                    await self._put_block_on(ep, cid, data)
                    return cid

                tasks = [asyncio.create_task(_send_one(c, d)) for c, d in batch]
                try:
                    done = await asyncio.gather(*tasks)
                except BaseException:
                    for t in tasks:
                        if not t.done():
                            t.cancel()
                    await asyncio.gather(*tasks, return_exceptions=True)
                    raise
                confirmed.update(done)
            try:
                await self._commit_manifest_on(ep, root_cid, manifest_bytes)
                return
            except _PinStatusError as exc:
                if repair == 0 and exc.status == 400 and exc.code == "missing_blocks":
                    if not exc.missing:
                        confirmed.clear()
                    else:
                        confirmed.difference_update(exc.missing)
                    continue
                raise

    async def put_blob(self, plaintext: bytes, chunk_size: int = DEFAULT_BLOB_CHUNK_SIZE) -> dict[str, Any]:
        return await self.put_blob_with_options(plaintext, chunk_size=chunk_size, transfer_mode="auto")

    async def put_blob_chunked(
        self,
        plaintext: bytes,
        *,
        chunk_size: int = DEFAULT_BLOB_CHUNK_SIZE,
        concurrency: int = DEFAULT_CHUNKED_CONCURRENCY,
        key: Optional[str] = None,
    ) -> dict[str, Any]:
        return await self.put_blob_with_options(
            plaintext,
            chunk_size=chunk_size,
            transfer_mode="chunked",
            concurrency=concurrency,
            key=key,
        )

    async def put_blob_with_options(
        self,
        plaintext: bytes,
        *,
        chunk_size: int = DEFAULT_BLOB_CHUNK_SIZE,
        transfer_mode: str = "auto",
        concurrency: int = DEFAULT_CHUNKED_CONCURRENCY,
        key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Upload an encrypted blob.

        If ``key`` is supplied, it is for resuming the exact same plaintext only;
        reusing a key across distinct plaintexts breaks ChaCha20-Poly1305 nonce uniqueness.
        """
        if len(plaintext) > MAX_BLOB_BYTES:
            raise ValueError("blob exceeds 256 MiB limit")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not (MIN_BLOB_CHUNK_SIZE <= chunk_size <= MAX_BLOB_CHUNK_SIZE):
            raise ValueError("chunk_size must be an integer between 4096 and 1048576")
        chunk_count = 1 if len(plaintext) == 0 else (len(plaintext) + chunk_size - 1) // chunk_size
        if chunk_count > _MAX_BLOB_CHUNKS:
            raise ValueError("blob exceeds maximum chunk count (16384); increase chunk_size")
        trimmed_key = key.strip() if isinstance(key, str) else ""
        caller_key = len(trimmed_key) > 0
        blob_key = trimmed_key if caller_key else generate_blob_key()
        est_car = _estimated_car_bytes(len(plaintext), chunk_size)
        try_car = transfer_mode == "car" or (transfer_mode == "auto" and est_car <= DEFAULT_MAX_CAR_BYTES)
        car_pack: Optional[tuple[dict[str, Any], bytes]] = None
        if try_car:
            d, cb = pack_encrypted_blob_to_car(plaintext, blob_key, chunk_size)
            if len(cb) <= DEFAULT_MAX_CAR_BYTES:
                car_pack = (d, cb)
            elif transfer_mode == "car":
                raise ValueError("CAR exceeds 64 MiB limit")
        prepared: Optional[tuple[dict[str, Any], bytes, list[tuple[str, bytes]]]] = None
        ok = 0
        last_err: Optional[Exception] = None
        for ep in self._endpoints:
            fallback = False
            ep_handled = False
            if car_pack is not None:
                refreshed = False
                for _attempt in range(2):
                    try:
                        tok = await self._ensure_token(ep)
                    except Exception as exc:
                        last_err = exc
                        ep_handled = True
                        break
                    try:
                        hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/vnd.ipld.car"}
                        if ep.origin_header:
                            hdrs["Origin"] = ep.origin_header
                        r = await http_request(
                            "POST",
                            f"{ep.base_url}/pins/v1/car",
                            host_header=ep.host_header,
                            headers=hdrs,
                            body=car_pack[1],
                            proxy=ep.proxy,
                            timeout=_pin_transfer_timeout(len(car_pack[1])),
                            max_body_bytes=1_048_576,
                        )
                        if r.status in (200, 201):
                            ok += 1
                            ep_handled = True
                            break
                        if r.status == 401 and not refreshed and self._invalidate_token(ep, tok):
                            refreshed = True
                            continue
                        err = _PinStatusError("POST /pins/v1/car", r.status, r.body)
                        if transfer_mode == "auto" and _is_car_fallback_err(err):
                            fallback = True
                        else:
                            last_err = err
                            ep_handled = True
                        break
                    except Exception as exc:
                        if transfer_mode == "auto" and _is_car_fallback_err(exc):
                            fallback = True
                        else:
                            last_err = exc
                            ep_handled = True
                        break
                if ep_handled:
                    continue
            if prepared is None:
                prepared = self._prepare_chunked(plaintext, blob_key, chunk_size)
            try:
                await self._upload_chunked_to(
                    ep,
                    prepared[0]["cid"],
                    prepared[1],
                    prepared[2],
                    1 if fallback else concurrency,
                    fallback or caller_key,
                )
                ok += 1
            except Exception as exc:
                last_err = exc
        if ok == 0:
            raise last_err or RuntimeError("all pin endpoints failed")
        return prepared[0] if prepared is not None else car_pack[0]  # type: ignore[index]

    async def _get_block_on(self, ep: _PinEndpointState, cid_str: str, max_bytes: int) -> bytes:
        expected = cidv1_from_base32(cid_str)
        last_err: Optional[BaseException] = None
        refreshed = False
        attempt = 0
        while attempt < 7:
            tok = await self._ensure_token(ep)
            hdrs = {"Authorization": f"Bearer {tok}"}
            if ep.origin_header:
                hdrs["Origin"] = ep.origin_header
            try:
                r = await http_request(
                    "GET",
                    f"{ep.base_url}/pins/v1/blocks/{cid_str}",
                    host_header=ep.host_header,
                    headers=hdrs,
                    proxy=ep.proxy,
                    timeout=_pin_block_timeout(max_bytes),
                    max_body_bytes=max_bytes,
                )
                if r.status == 200:
                    if not cidv1_verify_bytes(expected, r.body):
                        raise ValueError("block digest mismatch")
                    return r.body
                if r.status == 401 and not refreshed and self._invalidate_token(ep, tok):
                    refreshed = True
                    continue
                err = _PinStatusError("GET /pins/v1/blocks", r.status, r.body)
                if r.status == 429 and attempt < 6:
                    last_err = err
                    await asyncio.sleep(_pin_backoff_s(429, attempt))
                    attempt += 1
                    continue
                if _is_transient_pin_err(err) and attempt < 2:
                    last_err = err
                    await asyncio.sleep(_pin_backoff_s(r.status, attempt))
                    attempt += 1
                    continue
                raise err
            except Exception as exc:
                if not isinstance(exc, _PinStatusError) and _is_transient_pin_err(exc) and attempt < 2:
                    last_err = exc
                    await asyncio.sleep(_pin_backoff_s(None, attempt))
                    attempt += 1
                    continue
                raise
        raise last_err or RuntimeError("GET /pins/v1/blocks failed")

    async def _download_chunked_from(self, ep: _PinEndpointState, desc: dict[str, Any], concurrency: int) -> bytes:
        manifest_bytes = await self._get_block_on(ep, desc["cid"], MAX_BLOCK_RESPONSE_BYTES)
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        if (
            manifest.get("v") != 1
            or manifest.get("chunk_size") != desc["chunk_size"]
            or manifest.get("size") != desc["size"]
            or manifest.get("merkle_root") != desc["merkle_root"]
            or not isinstance(manifest.get("chunks"), list)
        ):
            raise ValueError("manifest does not match descriptor")
        cs = int(desc["chunk_size"])
        sz = int(desc["size"])
        expected_cnt = 1 if sz == 0 else (sz + cs - 1) // cs
        chunk_cids = manifest["chunks"]
        if len(chunk_cids) != expected_cnt or not all(isinstance(c, str) for c in chunk_cids):
            raise ValueError("manifest chunk count mismatch")
        canon_cid = _wrap(ffi.canonical_manifest_cid, cs, sz, desc["merkle_root"], chunk_cids)
        if canon_cid != desc["cid"]:
            raise ValueError("manifest CID does not match descriptor")
        max_chunk_bytes = cs + 16
        conc = max(1, min(8, concurrency))
        enc_chunks: list[bytes] = []
        for off in range(0, len(chunk_cids), conc):
            batch = chunk_cids[off : off + conc]
            tasks = [asyncio.create_task(self._get_block_on(ep, c, max_chunk_bytes)) for c in batch]
            try:
                got = await asyncio.gather(*tasks)
            except BaseException:
                for t in tasks:
                    if not t.done():
                        t.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                raise
            enc_chunks.extend(got)
        # Fail-closed: verify full Merkle root BEFORE decrypting any chunk.
        expected_root = _b64u_decode(desc["merkle_root"])
        computed_root = _ap2b_merkle_root(enc_chunks)
        if not hmac.compare_digest(computed_root, expected_root):
            raise ValueError("blob merkle_root mismatch")
        out = bytearray()
        for i, ct in enumerate(enc_chunks):
            pt = ffi.decrypt_blob_chunk(desc["key"], cs, sz, i, i + 1 == expected_cnt, ct)
            if pt is None:
                raise ValueError("chunk decryption failed")
            out.extend(pt)
        if len(out) != sz:
            raise ValueError("decrypted blob size mismatch")
        return bytes(out)

    async def get_blob(self, desc: dict[str, Any], max_car_bytes: Optional[int] = None) -> bytes:
        return await self.get_blob_with_options(desc, max_bytes=max_car_bytes, transfer_mode="auto")

    async def get_blob_chunked(
        self,
        desc: dict[str, Any],
        *,
        concurrency: int = DEFAULT_CHUNKED_CONCURRENCY,
        max_bytes: Optional[int] = None,
    ) -> bytes:
        return await self.get_blob_with_options(
            desc,
            max_bytes=max_bytes,
            transfer_mode="chunked",
            concurrency=concurrency,
        )

    async def get_blob_with_options(
        self,
        desc: dict[str, Any],
        *,
        max_bytes: Optional[int] = None,
        transfer_mode: str = "auto",
        concurrency: int = DEFAULT_CHUNKED_CONCURRENCY,
    ) -> bytes:
        clean = dict(desc)
        if not self._allow_wire_url:
            clean.pop("url", None)
        cidv1_from_base32(clean["cid"])
        eff_max = min(max_bytes, MAX_BLOB_BYTES) if (max_bytes is not None and max_bytes > 0) else MAX_BLOB_BYTES
        cs_raw = clean.get("chunk_size")
        sz_raw = clean.get("size")
        if (
            clean.get("v") != 1
            or isinstance(cs_raw, bool)
            or not isinstance(cs_raw, int)
            or not (MIN_BLOB_CHUNK_SIZE <= cs_raw <= MAX_BLOB_CHUNK_SIZE)
            or isinstance(sz_raw, bool)
            or not isinstance(sz_raw, int)
            or sz_raw < 0
            or sz_raw > eff_max
        ):
            raise ValueError("invalid blob descriptor or size exceeds max_bytes")
        car_cap = min(eff_max, DEFAULT_MAX_CAR_BYTES)
        est_car = _estimated_car_bytes(sz_raw, cs_raw)
        try_car = transfer_mode == "car" or (transfer_mode == "auto" and est_car <= car_cap)
        car_timeout_bytes = min(car_cap, est_car + 65_536)
        last_err: Optional[Exception] = None
        for ep in self._endpoints:
            fallback = False
            ep_handled = False
            if try_car:
                refreshed = False
                for _attempt in range(2):
                    try:
                        tok = await self._ensure_token(ep)
                    except Exception as exc:
                        last_err = exc
                        ep_handled = True
                        break
                    try:
                        hdrs = {"Authorization": f"Bearer {tok}"}
                        if ep.origin_header:
                            hdrs["Origin"] = ep.origin_header
                        r = await http_request(
                            "GET",
                            f"{ep.base_url}/pins/v1/car/{quote(clean['cid'], safe='')}",
                            host_header=ep.host_header,
                            headers=hdrs,
                            proxy=ep.proxy,
                            timeout=_pin_transfer_timeout(car_timeout_bytes),
                            max_body_bytes=car_cap,
                        )
                        if r.status == 200:
                            try:
                                return unpack_and_decrypt_car(r.body, clean, car_cap)
                            except Exception as exc:
                                last_err = exc
                                ep_handled = True
                                break
                        if r.status == 401 and not refreshed and self._invalidate_token(ep, tok):
                            refreshed = True
                            continue
                        err = _PinStatusError("GET /pins/v1/car", r.status, r.body)
                        if transfer_mode == "auto" and _is_car_fallback_err(err):
                            fallback = True
                        else:
                            last_err = err
                            ep_handled = True
                        break
                    except Exception as exc:
                        if transfer_mode == "auto" and _is_car_fallback_err(exc):
                            fallback = True
                        else:
                            last_err = exc
                            ep_handled = True
                        break
            if ep_handled or (not fallback and transfer_mode == "car"):
                continue
            try:
                return await self._download_chunked_from(ep, clean, 1 if fallback else concurrency)
            except Exception as exc:
                last_err = exc
        raise last_err or RuntimeError("blob not found on any pin endpoint")

    async def put_block(self, data: bytes) -> str:
        cid_str = cidv1_to_base32(cidv1_raw_from_bytes(data))
        ok = 0
        last_err: Optional[Exception] = None
        for ep in self._endpoints:
            try:
                tok = await self._ensure_token(ep)
                hdrs = {"Authorization": f"Bearer {tok}", "Content-Type": "application/octet-stream"}
                if ep.origin_header:
                    hdrs["Origin"] = ep.origin_header
                r = await http_request(
                    "PUT",
                    f"{ep.base_url}/pins/v1/blocks/{cid_str}",
                    host_header=ep.host_header,
                    headers=hdrs,
                    body=data,
                    proxy=ep.proxy,
                    timeout=_pin_block_timeout(len(data)),
                    max_body_bytes=65_536,
                )
                if r.status in (200, 201):
                    ok += 1
                else:
                    last_err = RuntimeError(f"PUT /pins/v1/blocks returned status {r.status}")
            except Exception as exc:
                last_err = exc
        if ok == 0:
            raise last_err or RuntimeError("all pin endpoints failed")
        return cid_str

    async def get_block(self, cid_str: str) -> bytes:
        expected = cidv1_from_base32(cid_str)
        last_err: Optional[Exception] = None
        for ep in self._endpoints:
            try:
                tok = await self._ensure_token(ep)
                hdrs = {"Authorization": f"Bearer {tok}"}
                if ep.origin_header:
                    hdrs["Origin"] = ep.origin_header
                r = await http_request(
                    "GET",
                    f"{ep.base_url}/pins/v1/blocks/{cid_str}",
                    host_header=ep.host_header,
                    headers=hdrs,
                    proxy=ep.proxy,
                    timeout=_pin_block_timeout(MAX_BLOCK_RESPONSE_BYTES),
                    max_body_bytes=MAX_BLOCK_RESPONSE_BYTES,
                )
                if r.status != 200:
                    last_err = RuntimeError(f"GET /pins/v1/blocks returned status {r.status}")
                    continue
                if not cidv1_verify_bytes(expected, r.body):
                    last_err = RuntimeError("block digest mismatch")
                    continue
                return r.body
            except Exception as exc:
                last_err = exc
        raise last_err or RuntimeError("block not found on any pin endpoint")

    async def has_block(self, cid_str: str) -> bool:
        cidv1_from_base32(cid_str)
        for ep in self._endpoints:
            try:
                tok = await self._ensure_token(ep)
                hdrs = {"Authorization": f"Bearer {tok}"}
                if ep.origin_header:
                    hdrs["Origin"] = ep.origin_header
                r = await http_request(
                    "HEAD",
                    f"{ep.base_url}/pins/v1/blocks/{cid_str}",
                    host_header=ep.host_header,
                    headers=hdrs,
                    proxy=ep.proxy,
                    timeout=_PIN_META_TIMEOUT_S,
                    max_body_bytes=4096,
                )
                if r.status == 200:
                    return True
            except Exception:
                continue
        return False

    async def delete_pin(self, cid_str: str) -> None:
        cidv1_from_base32(cid_str)
        ok = False
        last_err: Optional[Exception] = None
        for ep in self._endpoints:
            try:
                tok = await self._ensure_token(ep)
                hdrs = {"Authorization": f"Bearer {tok}"}
                if ep.origin_header:
                    hdrs["Origin"] = ep.origin_header
                r = await http_request(
                    "DELETE",
                    f"{ep.base_url}/pins/v1/pins/{cid_str}",
                    host_header=ep.host_header,
                    headers=hdrs,
                    proxy=ep.proxy,
                    timeout=_PIN_META_TIMEOUT_S,
                    max_body_bytes=65_536,
                )
                if r.status in (200, 204):
                    ok = True
                else:
                    last_err = RuntimeError(f"DELETE /pins/v1/pins returned status {r.status}")
            except Exception as exc:
                last_err = exc
        if not ok:
            raise last_err or RuntimeError("delete_pin failed")


class BlobSender:
    def __init__(self, target_peer: str, plaintext: bytes, chunk_size: int = DEFAULT_BLOB_CHUNK_SIZE, window_chunks: int = DEFAULT_STREAM_WINDOW_CHUNKS) -> None:
        self.target_peer = target_peer
        self.transfer_id = os.urandom(16)
        self.transfer_id_hex = self.transfer_id.hex()
        self._window = max(1, window_chunks)
        key = generate_blob_key()
        total_size = len(plaintext)
        count = 1 if total_size == 0 else (total_size + chunk_size - 1) // chunk_size
        self._enc_chunks: list[bytes] = []
        chunk_cids: list[str] = []
        for i in range(count):
            sl = b"" if total_size == 0 else plaintext[i * chunk_size : min(total_size, (i + 1) * chunk_size)]
            ct = bytes(_wrap(ffi.encrypt_blob_chunk, key, chunk_size, total_size, i, i + 1 == count, sl))
            self._enc_chunks.append(ct)
            chunk_cids.append(cidv1_to_base32(cidv1_raw_from_bytes(ct)))
        root_bytes = bytes(ffi.blob_merkle_root(self._enc_chunks))
        root_b64u = _b64u_encode(root_bytes)
        manifest_cid = _wrap(ffi.canonical_manifest_cid, chunk_size, total_size, root_b64u, chunk_cids)
        self.descriptor: dict[str, Any] = {
            "v": 1,
            "cid": manifest_cid,
            "key": key,
            "size": total_size,
            "merkle_root": root_b64u,
            "chunk_size": chunk_size,
        }
        self._proofs = [bytes(_wrap(ffi.blob_merkle_proof, self._enc_chunks, i)) for i in range(count)]
        self._next = 0
        self._end = count
        self._acked = 0
        self._high_water = 0
        self._range_requests = 0
        self._max_range_requests = max(16, count * 2)

    def offer_frame(self) -> bytes:
        return encode_ap2f_frame(0x01, self.transfer_id, 0, len(self._enc_chunks), self.target_peer, json.dumps(self.descriptor).encode("utf-8"))

    def handle_frame(self, from_peer: str, raw: bytes) -> list[bytes]:
        try:
            if from_peer != self.target_peer:
                return []
            f = decode_ap2f_frame(raw)
            if f is None or bytes(f.transfer_id) != self.transfer_id:
                return []
            if not f.target_peer or f.target_peer == self.target_peer:
                return []
            body = bytes(f.body)
            total = len(self._enc_chunks)
            if f.kind == 0x02 and len(body) == 8:
                if self._range_requests >= self._max_range_requests:
                    return []
                start, end = struct.unpack(">II", body)
                end = min(end, total)
                if start >= end:
                    return []
                self._range_requests += 1
                self._next = start
                self._end = end
                self._acked = start
                self._high_water = max(self._high_water, start)
                return self._drain_window()
            if f.kind == 0x04 and len(body) == 4:
                (nxt,) = struct.unpack(">I", body)
                if nxt > self._high_water or nxt <= self._acked:
                    return []
                self._acked = nxt
                if self._acked == total and self._high_water == total:
                    return [encode_ap2f_frame(0x05, self.transfer_id, total, total, self.target_peer, b"")]
                return self._drain_window()
            return []
        except Exception:
            return []

    def _drain_window(self) -> list[bytes]:
        out: list[bytes] = []
        total = len(self._enc_chunks)
        while self._next < self._end and self._next >= self._acked and (self._next - self._acked) < self._window and len(out) < self._window:
            i = self._next
            self._next += 1
            self._high_water = max(self._high_water, self._next)
            pr = self._proofs[i]
            ct = self._enc_chunks[i]
            body = struct.pack(">H", len(pr)) + pr + ct
            out.append(encode_ap2f_frame(0x03, self.transfer_id, i, total, self.target_peer, body))
        return out


@dataclass
class _IncomingTransfer:
    from_peer: str
    tid_hex: str
    tid: bytes
    desc: dict[str, Any]
    expected_root: bytes
    total_chunks: int
    chunks: dict[int, tuple[str, bytes]]
    complete: bool
    seq: int


class BlobReceiver:
    def __init__(self, self_peer: str, max_blob_bytes: int = DEFAULT_MAX_STREAM_BLOB_BYTES, max_concurrent: int = DEFAULT_MAX_CONCURRENT_TRANSFERS) -> None:
        self._self_peer = self_peer
        self._max_blob_bytes = max_blob_bytes
        self._max_concurrent = max(1, max_concurrent)
        self._seq = 0
        self._transfers: dict[tuple[str, str], _IncomingTransfer] = {}

    def _next_contiguous(self, tr: _IncomingTransfer) -> int:
        n = 0
        while n in tr.chunks:
            n += 1
        return n

    def _evict_for_peer(self, peer: str) -> None:
        def _evict_from(target_peer: str) -> bool:
            cands = [(k, (1 if v.complete else 0, v.seq)) for k, v in self._transfers.items() if v.from_peer == target_peer]
            if not cands:
                return False
            victim = min(cands, key=lambda x: x[1])[0]
            del self._transfers[victim]
            return True

        if sum(1 for v in self._transfers.values() if v.from_peer == peer) >= self._max_concurrent:
            if _evict_from(peer):
                return
        if len(self._transfers) >= self._max_concurrent * 8:
            counts: dict[str, int] = {}
            for v in self._transfers.values():
                counts[v.from_peer] = counts.get(v.from_peer, 0) + 1
            heavy = max(counts.items(), key=lambda x: x[1])[0]
            _evict_from(heavy)

    def resume_request(self, tid_hex: str) -> Optional[bytes]:
        cands = [v for v in self._transfers.values() if v.tid_hex == tid_hex and not v.complete]
        if not cands:
            return None
        tr = max(cands, key=lambda v: v.seq)
        start = self._next_contiguous(tr)
        return encode_ap2f_frame(0x02, tr.tid, start, tr.total_chunks, tr.from_peer, struct.pack(">II", start, tr.total_chunks))

    def take_completed(self, tid_hex: str) -> Optional[bytes]:
        cands = [(k, v) for k, v in self._transfers.items() if v.tid_hex == tid_hex and v.complete]
        if not cands:
            return None
        k, tr = max(cands, key=lambda x: x[1].seq)
        del self._transfers[k]
        return b"".join(tr.chunks[i][1] for i in range(tr.total_chunks))

    def handle_frame(self, from_peer: str, raw: bytes) -> tuple[list[bytes], Optional[str]]:
        try:
            if not from_peer or from_peer == self._self_peer:
                return [], None
            f = decode_ap2f_frame(raw)
            if f is None or f.target_peer != self._self_peer:
                return [], None
            tid = bytes(f.transfer_id)
            tid_hex = tid.hex()
            slot_key = (from_peer, tid_hex)
            body = bytes(f.body)
            if f.kind == 0x01:
                canon = ffi.validate_blob_descriptor_json(body, self._max_blob_bytes, False)
                if canon is None:
                    return [], None
                desc = json.loads(canon)
                ex = self._transfers.get(slot_key)
                if ex is not None:
                    if ex.complete:
                        return [], None
                    start = self._next_contiguous(ex)
                    return [encode_ap2f_frame(0x02, ex.tid, start, ex.total_chunks, from_peer, struct.pack(">II", start, ex.total_chunks))], None
                self._evict_for_peer(from_peer)
                sz = desc["size"]
                cs = desc["chunk_size"]
                root = _b64u_decode(desc["merkle_root"])
                if len(root) != 32:
                    return [], None
                total = 1 if sz == 0 else (sz + cs - 1) // cs
                self._seq += 1
                self._transfers[slot_key] = _IncomingTransfer(from_peer, tid_hex, tid, desc, root, total, {}, False, self._seq)
                return [encode_ap2f_frame(0x02, tid, 0, total, from_peer, struct.pack(">II", 0, total))], None
            if f.kind == 0x03:
                tr = self._transfers.get(slot_key)
                if tr is None or tr.complete or f.index >= tr.total_chunks or len(body) < 2:
                    return [], None
                (plen,) = struct.unpack(">H", body[:2])
                if len(body) < 2 + plen:
                    return [], None
                proof = body[2 : 2 + plen]
                ct = body[2 + plen :]
                if not verify_blob_merkle_proof(ct, proof, tr.expected_root):
                    return [], None
                pt = ffi.decrypt_blob_chunk(tr.desc["key"], tr.desc["chunk_size"], tr.desc["size"], f.index, f.index + 1 == tr.total_chunks, ct)
                if pt is None:
                    return [], None
                if f.index not in tr.chunks:
                    cid = cidv1_to_base32(cidv1_raw_from_bytes(ct))
                    tr.chunks[f.index] = (cid, bytes(pt))
                nxt = self._next_contiguous(tr)
                done = None
                if nxt == tr.total_chunks:
                    cids = [tr.chunks[i][0] for i in range(tr.total_chunks)]
                    expected_cid = ffi.canonical_manifest_cid(tr.desc["chunk_size"], tr.desc["size"], tr.desc["merkle_root"], cids)
                    if expected_cid != tr.desc["cid"]:
                        del self._transfers[slot_key]
                        return [], None
                    tr.complete = True
                    done = tid_hex
                return [encode_ap2f_frame(0x04, tid, nxt, tr.total_chunks, from_peer, struct.pack(">I", nxt))], done
            if f.kind == 0x06:
                self._transfers.pop(slot_key, None)
            return [], None
        except Exception:
            return [], None
