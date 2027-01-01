from __future__ import annotations

import asyncio
import base64
import json
import math
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Optional, Protocol, Sequence
from urllib.parse import quote, urlparse

from ._ffi import ffi
from .crypto import Ap2pError, NamespaceConfig, RevocationStore, RoomSecret, _wrap
from .transport import ProxyConfig, _has_ctl, http_request

_MAILBOX_META_TIMEOUT_S = 30.0
_MAILBOX_POLL_TIMEOUT_S = 60.0
_MAILBOX_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_MAILBOX_DEFAULT_PAGE_LIMIT = 50
_MAILBOX_SLOW_PAGE_LIMIT = 5
_MAILBOX_MAX_PAGES = 64


def _mailbox_deposit_timeout(num_bytes: int) -> float:
    return float(max(30, math.ceil(max(0, num_bytes) / 1024))) + 15.0


def _is_timeout_exc(exc: BaseException) -> bool:
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return True
    return "timed out" in str(exc).lower() or "timeout" in str(exc).lower()


def _is_onion_url(raw: str) -> bool:
    try:
        host = (urlparse(raw).hostname or "").rstrip(".").lower()
        return host.endswith(".onion")
    except Exception:
        return ".onion" in raw.lower()


def _is_ascii_digits(s: Any) -> bool:
    return isinstance(s, str) and bool(s) and s.isascii() and s.isdigit()


def _normalize_dec_seq(s: str, label: str) -> str:
    d = str(s).strip()
    if not _is_ascii_digits(d):
        raise Ap2pError(f"{label} must be an unsigned decimal integer string")
    return d.lstrip("0") or "0"


def _cmp_dec_seq(a: str, b: str) -> int:
    na = a.lstrip("0") or "0"
    nb = b.lstrip("0") or "0"
    if len(na) != len(nb):
        return -1 if len(na) < len(nb) else 1
    if na == nb:
        return 0
    return -1 if na < nb else 1


def _inc_dec_seq(a: str) -> str:
    digits = list(a.lstrip("0") or "0")
    i = len(digits) - 1
    while i >= 0:
        if digits[i] != "9":
            digits[i] = chr(ord(digits[i]) + 1)
            return "".join(digits)
        digits[i] = "0"
        i -= 1
    return "1" + "".join(digits)


@dataclass(frozen=True)
class MailboxToken:
    token: str = field(repr=False)
    expires_at: float
    room: Optional[str] = None

    def __repr__(self) -> str:
        return "MailboxToken(<redacted>)"

    __str__ = __repr__


class MailboxTokenProvider(Protocol):
    async def token(self, base_url: str, room: Optional[str] = None) -> MailboxToken: ...
    async def invalidate(
        self, base_url: str, room: Optional[str] = None, failed_token: Optional[str] = None
    ) -> None: ...


class OpenMintMailboxTokenProvider:
    def __init__(
        self,
        *,
        origin_header: Optional[str] = None,
        host_header: Optional[str] = None,
        proxy: Optional[ProxyConfig] = None,
        ttl_seconds: Optional[int] = None,
        scope_to_room: bool = False,
        renew_before_s: float = 300.0,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        self._origin_header = origin_header
        self._host_header = host_header
        self.proxy = proxy
        self._ttl_seconds = ttl_seconds
        self._scope_to_room = scope_to_room
        self._renew_before_s = max(0.0, float(renew_before_s))
        self._now = now_fn
        self._cache: dict[str, MailboxToken] = {}
        self._inflight: dict[str, asyncio.Task[MailboxToken]] = {}

    def _cache_key(self, base_url: str, room: Optional[str]) -> str:
        norm = base_url.rstrip("/")
        if self._scope_to_room and room:
            return f"{norm}|{room}"
        return f"{norm}|*"

    async def token(self, base_url: str, room: Optional[str] = None) -> MailboxToken:
        norm = base_url.rstrip("/")
        if _is_onion_url(norm) and self.proxy is None:
            raise Ap2pError(".onion mailbox-credentials endpoint requires a proxy")
        key = self._cache_key(norm, room)
        cached = self._cache.get(key)
        if cached is not None and (cached.expires_at - self._now()) > self._renew_before_s:
            return cached
        pending = self._inflight.get(key)
        if pending is not None:
            return await asyncio.shield(pending)

        async def _do_mint() -> MailboxToken:
            try:
                query: list[str] = []
                if self._scope_to_room and room:
                    query.append(f"room={quote(room, safe='')}")
                if self._ttl_seconds is not None:
                    query.append(f"ttl={self._ttl_seconds}")
                url = f"{norm}/mailbox-credentials" + (f"?{'&'.join(query)}" if query else "")
                headers: dict[str, str] = {}
                if self._origin_header:
                    headers["Origin"] = self._origin_header
                resp = await http_request(
                    "GET",
                    url,
                    host_header=self._host_header,
                    headers=headers,
                    proxy=self.proxy,
                    timeout=_MAILBOX_META_TIMEOUT_S,
                    max_body_bytes=65_536,
                )
                if not (200 <= resp.status < 300):
                    raise Ap2pError(f"mailbox mint failed: HTTP {resp.status}")
                try:
                    obj = json.loads(resp.body.decode("utf-8"))
                except Exception as exc:
                    raise Ap2pError(f"invalid mailbox mint JSON: {exc}") from exc
                if not isinstance(obj, dict):
                    raise Ap2pError("mailbox mint response must be a JSON object")
                tok = obj.get("token")
                if not isinstance(tok, str) or not tok.strip() or _has_ctl(tok):
                    raise Ap2pError("missing or invalid mailbox token")
                exp_raw = obj.get("expires_at")
                if isinstance(exp_raw, (int, float)) and not isinstance(exp_raw, bool):
                    try:
                        exp_f = float(exp_raw)
                    except OverflowError as exc:
                        raise Ap2pError(f"invalid mailbox token expires_at: {exc}") from exc
                    if math.isfinite(exp_f):
                        exp = exp_f
                    else:
                        exp = self._now() + 3600.0
                else:
                    try:
                        raw_ttl = float(obj.get("ttl") or obj.get("ttl_s") or 3600)
                    except (TypeError, ValueError, OverflowError) as exc:
                        raise Ap2pError(f"invalid mailbox token ttl: {exc}") from exc
                    ttl = max(0.0, min(raw_ttl, 86_400.0)) if math.isfinite(raw_ttl) else 3600.0
                    exp = self._now() + ttl
                minted = MailboxToken(token=tok, expires_at=exp, room=obj.get("room"))
                self._cache[key] = minted
                return minted
            finally:
                if self._inflight.get(key) is task:
                    del self._inflight[key]

        task = asyncio.create_task(_do_mint())
        self._inflight[key] = task
        return await asyncio.shield(task)

    async def invalidate(
        self, base_url: str, room: Optional[str] = None, failed_token: Optional[str] = None
    ) -> None:
        key = self._cache_key(base_url, room)
        cur = self._cache.get(key)
        if failed_token is not None and cur is not None and cur.token != failed_token:
            return
        self._cache.pop(key, None)


class CustomMailboxTokenProvider:
    def __init__(
        self,
        fetcher: Callable[[str, Optional[str]], Awaitable[MailboxToken]],
        *,
        scope_to_room: bool = False,
        renew_before_s: float = 30.0,
        now_fn: Callable[[], float] = time.time,
    ) -> None:
        self._fetcher = fetcher
        self._scope_to_room = scope_to_room
        self._renew_before_s = max(0.0, float(renew_before_s))
        self._now = now_fn
        self._cache: dict[str, MailboxToken] = {}
        self._inflight: dict[str, asyncio.Task[MailboxToken]] = {}

    def _cache_key(self, base_url: str, room: Optional[str]) -> str:
        norm = base_url.rstrip("/")
        if self._scope_to_room and room:
            return f"{norm}|{room}"
        return f"{norm}|*"

    async def token(self, base_url: str, room: Optional[str] = None) -> MailboxToken:
        norm = base_url.rstrip("/")
        key = self._cache_key(norm, room)
        cached = self._cache.get(key)
        if cached is not None and (cached.expires_at - self._now()) > self._renew_before_s:
            return cached
        pending = self._inflight.get(key)
        if pending is not None:
            return await asyncio.shield(pending)

        async def _do_fetch() -> MailboxToken:
            try:
                minted = await self._fetcher(norm, room if self._scope_to_room else None)
                self._cache[key] = minted
                return minted
            finally:
                if self._inflight.get(key) is task:
                    del self._inflight[key]

        task = asyncio.create_task(_do_fetch())
        self._inflight[key] = task
        return await asyncio.shield(task)

    async def invalidate(
        self, base_url: str, room: Optional[str] = None, failed_token: Optional[str] = None
    ) -> None:
        key = self._cache_key(base_url, room)
        cur = self._cache.get(key)
        if failed_token is not None and cur is not None and cur.token != failed_token:
            return
        self._cache.pop(key, None)


@dataclass(frozen=True)
class MailboxRotation:
    mode: str = "daily_utc"
    lookback_days: int = 7


@dataclass(frozen=True)
class MailboxEndpoint:
    base_url: str
    token: Optional[str] = field(default=None, repr=False)
    host_header: Optional[str] = None
    origin_header: Optional[str] = None
    token_provider: Optional[MailboxTokenProvider] = field(default=None, repr=False)
    proxy: Optional[ProxyConfig] = field(default=None, repr=False)


@dataclass(frozen=True)
class MailboxEnvelope:
    endpoint_index: int
    bucket: str
    seq: str
    kind: str
    payload: Any
    id: Optional[str] = None
    timestamp_ms: Optional[int] = None
    binary_data: Optional[bytes] = None


@dataclass(frozen=True)
class MailboxReplayPage:
    items: list[MailboxEnvelope]
    has_more: bool
    oldest_seq: Optional[str]
    latest_seq: Optional[str]
    gap: bool


def _to_envelope(ep_idx: int, bucket: str, seq: str, value: Any) -> MailboxEnvelope:
    if isinstance(value, dict):
        kind = str(value.get("kind") or "msg")
        msg_id = value.get("id") if isinstance(value.get("id"), str) else None
        ts_raw = value.get("ts") if value.get("ts") is not None else value.get("timestamp_ms")
        ts = int(ts_raw) if isinstance(ts_raw, (int, float)) else None
        bin_data: Optional[bytes] = None
        if kind == "bin" and isinstance(value.get("d"), str):
            try:
                bin_data = base64.b64decode(value["d"])
            except Exception:
                pass
        return MailboxEnvelope(
            endpoint_index=ep_idx,
            bucket=bucket,
            seq=seq,
            kind=kind,
            payload=value,
            id=msg_id,
            timestamp_ms=ts,
            binary_data=bin_data,
        )
    return MailboxEnvelope(endpoint_index=ep_idx, bucket=bucket, seq=seq, kind="msg", payload=value)


@dataclass
class _EndpointState:
    index: int
    id: str
    base_url: str
    host_header: Optional[str]
    origin_header: Optional[str]
    proxy: Optional[ProxyConfig]
    token: Optional[str]
    token_expires_ms: float
    token_provider: Optional[MailboxTokenProvider]
    page_limit: int = _MAILBOX_DEFAULT_PAGE_LIMIT

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__


class MailboxClient:
    def __init__(
        self,
        base_url: str,
        cfg: NamespaceConfig,
        secret: RoomSecret,
        *,
        endpoints: Optional[Sequence[MailboxEndpoint]] = None,
        rotation: Optional[MailboxRotation] = None,
        token: Optional[str] = None,
        token_provider: Optional[MailboxTokenProvider] = None,
        host_header: Optional[str] = None,
        origin_header: Optional[str] = None,
        proxy: Optional[ProxyConfig] = None,
        cursors_json: Optional[str] = None,
        revocations: Optional[RevocationStore] = None,
        poll_timeout: float = _MAILBOX_POLL_TIMEOUT_S,
    ) -> None:
        raw_eps: list[MailboxEndpoint]
        if endpoints:
            multi = len(endpoints) > 1
            raw_eps = [
                MailboxEndpoint(
                    base_url=ep.base_url,
                    token=ep.token if multi else (ep.token if ep.token is not None else token),
                    host_header=ep.host_header if multi else (ep.host_header if ep.host_header is not None else host_header),
                    origin_header=ep.origin_header if ep.origin_header is not None else origin_header,
                    token_provider=ep.token_provider if ep.token_provider is not None else token_provider,
                    proxy=ep.proxy if ep.proxy is not None else proxy,
                )
                for ep in endpoints
            ]
        elif base_url:
            raw_eps = [
                MailboxEndpoint(
                    base_url=base_url,
                    token=token,
                    host_header=host_header,
                    origin_header=origin_header,
                    token_provider=token_provider,
                    proxy=proxy,
                )
            ]
        else:
            raise ValueError("at least one mailbox endpoint is required")

        any_proxy = any(ep.proxy is not None for ep in raw_eps)
        for ep in raw_eps:
            if not ep.base_url or not ep.base_url.strip():
                raise ValueError("mailbox endpoint base_url must not be empty")
            if _is_onion_url(ep.base_url) and ep.proxy is None:
                raise ValueError(".onion mailbox endpoint requires a proxy")
            if any_proxy and ep.proxy is None:
                raise ValueError("cannot mix proxied and direct mailbox endpoints")
            if isinstance(ep.token_provider, OpenMintMailboxTokenProvider):
                if ep.token_provider.proxy != ep.proxy:
                    raise ValueError("token provider proxy configuration must match mailbox endpoint proxy")

        states: list[_EndpointState] = []
        for idx, ep in enumerate(raw_eps):
            if ep.host_header is not None and _has_ctl(ep.host_header):
                raise ValueError("control character in host header")
            if ep.origin_header is not None and _has_ctl(ep.origin_header):
                raise ValueError("control character in origin header")
            if ep.token is not None and (not ep.token or _has_ctl(ep.token)):
                raise ValueError("invalid mailbox token")
            clean_url = ep.base_url.rstrip("/")
            states.append(
                _EndpointState(
                    index=idx,
                    id=f"{idx}:{clean_url}",
                    base_url=clean_url,
                    host_header=ep.host_header,
                    origin_header=ep.origin_header,
                    proxy=ep.proxy,
                    token=ep.token,
                    token_expires_ms=float("inf") if ep.token else 0.0,
                    token_provider=ep.token_provider,
                )
            )
        rot = rotation or MailboxRotation()
        self._cfg = cfg
        self._revocations = revocations
        self._poll_timeout = max(0.05, float(poll_timeout))
        self._endpoints = states
        self._engine = _wrap(
            ffi.FfiMailboxEngine, cfg.raw, secret.raw, rot.mode, rot.lookback_days
        )
        if cursors_json:
            self.import_cursors_json(cursors_json)

    def export_cursors_json(self) -> str:
        return _wrap(self._engine.export_cursors_json)

    def import_cursors_json(self, cursors_json: str) -> None:
        _wrap(self._engine.import_cursors_json, cursors_json)

    def set_cursor(self, bucket: str, seq_decimal: str, endpoint_index: int = 0) -> None:
        if endpoint_index < 0 or endpoint_index >= len(self._endpoints):
            raise ValueError(f"invalid endpoint index: {endpoint_index}")
        _wrap(self._engine.set_cursor_for, self._endpoints[endpoint_index].id, bucket, str(seq_decimal))

    def active_buckets(self, now_unix_s: Optional[int] = None, endpoint_index: int = 0) -> list[str]:
        if endpoint_index < 0 or endpoint_index >= len(self._endpoints):
            raise ValueError(f"invalid endpoint index: {endpoint_index}")
        now_s = int(time.time()) if now_unix_s is None else int(now_unix_s)
        targets = json.loads(_wrap(self._engine.poll_targets_for_json, self._endpoints[endpoint_index].id, now_s))
        return [str(t["bucket"]) for t in targets]

    async def _ensure_token(self, ep: _EndpointState, room: Optional[str] = None) -> str:
        if ep.token_provider is not None:
            return (await ep.token_provider.token(ep.base_url, room)).token
        now_ms = time.time() * 1000.0
        if ep.token and now_ms + 30_000 < ep.token_expires_ms:
            return ep.token
        hdrs = {"Origin": ep.origin_header} if ep.origin_header else None
        resp = await http_request(
            "GET",
            f"{ep.base_url}/mailbox-credentials",
            host_header=ep.host_header,
            headers=hdrs,
            proxy=ep.proxy,
            timeout=_MAILBOX_META_TIMEOUT_S,
            max_body_bytes=65_536,
        )
        if not (200 <= resp.status < 300):
            raise Ap2pError(f"mailbox mint failed: HTTP {resp.status}")
        obj = json.loads(resp.body.decode("utf-8"))
        tok = obj.get("token")
        if not isinstance(tok, str) or not tok or _has_ctl(tok):
            raise Ap2pError("missing or invalid mailbox token")
        ep.token = tok
        ttl = obj.get("ttl") or obj.get("ttl_s") or 3600
        ep.token_expires_ms = now_ms + float(ttl) * 1000.0
        return tok

    async def _invalidate_token(self, ep: _EndpointState, room: Optional[str], failed_token: str) -> None:
        if ep.token_provider is not None:
            await ep.token_provider.invalidate(ep.base_url, room, failed_token)
            return
        if ep.token == failed_token and ep.token_expires_ms != float("inf"):
            ep.token = None
            ep.token_expires_ms = 0.0

    async def deposit_json(self, payload: Any) -> str:
        return await self._deposit_inner(json.dumps({"kind": "msg", "payload": payload}))

    async def deposit_binary(self, data: bytes) -> str:
        b64 = base64.b64encode(data).decode("ascii")
        return await self._deposit_inner(json.dumps({"kind": "bin", "d": b64}))

    async def deposit_revocation(self, tombstone: dict[str, Any]) -> str:
        dep = json.loads(
            _wrap(self._engine.build_revocation_deposit_json, int(time.time()), json.dumps(tombstone))
        )
        return await self._send_deposit(dep)

    async def _deposit_inner(self, inner_json: str) -> str:
        dep = json.loads(
            _wrap(self._engine.build_deposit_json, int(time.time()), inner_json)
        )
        return await self._send_deposit(dep)

    async def _send_deposit(self, dep: dict[str, Any]) -> str:
        room_raw = str(dep["mailbox_room_id"])
        room_id = quote(room_raw, safe="")
        blob = base64.b64decode(dep["blob_b64"])

        async def _send_one(ep: _EndpointState) -> str:
            for attempt in range(2):
                tok = await self._ensure_token(ep, room_raw)
                headers = {
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": "application/octet-stream",
                }
                if ep.origin_header:
                    headers["Origin"] = ep.origin_header
                resp = await http_request(
                    "POST",
                    f"{ep.base_url}/mailbox/v1/rooms/{room_id}/messages",
                    host_header=ep.host_header,
                    headers=headers,
                    body=blob,
                    proxy=ep.proxy,
                    timeout=_mailbox_deposit_timeout(len(blob)),
                    max_body_bytes=_MAILBOX_MAX_RESPONSE_BYTES,
                )
                if resp.status == 401 and attempt == 0:
                    await self._invalidate_token(ep, room_raw, tok)
                    continue
                if not (200 <= resp.status < 300):
                    raise Ap2pError(f"mailbox deposit failed: HTTP {resp.status}")
                obj = json.loads(resp.body.decode("utf-8")) if resp.body else {}
                return str(obj.get("seq", ""))
            raise Ap2pError("mailbox deposit unauthorized")

        results = await asyncio.gather(
            *(_send_one(ep) for ep in self._endpoints),
            return_exceptions=True,
        )
        first_seq: Optional[str] = None
        last_err: Optional[BaseException] = None
        for res in results:
            if isinstance(res, BaseException):
                last_err = res
            elif first_seq is None:
                first_seq = res
        if first_seq is not None:
            return first_seq
        raise last_err if isinstance(last_err, Exception) else Ap2pError("all mailbox endpoints failed")

    async def _poll_all_envelopes(self, allow_partial: bool) -> tuple[list[MailboxEnvelope], list[str], int]:
        now_s = int(time.time())
        ep_targets: list[tuple[_EndpointState, list[dict[str, Any]]]] = [
            (ep, json.loads(_wrap(self._engine.poll_targets_for_json, ep.id, now_s)))
            for ep in self._endpoints
        ]

        async def _fetch_one(
            ep: _EndpointState, targets: list[dict[str, Any]]
        ) -> tuple[int, str, list[tuple[str, Any, list[dict[str, str]]]], list[str], bool]:
            ep_errs: list[str] = []
            batches: list[tuple[str, Any, list[dict[str, str]]]] = []
            ep_ok = True
            for t in targets:
                bucket = t["bucket"]
                room_raw = str(t["mailbox_room_id"])
                room_id = quote(room_raw, safe="")
                cursor = str(t.get("after_seq") or "0")
                oldest_seq: Any = None
                items: list[dict[str, str]] = []
                bucket_bytes = 0
                pages = 0
                auth_retried = False
                while pages < _MAILBOX_MAX_PAGES:
                    try:
                        tok = await self._ensure_token(ep, room_raw)
                    except Exception as exc:
                        ep_ok = False
                        ep_errs.append(str(exc))
                        break
                    headers = {"Authorization": f"Bearer {tok}"}
                    if ep.origin_header:
                        headers["Origin"] = ep.origin_header
                    lim = max(_MAILBOX_SLOW_PAGE_LIMIT, ep.page_limit)
                    url = f"{ep.base_url}/mailbox/v1/rooms/{room_id}/messages?after={quote(cursor, safe='')}&limit={lim}"
                    try:
                        resp = await http_request(
                            "GET",
                            url,
                            host_header=ep.host_header,
                            headers=headers,
                            proxy=ep.proxy,
                            timeout=self._poll_timeout,
                            max_body_bytes=_MAILBOX_MAX_RESPONSE_BYTES,
                        )
                    except Exception as exc:
                        if _is_timeout_exc(exc) and lim > _MAILBOX_SLOW_PAGE_LIMIT:
                            ep.page_limit = _MAILBOX_SLOW_PAGE_LIMIT
                            continue
                        ep_ok = False
                        ep_errs.append(str(exc))
                        break
                    if resp.status in (408, 504) and lim > _MAILBOX_SLOW_PAGE_LIMIT:
                        ep.page_limit = _MAILBOX_SLOW_PAGE_LIMIT
                        continue
                    if resp.status == 401 and not auth_retried:
                        auth_retried = True
                        await self._invalidate_token(ep, room_raw, tok)
                        continue
                    if resp.status == 404:
                        break
                    if not (200 <= resp.status < 300):
                        ep_ok = False
                        ep_errs.append(f"mailbox poll failed: HTTP {resp.status}")
                        break
                    try:
                        obj = json.loads(resp.body.decode("utf-8"))
                        if not isinstance(obj, dict):
                            raise ValueError("mailbox poll response must be a JSON object")
                        raw_msgs = obj.get("messages", [])
                        if not isinstance(raw_msgs, list):
                            raise ValueError("mailbox poll messages must be a list")
                    except Exception as exc:
                        ep_ok = False
                        ep_errs.append(str(exc))
                        break
                    if oldest_seq is None and obj.get("oldest_seq") is not None:
                        oldest_seq = obj.get("oldest_seq")
                    cur_seq = cursor if _is_ascii_digits(cursor) else "0"
                    max_seq = cur_seq
                    max_str: Optional[str] = None
                    for m in raw_msgs:
                        if isinstance(m, dict) and isinstance(m.get("seq"), str) and isinstance(m.get("payload"), str):
                            items.append({"seq": m["seq"], "payload_b64": m["payload"]})
                            bucket_bytes += (len(m["payload"]) * 3) // 4
                            if _is_ascii_digits(m["seq"]) and _cmp_dec_seq(m["seq"], max_seq) > 0:
                                max_seq = m["seq"]
                                max_str = m["seq"]
                    pages += 1
                    if bucket_bytes >= 16 * 1024 * 1024:
                        break
                    if obj.get("has_more") and max_str is not None and _cmp_dec_seq(max_seq, cur_seq) > 0:
                        cursor = max_str
                        continue
                    break
                if not ep_ok:
                    break
                if items or oldest_seq is not None:
                    batches.append((bucket, oldest_seq, items))
            return ep.index, ep.id, batches, ep_errs, ep_ok

        raw_fetched = await asyncio.gather(
            *(_fetch_one(ep, targets) for ep, targets in ep_targets),
            return_exceptions=True,
        )
        fetched: list[tuple[int, str, list[tuple[str, Any, list[dict[str, str]]]], list[str], bool]] = []
        for (ep, _), res in zip(ep_targets, raw_fetched):
            if isinstance(res, BaseException):
                fetched.append((ep.index, ep.id, [], [str(res)], False))
            else:
                fetched.append(res)
        healthy = sum(1 for _, _, _, _, ok in fetched if ok)
        single_failed = len(self._endpoints) == 1 and any(errs for _, _, _, errs, _ in fetched)
        if not allow_partial and (single_failed or healthy == 0):
            errors: list[str] = []
            for _, _, _, ep_errs, _ in fetched:
                errors.extend(ep_errs)
            return [], errors, healthy
        out: list[MailboxEnvelope] = []
        errors = []
        for ep_idx, ep_id, batches, ep_errs, ep_ok in fetched:
            if allow_partial or ep_ok:
                for bucket, oldest_seq, items in batches:
                    try:
                        ingested = json.loads(
                            _wrap(
                                self._engine.ingest_polled_items_for_json,
                                ep_id,
                                bucket,
                                oldest_seq,
                                json.dumps(items),
                            )
                        )
                        if self._revocations is not None:
                            for it in ingested:
                                val = it.get("value")
                                if isinstance(val, dict) and val.get("kind") == "revoke" and isinstance(val.get("tombstone"), dict):
                                    try:
                                        self._revocations.ingest_tracked(self._cfg, val["tombstone"])
                                    except Exception:
                                        pass
                        for it in ingested:
                            out.append(_to_envelope(ep_idx, str(it["bucket"]), str(it["seq"]), it.get("value")))
                    except Exception as exc:
                        ep_errs.append(str(exc))
                        break
            errors.extend(ep_errs)
        return out, errors, healthy

    async def poll_messages(self) -> list[MailboxEnvelope]:
        out, errors, healthy = await self._poll_all_envelopes(False)
        if len(self._endpoints) == 1:
            if errors:
                raise Ap2pError(errors[0])
            return out
        if healthy == 0:
            raise Ap2pError(errors[0] if errors else "all mailbox endpoints failed")
        return out

    async def poll_messages_partial(self) -> tuple[list[MailboxEnvelope], list[str]]:
        out, errors, _ = await self._poll_all_envelopes(True)
        return out, errors

    async def poll(self) -> list[Any]:
        return [e.payload for e in await self.poll_messages()]

    async def poll_partial(self) -> tuple[list[Any], list[str]]:
        envs, errors = await self.poll_messages_partial()
        return [e.payload for e in envs], errors

    async def replay(
        self,
        *,
        bucket: Optional[str] = None,
        after: Optional[str] = None,
        before: Optional[str] = None,
        limit: int = _MAILBOX_DEFAULT_PAGE_LIMIT,
        endpoint_index: int = 0,
    ) -> MailboxReplayPage:
        if endpoint_index < 0 or endpoint_index >= len(self._endpoints):
            raise ValueError(f"invalid endpoint index: {endpoint_index}")
        ep = self._endpoints[endpoint_index]
        targets = json.loads(_wrap(self._engine.poll_targets_for_json, ep.id, int(time.time())))
        if bucket is not None:
            target = next((t for t in targets if t["bucket"] == bucket), None)
            if target is None:
                raise Ap2pError(f"inactive bucket: {bucket}")
        else:
            if not targets:
                raise Ap2pError("no active buckets")
            target = targets[-1]
        if after is not None and before is not None:
            raise Ap2pError("pass either after or before, not both")
        a_norm = _normalize_dec_seq(after, "after") if after is not None else None
        b_norm = _normalize_dec_seq(before, "before") if before is not None else None
        lim = max(1, min(int(limit), 500))
        query = [f"limit={lim}"]
        if a_norm is not None:
            query.append(f"after={quote(a_norm, safe='')}")
        if b_norm is not None:
            query.append(f"before={quote(b_norm, safe='')}")
        room_raw = str(target["mailbox_room_id"])
        room_id = quote(room_raw, safe="")
        url = f"{ep.base_url}/mailbox/v1/rooms/{room_id}/messages?{'&'.join(query)}"
        resp = None
        for attempt in range(2):
            tok = await self._ensure_token(ep, room_raw)
            headers = {"Authorization": f"Bearer {tok}"}
            if ep.origin_header:
                headers["Origin"] = ep.origin_header
            resp = await http_request(
                "GET",
                url,
                host_header=ep.host_header,
                headers=headers,
                proxy=ep.proxy,
                timeout=self._poll_timeout,
                max_body_bytes=_MAILBOX_MAX_RESPONSE_BYTES,
            )
            if resp.status == 401 and attempt == 0:
                await self._invalidate_token(ep, room_raw, tok)
                continue
            break
        assert resp is not None
        if resp.status == 404:
            return MailboxReplayPage(
                items=[],
                has_more=False,
                oldest_seq=None,
                latest_seq=None,
                gap=(a_norm is not None and _cmp_dec_seq(a_norm, "0") > 0),
            )
        if not (200 <= resp.status < 300):
            raise Ap2pError(f"mailbox replay failed: HTTP {resp.status}")
        obj = json.loads(resp.body.decode("utf-8"))
        oldest = obj.get("oldest_seq")
        latest = obj.get("latest_seq")
        gap = (
            a_norm is not None
            and _is_ascii_digits(oldest)
            and _cmp_dec_seq(oldest, _inc_dec_seq(a_norm)) > 0
        )
        items: list[MailboxEnvelope] = []
        for m in obj.get("messages", []):
            if not isinstance(m, dict) or not isinstance(m.get("seq"), str) or not isinstance(m.get("payload"), str):
                continue
            try:
                raw = base64.b64decode(m["payload"])
            except Exception:
                continue
            opened = _wrap(self._engine.open_blob_in_bucket_json, target["bucket"], raw)
            if opened is not None:
                try:
                    items.append(_to_envelope(endpoint_index, target["bucket"], m["seq"], json.loads(opened)))
                except Exception:
                    pass
        return MailboxReplayPage(
            items=items,
            has_more=bool(obj.get("has_more")),
            oldest_seq=oldest,
            latest_seq=latest,
            gap=gap,
        )

    def dispose(self) -> None:
        for ep in self._endpoints:
            ep.token = None
            ep.token_expires_ms = 0.0
        self._engine.dispose()

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__
