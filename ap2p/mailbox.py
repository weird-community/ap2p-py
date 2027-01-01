from __future__ import annotations

import asyncio
import base64
import json
import math
import time
from dataclasses import dataclass, field
from typing import Any, Optional, Sequence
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


@dataclass(frozen=True)
class MailboxRotation:
    mode: str = "daily_utc"
    lookback_days: int = 7


@dataclass(frozen=True)
class MailboxEndpoint:
    base_url: str
    token: Optional[str] = field(default=None, repr=False)
    host_header: Optional[str] = None
    proxy: Optional[ProxyConfig] = field(default=None, repr=False)


@dataclass
class _EndpointState:
    id: str
    base_url: str
    host_header: Optional[str]
    proxy: Optional[ProxyConfig]
    token: Optional[str]
    token_expires_ms: float
    page_limit: int = _MAILBOX_DEFAULT_PAGE_LIMIT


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
        host_header: Optional[str] = None,
        proxy: Optional[ProxyConfig] = None,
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

        states: list[_EndpointState] = []
        for idx, ep in enumerate(raw_eps):
            if ep.host_header is not None and _has_ctl(ep.host_header):
                raise ValueError("control character in host header")
            if ep.token is not None and (not ep.token or _has_ctl(ep.token)):
                raise ValueError("invalid mailbox token")
            clean_url = ep.base_url.rstrip("/")
            states.append(
                _EndpointState(
                    id=f"{idx}:{clean_url}",
                    base_url=clean_url,
                    host_header=ep.host_header,
                    proxy=ep.proxy,
                    token=ep.token,
                    token_expires_ms=float("inf") if ep.token else 0.0,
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

    async def _ensure_token(self, ep: _EndpointState) -> str:
        now_ms = time.time() * 1000.0
        if ep.token and now_ms + 30_000 < ep.token_expires_ms:
            return ep.token
        resp = await http_request(
            "GET",
            f"{ep.base_url}/mailbox-credentials",
            host_header=ep.host_header,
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
        room_id = quote(str(dep["mailbox_room_id"]), safe="")
        blob = base64.b64decode(dep["blob_b64"])

        async def _send_one(ep: _EndpointState) -> str:
            tok = await self._ensure_token(ep)
            resp = await http_request(
                "POST",
                f"{ep.base_url}/mailbox/v1/rooms/{room_id}/messages",
                host_header=ep.host_header,
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": "application/octet-stream",
                },
                body=blob,
                proxy=ep.proxy,
                timeout=_mailbox_deposit_timeout(len(blob)),
                max_body_bytes=_MAILBOX_MAX_RESPONSE_BYTES,
            )
            if not (200 <= resp.status < 300):
                raise Ap2pError(f"mailbox deposit failed: HTTP {resp.status}")
            obj = json.loads(resp.body.decode("utf-8")) if resp.body else {}
            return str(obj.get("seq", ""))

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

    async def _poll_all(self) -> tuple[list[Any], list[str], int]:
        now_s = int(time.time())
        ep_targets: list[tuple[_EndpointState, list[dict[str, Any]]]] = [
            (ep, json.loads(_wrap(self._engine.poll_targets_for_json, ep.id, now_s)))
            for ep in self._endpoints
        ]

        async def _fetch_one(
            ep: _EndpointState, targets: list[dict[str, Any]]
        ) -> tuple[str, list[tuple[str, Any, list[dict[str, str]]]], list[str], bool]:
            ep_errs: list[str] = []
            batches: list[tuple[str, Any, list[dict[str, str]]]] = []
            try:
                tok = await self._ensure_token(ep)
            except Exception as exc:
                ep_errs.append(str(exc))
                return ep.id, batches, ep_errs, False
            ep_ok = True
            for t in targets:
                bucket = t["bucket"]
                room_id = quote(str(t["mailbox_room_id"]), safe="")
                cursor = str(t.get("after_seq") or "0")
                oldest_seq: Any = None
                items: list[dict[str, str]] = []
                bucket_bytes = 0
                pages = 0
                while pages < _MAILBOX_MAX_PAGES:
                    lim = max(_MAILBOX_SLOW_PAGE_LIMIT, ep.page_limit)
                    url = f"{ep.base_url}/mailbox/v1/rooms/{room_id}/messages?after={quote(cursor, safe='')}&limit={lim}"
                    try:
                        resp = await http_request(
                            "GET",
                            url,
                            host_header=ep.host_header,
                            headers={"Authorization": f"Bearer {tok}"},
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
                    cur_num = int(cursor) if cursor.isdigit() else 0
                    max_num = cur_num
                    max_str: Optional[str] = None
                    for m in raw_msgs:
                        if isinstance(m, dict) and isinstance(m.get("seq"), str) and isinstance(m.get("payload"), str):
                            items.append({"seq": m["seq"], "payload_b64": m["payload"]})
                            bucket_bytes += (len(m["payload"]) * 3) // 4
                            if m["seq"].isdigit():
                                sn = int(m["seq"])
                                if sn > max_num:
                                    max_num = sn
                                    max_str = m["seq"]
                    pages += 1
                    if bucket_bytes >= 16 * 1024 * 1024:
                        break
                    if obj.get("has_more") and max_str is not None and max_num > cur_num:
                        cursor = max_str
                        continue
                    break
                if not ep_ok:
                    break
                if items or oldest_seq is not None:
                    batches.append((bucket, oldest_seq, items))
            return ep.id, batches, ep_errs, ep_ok

        fetched = await asyncio.gather(
            *(_fetch_one(ep, targets) for ep, targets in ep_targets)
        )
        out: list[Any] = []
        errors: list[str] = []
        healthy = 0
        for ep_id, batches, ep_errs, ep_ok in fetched:
            for bucket, oldest_seq, items in batches:
                try:
                    ingested = json.loads(
                        _wrap(
                            self._engine.ingest_polled_for_json,
                            ep_id,
                            bucket,
                            oldest_seq,
                            json.dumps(items),
                        )
                    )
                    if self._revocations is not None:
                        for m in ingested:
                            if isinstance(m, dict) and m.get("kind") == "revoke" and isinstance(m.get("tombstone"), dict):
                                try:
                                    self._revocations.ingest_tracked(self._cfg, m["tombstone"])
                                except Exception:
                                    pass
                    out.extend(ingested)
                except Exception as exc:
                    ep_ok = False
                    ep_errs.append(str(exc))
                    break
            errors.extend(ep_errs)
            if ep_ok:
                healthy += 1
        return out, errors, healthy

    async def poll(self) -> list[Any]:
        messages, errors, healthy = await self._poll_all()
        if len(self._endpoints) == 1:
            if errors:
                raise Ap2pError(errors[0])
            return messages
        if healthy == 0:
            raise Ap2pError(errors[0] if errors else "all mailbox endpoints failed")
        return messages

    async def poll_partial(self) -> tuple[list[Any], list[str]]:
        messages, errors, _ = await self._poll_all()
        return messages, errors

    def dispose(self) -> None:
        for ep in self._endpoints:
            ep.token = None
            ep.token_expires_ms = 0.0
        self._engine.dispose()

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__
