from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

from .crypto import Ap2pError
from .transport import ProxyConfig, http_request

_TURN_TIMEOUT_S = 15.0
_TURN_MAX_BODY_BYTES = 65_536


def _is_onion_url(raw: str) -> bool:
    try:
        host = (urlparse(raw).hostname or "").rstrip(".").lower()
        return host.endswith(".onion")
    except Exception:
        return ".onion" in raw.lower()


@dataclass(frozen=True)
class TurnIceServer:
    urls: list[str]
    username: str
    credential: str

    def __repr__(self) -> str:
        return f"TurnIceServer(urls={len(self.urls)}, <redacted>)"

    __str__ = __repr__


class TurnCredentialsProvider:
    def __init__(
        self,
        base_url: str,
        *,
        origin_header: Optional[str] = None,
        host_header: Optional[str] = None,
        bearer_token: Optional[str] = None,
        proxy: Optional[ProxyConfig] = None,
        renew_before_s: float = 60.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._origin_header = origin_header
        self._host_header = host_header
        self._bearer_token = bearer_token
        self._proxy = proxy
        self._renew_before_s = max(0.0, float(renew_before_s))
        self._cached: list[TurnIceServer] = []
        self._expires_at = 0.0
        if _is_onion_url(self._base_url) and self._proxy is None:
            raise Ap2pError(".onion turn-credentials endpoint requires a proxy")

    async def servers(self) -> list[TurnIceServer]:
        now = time.time()
        if self._cached and (self._expires_at - now) > self._renew_before_s:
            return list(self._cached)
        headers: dict[str, str] = {}
        if self._origin_header:
            headers["Origin"] = self._origin_header
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        resp = await http_request(
            "GET",
            f"{self._base_url}/turn-credentials",
            host_header=self._host_header,
            headers=headers,
            proxy=self._proxy,
            timeout=_TURN_TIMEOUT_S,
            max_body_bytes=_TURN_MAX_BODY_BYTES,
        )
        if not (200 <= resp.status < 300):
            raise Ap2pError(f"turn-credentials returned HTTP {resp.status}")
        try:
            obj = json.loads(resp.body.decode("utf-8"))
        except Exception as exc:
            raise Ap2pError(f"invalid turn-credentials JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise Ap2pError("turn-credentials response must be a JSON object")
        inner = obj.get("credentials") if isinstance(obj.get("credentials"), dict) else obj
        raw_urls = inner.get("urls")
        if isinstance(raw_urls, str):
            raw_list = [raw_urls]
        elif isinstance(raw_urls, list):
            raw_list = [u for u in raw_urls if isinstance(u, str)]
        else:
            raise Ap2pError("missing urls in turn-credentials")
        urls = [u for u in raw_list if u.lower().startswith(("turn:", "turns:"))]
        if not urls:
            raise Ap2pError("no valid turn:/turns: URLs in turn-credentials")
        username = str(inner.get("username") or "")
        credential = str(inner.get("credential") or "")
        if not username or not credential:
            raise Ap2pError("empty TURN username or credential in turn-credentials")
        try:
            raw_ttl = float(inner.get("ttl") or 3600)
        except (TypeError, ValueError, OverflowError) as exc:
            raise Ap2pError(f"invalid TURN ttl: {exc}") from exc
        ttl = max(60.0, min(raw_ttl, 86_400.0)) if math.isfinite(raw_ttl) else 3600.0
        self._cached = [TurnIceServer(urls=urls, username=username, credential=credential)]
        self._expires_at = now + ttl
        return list(self._cached)

    def current_servers(self) -> list[TurnIceServer]:
        return list(self._cached)

    def __repr__(self) -> str:
        return f"TurnCredentialsProvider(base_url={self._base_url!r}, <redacted>)"

    __str__ = __repr__
