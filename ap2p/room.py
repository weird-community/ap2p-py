from __future__ import annotations

import asyncio
import base64
from collections import deque
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Protocol, Sequence
from urllib.parse import urlparse

from ._ffi import ffi
from .crypto import (
    Ap2pError,
    Fingerprint,
    HybridIdentity,
    MediaEpochKey,
    MediaRtcPolicy,
    NamespaceConfig,
    PeerDelegationInfo,
    PeerIdentityInfo,
    PeerNotFoundError,
    PeerPublicKeys,
    RevocationStore,
    RoomConnectionStatus,
    RoomSecret,
    _wrap,
)
from .pins import BlobSender, DEFAULT_BLOB_CHUNK_SIZE
from .transport import AsyncWebSocket, ProxyConfig

MAX_ROSTER_PEERS = 4096
MAX_DATA_EVENTS = 512
MAX_STATE_EVENTS = 4096
MAX_RTC_QUEUE = 512
MULTI_CONNECT_SETTLE_S = 0.25
PING_INTERVAL_S = 20.0
_PEER_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_FATAL_RELAY_ERROR_CODES = frozenset({
    "room-full", "too-many-rooms", "origin-not-allowed",
    "invalid-room", "invalid-peer", "app-suspended",
})


def _is_valid_peer_id(s: Any) -> bool:
    return isinstance(s, str) and bool(_PEER_ID_RE.match(s))


def _is_onion_url(raw: str) -> bool:
    try:
        host = (urlparse(raw).hostname or "").rstrip(".").lower()
        return host.endswith(".onion")
    except Exception:
        return ".onion" in raw.lower()


@dataclass(frozen=True)
class RoomEndpoint:
    ws_url: str
    host_header: Optional[str] = None
    origin_header: Optional[str] = None
    proxy: Optional[ProxyConfig] = None


@dataclass(frozen=True)
class IceCandidatePayload:
    candidate: str
    sdp_mid: Optional[str] = None
    sdp_mline_index: Optional[int] = None


class RtcCallbacks:
    def __init__(
        self,
        *,
        on_local_offer: Callable[[str], None],
        on_local_answer: Callable[[str], None],
        on_local_ice_candidate: Callable[[Optional[IceCandidatePayload]], None],
        on_dc_open: Callable[[], None],
        on_dc_closed: Callable[[], None],
        on_dc_text: Callable[[str], None],
        on_dc_binary: Callable[[bytes], None],
    ) -> None:
        self.on_local_offer = on_local_offer
        self.on_local_answer = on_local_answer
        self.on_local_ice_candidate = on_local_ice_candidate
        self.on_dc_open = on_dc_open
        self.on_dc_closed = on_dc_closed
        self.on_dc_text = on_dc_text
        self.on_dc_binary = on_dc_binary


class RtcPeerAdapter(Protocol):
    def create_offer(self) -> None: ...
    def create_answer(self, remote_sdp: str) -> None: ...
    def set_remote_answer(self, remote_sdp: str) -> None: ...
    def add_ice_candidate(self, candidate: Optional[IceCandidatePayload]) -> None: ...
    def send_text(self, text: str) -> None: ...
    def send_binary(self, data: bytes) -> None: ...
    def close(self) -> None: ...


RtcFactory = Callable[[str, str, bool, bool, RtcCallbacks], RtcPeerAdapter]


@dataclass
class RoomEvent:
    type: str
    peer_id: Optional[str] = None
    identity: Optional[Fingerprint] = None
    public_keys: Optional[PeerPublicKeys] = None
    delegation: Optional[PeerDelegationInfo] = None
    transport: Optional[str] = None
    status: Optional[RoomConnectionStatus] = None
    code: Optional[str] = None
    message: Optional[str] = None
    endpoint_index: Optional[int] = None
    root: Optional[Fingerprint] = None
    tombstone: Optional[dict[str, Any]] = None
    payload: Any = None
    data: Optional[bytes] = None
    id: Optional[str] = None
    reason: Optional[str] = None
    allow_direct: Optional[bool] = None
    epoch: Optional[str] = None
    gen: Optional[int] = None
    purge_prior: Optional[bool] = None
    count: Optional[int] = None

    def __repr__(self) -> str:
        if self.type == "message":
            return f"RoomEvent(type='message', peer_id={self.peer_id!r}, payload=<redacted>)"
        if self.type == "binary":
            return f"RoomEvent(type='binary', peer_id={self.peer_id!r}, data=<redacted>)"
        if self.type == "peer_verified":
            return f"RoomEvent(type='peer_verified', peer_id={self.peer_id!r}, identity=<redacted>)"
        if self.type == "identity_revoked":
            return "RoomEvent(type='identity_revoked', root=<redacted>, tombstone=<redacted>)"
        return (
            f"RoomEvent(type={self.type!r}, peer_id={self.peer_id!r}, "
            f"allow_direct={self.allow_direct!r}, count={self.count!r})"
        )

    __str__ = __repr__


@dataclass(frozen=True)
class CoverTrafficConfig:
    enabled: Optional[bool] = None
    schedule: Optional[str] = None
    interval_ms: Optional[int] = None
    jitter_ms: Optional[int] = None
    min_pad_bytes: Optional[int] = None
    max_pad_bytes: Optional[int] = None
    max_bytes_per_sec: Optional[int] = None
    suppress_when_active: Optional[bool] = None
    shape_real_traffic: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.enabled is not None:
            out["enabled"] = self.enabled
        if self.schedule is not None:
            out["schedule"] = self.schedule
        if self.interval_ms is not None:
            out["interval_ms"] = self.interval_ms
        if self.jitter_ms is not None:
            out["jitter_ms"] = self.jitter_ms
        if self.min_pad_bytes is not None:
            out["min_pad_bytes"] = self.min_pad_bytes
        if self.max_pad_bytes is not None:
            out["max_pad_bytes"] = self.max_pad_bytes
        if self.max_bytes_per_sec is not None:
            out["max_bytes_per_sec"] = self.max_bytes_per_sec
        if self.suppress_when_active is not None:
            out["suppress_when_active"] = self.suppress_when_active
        if self.shape_real_traffic is not None:
            out["shape_real_traffic"] = self.shape_real_traffic
        return out


@dataclass
class RoomOptions:
    config: NamespaceConfig
    secret: RoomSecret
    ws_url: str = ""
    endpoints: Sequence[RoomEndpoint] = ()
    peer_id: Optional[str] = None
    identity: Optional[HybridIdentity] = None
    ip_privacy: str = "trusted_direct"
    has_turn_servers: bool = False
    limits_json: Optional[str] = None
    cover_traffic: Optional[CoverTrafficConfig] = None
    host_header: Optional[str] = None
    origin_header: Optional[str] = None
    proxy: Optional[ProxyConfig] = None
    allow_proxy_with_rtc: bool = False
    revocations: Optional[RevocationStore] = None
    pinned_roots: Sequence[str] = ()
    rtc_factory: Optional[RtcFactory] = None
    allows_direct: Callable[[str, Optional[Fingerprint]], bool] = field(
        default=lambda _p, _id: False
    )
    auto_reconnect: bool = True
    max_reconnect_delay_s: float = 30.0
    ping_timeout_s: float = 12.0
    wake_probe_timeout_s: float = 3.5

    def resolve_endpoints(self) -> list[RoomEndpoint]:
        if self.endpoints:
            multi = len(self.endpoints) > 1
            resolved = [
                RoomEndpoint(
                    ws_url=ep.ws_url,
                    host_header=ep.host_header if multi else (ep.host_header if ep.host_header is not None else self.host_header),
                    origin_header=ep.origin_header if ep.origin_header is not None else self.origin_header,
                    proxy=ep.proxy if ep.proxy is not None else self.proxy,
                )
                for ep in self.endpoints
            ]
        elif self.ws_url:
            resolved = [
                RoomEndpoint(
                    ws_url=self.ws_url,
                    host_header=self.host_header,
                    origin_header=self.origin_header,
                    proxy=self.proxy,
                )
            ]
        else:
            raise Ap2pError("at least one room endpoint is required")
        any_proxy = any(ep.proxy is not None for ep in resolved)
        for ep in resolved:
            if not ep.ws_url or not ep.ws_url.strip():
                raise Ap2pError("room endpoint ws_url must not be empty")
            if _is_onion_url(ep.ws_url) and ep.proxy is None:
                raise Ap2pError(".onion room endpoint requires a proxy")
            if any_proxy and ep.proxy is None:
                raise Ap2pError("cannot mix proxied and direct room endpoints")
        return resolved


class _BoundedEventQueue:
    """Single FIFO queue preserving arrival order across state and data events."""

    def __init__(self, max_data: int = MAX_DATA_EVENTS, max_state: int = MAX_STATE_EVENTS) -> None:
        self._max_data = max_data
        self._max_state = max_state
        self._queue: deque[RoomEvent] = deque()
        self._data_count = 0
        self._state_count = 0
        self._dropped = 0
        self._finished = False
        self._waiter = asyncio.Event()

    @staticmethod
    def _is_data(ev: RoomEvent) -> bool:
        return ev.type in ("message", "binary", "assembly_dropped", "identity_revoked")

    def _pop_front(self) -> Optional[RoomEvent]:
        if not self._queue:
            return None
        ev = self._queue.popleft()
        if self._is_data(ev):
            self._data_count -= 1
        elif ev.type != "events_dropped":
            self._state_count -= 1
        return ev

    def put_nowait(self, ev: Optional[RoomEvent]) -> None:
        if ev is None:
            self._finished = True
            self._waiter.set()
            return
        if self._finished:
            return
        if self._is_data(ev):
            if self._data_count >= self._max_data:
                self._dropped += 1
            else:
                if self._dropped > 0:
                    self._queue.append(RoomEvent(type="events_dropped", count=self._dropped))
                    self._dropped = 0
                self._queue.append(ev)
                self._data_count += 1
        else:
            if self._dropped > 0:
                self._queue.append(RoomEvent(type="events_dropped", count=self._dropped))
                self._dropped = 0
            head_evicted = 0
            while (
                self._state_count >= self._max_state
                or len(self._queue) >= self._max_data + self._max_state
            ) and self._queue:
                old = self._pop_front()
                if old is not None:
                    head_evicted += old.count or 1 if old.type == "events_dropped" else 1
            if head_evicted > 0:
                if self._queue and self._queue[0].type == "events_dropped":
                    self._queue[0] = RoomEvent(type="events_dropped", count=(self._queue[0].count or 0) + head_evicted)
                else:
                    self._queue.appendleft(RoomEvent(type="events_dropped", count=head_evicted))
            self._queue.append(ev)
            self._state_count += 1
        self._waiter.set()

    async def get(self) -> Optional[RoomEvent]:
        while True:
            ev = self._pop_front()
            if ev is not None:
                return ev
            if self._dropped > 0:
                c = self._dropped
                self._dropped = 0
                return RoomEvent(type="events_dropped", count=c)
            if self._finished:
                return None
            self._waiter.clear()
            await self._waiter.wait()


class Room:
    def __init__(
        self,
        engine: Any,
        options: RoomOptions,
        total_endpoints: int,
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        self._engine = engine
        self._cfg = options.config
        self._revocations = options.revocations
        self._last_rev_gen = 0
        self._cached_revocations_json: Optional[str] = None
        self._open_sockets: dict[int, AsyncWebSocket] = {}
        self._socket_opened_at: dict[int, float] = {}
        self._ping_deadlines: dict[int, float] = {}
        self._wake_probe_active: set[int] = set()
        self._probe_tasks: dict[int, asyncio.Task[None]] = {}
        self._connecting_eps: set[int] = set()
        self._connect_gens: dict[int, int] = {}
        self._next_connect_gen = 1
        self._connecting_tasks: dict[int, asyncio.Task[None]] = {}
        self._peer_pc_gens: dict[str, int] = {}
        self._reconnect_tasks: dict[int, asyncio.Task[None]] = {}
        self._reconnect_attempts: dict[int, int] = {}
        self._fatal_eps: set[int] = set()
        self._peer_transports: dict[str, str] = {}
        self._peer_fps: dict[str, Fingerprint] = {}
        self._peer_keys: dict[str, PeerPublicKeys] = {}
        self._resolved_endpoints: list[RoomEndpoint] = []
        self._auto_reconnect = options.auto_reconnect
        self._max_reconnect_delay_s = max(0.25, float(options.max_reconnect_delay_s))
        self._ping_timeout_s = max(0.2, float(options.ping_timeout_s))
        self._wake_probe_timeout_s = max(0.1, float(options.wake_probe_timeout_s))
        self._endpoint_rosters: dict[int, list[str]] = {}
        self._pending_initial = total_endpoints
        self._rtc_factory = options.rtc_factory
        self._allows_direct = options.allows_direct
        self._loop = loop
        self.room_id: str = _wrap(engine.room_id)
        self.peer_id: str = _wrap(engine.self_peer_id)
        self.pubsub_topic: str = _wrap(engine.pubsub_topic)
        self._tick_s: float = max(0.05, float(_wrap(engine.recommended_tick_ms)) / 1000.0)
        self._peers: dict[str, RtcPeerAdapter] = {}
        self._events = _BoundedEventQueue()
        self._rtc_queue: asyncio.Queue[Optional[dict[str, Any]]] = asyncio.Queue(maxsize=MAX_RTC_QUEUE)
        self._feed_lock = asyncio.Lock()
        self._closed = False
        self._ws_closed_emitted = False
        self._tasks: list[asyncio.Task[None]] = []
        self._dial_tasks: list[asyncio.Task[None]] = []

    @classmethod
    async def connect(cls, options: RoomOptions) -> Room:
        resolved = options.resolve_endpoints()
        if any(ep.proxy is not None for ep in resolved) and options.ip_privacy != "ws_only" and not options.allow_proxy_with_rtc:
            raise Ap2pError("proxy requires ip_privacy='ws_only' unless allow_proxy_with_rtc=True")
        pid = options.peer_id or ffi.ffi_generate_peer_id()
        now_ms = int(time.time() * 1000)
        limits_json = options.limits_json
        if options.cover_traffic is not None:
            try:
                parsed = json.loads(limits_json) if limits_json else {}
            except Exception as exc:
                raise Ap2pError(f"invalid limits_json: {exc}") from exc
            if not isinstance(parsed, dict):
                raise Ap2pError("limits_json must be a JSON object")
            merged: dict[str, Any] = parsed
            existing = merged.get("cover_traffic")
            ct_map = dict(existing) if isinstance(existing, dict) else {}
            ct_map.update(options.cover_traffic.to_dict())
            if "enabled" not in ct_map:
                ct_map["enabled"] = True
            merged["cover_traffic"] = ct_map
            limits_json = json.dumps(merged)
        engine = _wrap(
            ffi.FfiRoomEngine,
            options.config.raw,
            options.secret.raw,
            pid,
            options.identity.raw if options.identity is not None else None,
            options.ip_privacy,
            options.has_turn_servers,
            limits_json,
            now_ms,
        )
        loop = asyncio.get_running_loop()
        init_rev_gen = 0
        if options.revocations is not None:
            for root_hex in options.pinned_roots:
                options.revocations.pin_root(root_hex)
            if options.identity is not None:
                try:
                    options.revocations.observe_root(options.identity.effective_fingerprint().hex)
                except Exception:
                    pass
                local_del = options.identity.delegation()
                if local_del is not None and options.revocations.is_cert_revoked(options.config, local_del):
                    engine.dispose()
                    raise Ap2pError("local delegated identity is revoked")
            try:
                _wrap(engine.import_revocations_store_json, now_ms, options.revocations.raw)
                if options.identity is not None:
                    try:
                        _wrap(engine.export_revocations_into, options.revocations.raw)
                    except Exception:
                        pass
                init_rev_gen = options.revocations.generation()
            except Exception as exc:
                engine.dispose()
                raise exc
        for root_hex in options.pinned_roots:
            try:
                _wrap(engine.pin_root, root_hex)
            except Exception as exc:
                engine.dispose()
                raise exc
        room = cls(engine, options, len(resolved), loop)
        room._resolved_endpoints = resolved
        room._last_rev_gen = init_rev_gen
        room._events.put_nowait(RoomEvent(type="connection_status", status=RoomConnectionStatus(state="connecting")))
        done_ev = asyncio.Event()
        settled = 0
        last_err: Optional[BaseException] = None
        settle_handle: Optional[asyncio.TimerHandle] = None

        async def _dial_one(idx: int, ep: RoomEndpoint) -> None:
            nonlocal settled, last_err, settle_handle
            room._connecting_eps.add(idx)
            gen = room._alloc_connect_gen(idx)
            cur_task = asyncio.current_task()
            if cur_task is not None:
                room._connecting_tasks[idx] = cur_task
            ws: AsyncWebSocket | None = None
            try:
                ws = await AsyncWebSocket.connect(
                    ep.ws_url,
                    host_header=ep.host_header,
                    origin_header=ep.origin_header,
                    proxy=ep.proxy,
                )
                if room._closed or idx in room._fatal_eps or room._connect_gens.get(idx) != gen or idx in room._open_sockets:
                    try:
                        await ws.close()
                    except Exception:
                        pass
                    if done_ev.is_set():
                        room._pending_initial = max(0, room._pending_initial - 1)
                        if room._connect_gens.get(idx) == gen:
                            room._connecting_eps.discard(idx)
                            room._connecting_tasks.pop(idx, None)
                    return
                await ws.send_text(json.dumps({"t": "join", "room": room.room_id, "peer": pid}))
                if room._closed or idx in room._fatal_eps or room._connect_gens.get(idx) != gen or idx in room._open_sockets:
                    try:
                        await ws.close()
                    except Exception:
                        pass
                    if done_ev.is_set():
                        room._pending_initial = max(0, room._pending_initial - 1)
                        if room._connect_gens.get(idx) == gen:
                            room._connecting_eps.discard(idx)
                            room._connecting_tasks.pop(idx, None)
                    return
                room._open_sockets[idx] = ws
                room._socket_opened_at[idx] = time.monotonic()
                room._tasks.append(asyncio.create_task(room._read_loop(idx, ws)))
            except BaseException as exc:
                if ws is not None and room._open_sockets.get(idx) is not ws:
                    try:
                        await ws.close()
                    except Exception:
                        pass
                if done_ev.is_set():
                    room._pending_initial = max(0, room._pending_initial - 1)
                if room._connect_gens.get(idx) != gen:
                    return
                last_err = exc
                if done_ev.is_set():
                    room._connecting_eps.discard(idx)
                    room._connecting_tasks.pop(idx, None)
                    if not room._closed and room._auto_reconnect and idx not in room._fatal_eps:
                        room._schedule_reconnect(idx)
                    elif not room._closed and not room._open_sockets and room._pending_initial == 0 and not room._reconnect_tasks:
                        room._emit_ws_closed_once()
                    return
            else:
                if done_ev.is_set():
                    room._pending_initial = max(0, room._pending_initial - 1)
                    if room._connect_gens.get(idx) == gen:
                        room._connecting_eps.discard(idx)
                        room._connecting_tasks.pop(idx, None)
                    return
            finally:
                if room._connect_gens.get(idx) == gen:
                    room._connecting_eps.discard(idx)
                    room._connecting_tasks.pop(idx, None)

            room._pending_initial = max(0, room._pending_initial - 1)
            settled += 1
            if settled == len(resolved):
                if settle_handle is not None:
                    settle_handle.cancel()
                    settle_handle = None
                done_ev.set()
            elif len(resolved) > 1 and room._open_sockets and settle_handle is None:
                settle_handle = loop.call_later(MULTI_CONNECT_SETTLE_S, done_ev.set)

        dial_tasks = [asyncio.create_task(_dial_one(idx, ep)) for idx, ep in enumerate(resolved)]
        room._dial_tasks = dial_tasks
        try:
            await done_ev.wait()
            if not room._open_sockets:
                raise last_err if last_err is not None else Ap2pError("all room endpoints failed")
        except BaseException:
            if settle_handle is not None:
                settle_handle.cancel()
            for t in dial_tasks:
                t.cancel()
            await room.close()
            raise

        room._emit_joined_status()
        if room._auto_reconnect:
            for idx in range(len(resolved)):
                if idx not in room._open_sockets and idx not in room._connecting_eps and idx not in room._fatal_eps:
                    room._schedule_reconnect(idx)
        room._tasks.append(asyncio.create_task(room._rtc_loop()))
        room._tasks.append(asyncio.create_task(room._tick_loop()))
        return room

    def __aiter__(self) -> Room:
        return self

    async def __anext__(self) -> RoomEvent:
        ev = await self._events.get()
        if ev is None:
            raise StopAsyncIteration
        return ev

    async def next_event(self) -> Optional[RoomEvent]:
        return await self._events.get()

    def _emit_ws_closed_once(self, reason: str = "ws_closed") -> None:
        if not self._closed and not self._ws_closed_emitted:
            self._ws_closed_emitted = True
            self._events.put_nowait(RoomEvent(type="connection_status", status=RoomConnectionStatus(state="closed", reason=reason)))
            self._events.put_nowait(RoomEvent(type="ws_closed"))

    def _emit_joined_status(self) -> None:
        if self._closed:
            return
        self._ws_closed_emitted = False
        self._events.put_nowait(
            RoomEvent(
                type="connection_status",
                status=RoomConnectionStatus(
                    state="joined",
                    active_endpoints=len(self._open_sockets),
                    total_endpoints=len(self._resolved_endpoints),
                ),
            )
        )

    def _refresh_peer_transport(self, remote: str) -> None:
        if self._closed:
            return
        t = _wrap(self._engine.peer_transport, remote)
        if t is None:
            self._peer_transports.pop(remote, None)
            return
        if self._peer_transports.get(remote) != t:
            self._peer_transports[remote] = t
            self._events.put_nowait(
                RoomEvent(type="peer_transport_changed", peer_id=remote, transport=t)
            )

    def _schedule_reconnect(self, idx: int) -> None:
        if (
            self._closed
            or not self._auto_reconnect
            or idx in self._fatal_eps
            or idx in self._open_sockets
            or idx in self._connecting_eps
            or idx in self._reconnect_tasks
            or idx < 0
            or idx >= len(self._resolved_endpoints)
        ):
            return
        import random
        attempt = self._reconnect_attempts.get(idx, 0) + 1
        self._reconnect_attempts[idx] = attempt
        if not self._open_sockets:
            self._events.put_nowait(
                RoomEvent(type="connection_status", status=RoomConnectionStatus(state="reconnecting", attempt=attempt))
            )
        base = min(self._max_reconnect_delay_s, 0.5 * (2.0 ** max(0, attempt - 1)))
        delay = max(0.1, base * (0.75 + 0.5 * random.random()))

        async def _run() -> None:
            try:
                await asyncio.sleep(delay)
            except asyncio.CancelledError:
                return
            self._reconnect_tasks.pop(idx, None)
            await self._attempt_reconnect(idx)

        self._reconnect_tasks[idx] = asyncio.create_task(_run())

    def _alloc_connect_gen(self, idx: int) -> int:
        gen = self._next_connect_gen
        self._next_connect_gen += 1
        self._connect_gens[idx] = gen
        return gen

    async def _attempt_reconnect(self, idx: int) -> None:
        if self._closed or idx in self._fatal_eps or idx in self._open_sockets or idx in self._connecting_eps:
            return
        ep = self._resolved_endpoints[idx]
        self._connecting_eps.add(idx)
        gen = self._alloc_connect_gen(idx)
        cur_task = asyncio.current_task()
        if cur_task is not None:
            self._connecting_tasks[idx] = cur_task
        created: Optional[AsyncWebSocket] = None
        try:
            ws = await AsyncWebSocket.connect(
                ep.ws_url,
                host_header=ep.host_header,
                origin_header=ep.origin_header,
                proxy=ep.proxy,
            )
            created = ws
            if self._closed or idx in self._fatal_eps or self._connect_gens.get(idx) != gen or idx in self._open_sockets:
                if self._connect_gens.get(idx) == gen:
                    self._connecting_eps.discard(idx)
                    self._connecting_tasks.pop(idx, None)
                await ws.close()
                return
            self._open_sockets[idx] = ws
            self._socket_opened_at[idx] = time.monotonic()
            await ws.send_text(json.dumps({"t": "join", "room": self.room_id, "peer": self.peer_id}))
            if self._closed or idx in self._fatal_eps or self._connect_gens.get(idx) != gen or self._open_sockets.get(idx) is not ws:
                if self._open_sockets.get(idx) is ws:
                    self._open_sockets.pop(idx, None)
                    self._socket_opened_at.pop(idx, None)
                if self._connect_gens.get(idx) == gen:
                    self._connecting_eps.discard(idx)
                    self._connecting_tasks.pop(idx, None)
                await ws.close()
                return
            self._connecting_eps.discard(idx)
            self._connecting_tasks.pop(idx, None)
            self._emit_joined_status()
            self._tasks.append(asyncio.create_task(self._read_loop(idx, ws)))
        except (Exception, asyncio.CancelledError):
            if created is not None:
                if self._open_sockets.get(idx) is created:
                    self._open_sockets.pop(idx, None)
                    self._socket_opened_at.pop(idx, None)
                try:
                    await created.close()
                except Exception:
                    pass
            if self._connect_gens.get(idx) != gen:
                return
            self._connecting_eps.discard(idx)
            self._connecting_tasks.pop(idx, None)
            if not self._closed and self._auto_reconnect and idx not in self._fatal_eps and idx not in self._open_sockets:
                self._schedule_reconnect(idx)
            elif not self._closed and not self._open_sockets and self._pending_initial == 0 and not self._reconnect_tasks and not self._connecting_eps:
                self._emit_ws_closed_once("ws_closed" if not self._fatal_eps else "relay_rejected")

    def _clear_ping_state(self, idx: int) -> None:
        self._ping_deadlines.pop(idx, None)
        self._wake_probe_active.discard(idx)
        pt = self._probe_tasks.pop(idx, None)
        if pt is not None and pt is not asyncio.current_task():
            pt.cancel()

    def _arm_ping_deadline(self, idx: int, ws: AsyncWebSocket, *, is_wake_probe: bool) -> None:
        now = time.monotonic()
        timeout_s = self._wake_probe_timeout_s if is_wake_probe else self._ping_timeout_s
        new_deadline = now + timeout_s
        if is_wake_probe:
            self._wake_probe_active.add(idx)
        existing = self._ping_deadlines.get(idx)
        if existing is not None and existing <= new_deadline:
            return
        self._ping_deadlines[idx] = new_deadline
        old = self._probe_tasks.pop(idx, None)
        if old is not None and old is not asyncio.current_task():
            old.cancel()

        async def _watchdog() -> None:
            try:
                await asyncio.sleep(timeout_s)
            except asyncio.CancelledError:
                return
            if self._probe_tasks.get(idx) is not asyncio.current_task():
                return
            self._probe_tasks.pop(idx, None)
            await self._handle_ping_timeout(idx, ws)

        self._probe_tasks[idx] = asyncio.create_task(_watchdog())

    async def _handle_ping_timeout(self, idx: int, ws: AsyncWebSocket) -> None:
        if self._closed or self._open_sockets.get(idx) is not ws or idx not in self._ping_deadlines:
            return
        was_wake = idx in self._wake_probe_active
        self._clear_ping_state(idx)
        await self._handle_endpoint_closed(idx, ws, abort=True, immediate_reconnect=was_wake)

    async def wake(self) -> None:
        if self._closed:
            return
        was_fatal = list(self._fatal_eps)
        self._fatal_eps.clear()
        had_fatal_roster = False
        for idx in was_fatal:
            self._clear_ping_state(idx)
            old_ws = self._open_sockets.pop(idx, None)
            self._socket_opened_at.pop(idx, None)
            if self._endpoint_rosters.pop(idx, None) is not None:
                had_fatal_roster = True
            if old_ws is not None:
                old_ws.abort()
        if had_fatal_roster:
            await self._sync_roster()
        now = time.monotonic()
        dead: list[tuple[int, AsyncWebSocket]] = []
        for idx, ws in list(self._open_sockets.items()):
            opened = self._socket_opened_at.get(idx)
            if opened is not None and now - opened >= 10.0:
                self._reconnect_attempts[idx] = 0
            try:
                await ws.send_text('{"t":"ping"}')
                self._arm_ping_deadline(idx, ws, is_wake_probe=True)
            except Exception:
                dead.append((idx, ws))
        for idx, ws in dead:
            await self._handle_endpoint_closed(idx, ws, abort=True, immediate_reconnect=True)
        for idx in range(len(self._resolved_endpoints)):
            if idx not in self._open_sockets:
                t = self._reconnect_tasks.pop(idx, None)
                if t is not None:
                    t.cancel()
                ct = self._connecting_tasks.pop(idx, None)
                self._alloc_connect_gen(idx)
                self._connecting_eps.discard(idx)
                if ct is not None:
                    ct.cancel()
                self._reconnect_attempts[idx] = 0
                task = asyncio.create_task(self._attempt_reconnect(idx))
                self._tasks.append(task)
        await asyncio.sleep(0)

    def _union_roster(self) -> list[str]:
        keys = sorted(self._endpoint_rosters.keys())
        max_len = max((len(self._endpoint_rosters[k]) for k in keys), default=0)
        seen: set[str] = {self.peer_id}
        out: list[str] = []
        for pos in range(max_len):
            for k in keys:
                lst = self._endpoint_rosters[k]
                if pos >= len(lst):
                    continue
                p = lst[pos]
                if p not in seen and _is_valid_peer_id(p):
                    seen.add(p)
                    out.append(p)
                    if len(out) >= MAX_ROSTER_PEERS:
                        return out
        return out

    async def _sync_roster(self) -> None:
        deferred: list[Callable[[], None]] = []
        dead: list[tuple[int, AsyncWebSocket]] = []
        async with self._feed_lock:
            if self._closed:
                return
            await self._feed_locked(
                {"type": "roster_update", "peers": self._union_roster()},
                deferred,
                dead,
            )
        for idx, ws in dead:
            await self._handle_endpoint_closed(idx, ws)
        for fn in deferred:
            try:
                fn()
            except Exception:
                pass

    async def _handle_endpoint_closed(
        self,
        idx: int,
        ws_ref: Optional[AsyncWebSocket] = None,
        *,
        abort: bool = False,
        immediate_reconnect: bool = False,
    ) -> None:
        if self._closed:
            return
        if ws_ref is not None and self._open_sockets.get(idx) is not ws_ref:
            return
        self._clear_ping_state(idx)
        ws = self._open_sockets.pop(idx, None)
        self._socket_opened_at.pop(idx, None)
        if ws is not None:
            if abort:
                ws.abort()
            else:
                try:
                    await ws.close()
                except Exception:
                    pass
        if self._endpoint_rosters.pop(idx, None) is not None:
            await self._sync_roster()
        if immediate_reconnect and idx not in self._fatal_eps and 0 <= idx < len(self._resolved_endpoints):
            t = self._reconnect_tasks.pop(idx, None)
            if t is not None:
                t.cancel()
            ct = self._connecting_tasks.pop(idx, None)
            self._alloc_connect_gen(idx)
            self._connecting_eps.discard(idx)
            if ct is not None:
                ct.cancel()
            self._reconnect_attempts[idx] = 0
            if not self._open_sockets:
                self._events.put_nowait(
                    RoomEvent(type="connection_status", status=RoomConnectionStatus(state="reconnecting", attempt=1))
                )
            self._tasks.append(asyncio.create_task(self._attempt_reconnect(idx)))
        elif self._auto_reconnect and idx not in self._fatal_eps:
            self._schedule_reconnect(idx)
        elif not self._open_sockets and self._pending_initial == 0 and not self._reconnect_tasks and not self._connecting_eps:
            self._emit_ws_closed_once("ws_closed" if not self._fatal_eps else "relay_rejected")

    async def _read_loop(self, idx: int, ws: AsyncWebSocket) -> None:
        try:
            while not self._closed:
                text = await ws.recv_text()
                if text is None:
                    break
                await self._handle_ws_text(idx, text, ws)
        except Exception:
            pass
        finally:
            await self._handle_endpoint_closed(idx, ws)

    async def _tick_loop(self) -> None:
        last_ping = time.monotonic()
        try:
            while not self._closed:
                await asyncio.sleep(self._tick_s)
                if self._closed:
                    break
                if self._revocations is not None:
                    try:
                        gen = self._revocations.generation()
                        if gen != self._last_rev_gen:
                            deferred: list[Callable[[], None]] = []
                            dead: list[tuple[int, AsyncWebSocket]] = []
                            async with self._feed_lock:
                                if not self._closed:
                                    raw = _wrap(
                                        self._engine.sync_from_revocations_json,
                                        int(time.time() * 1000),
                                        self._revocations.raw,
                                    )
                                    self._last_rev_gen = gen
                                    await self._dispatch_cmds_locked(json.loads(raw), deferred, dead)
                            for idx, ws in dead:
                                await self._handle_endpoint_closed(idx, ws)
                            for fn in deferred:
                                try:
                                    fn()
                                except Exception:
                                    pass
                    except Exception:
                        pass
                await self._feed({"type": "timer_tick"})
                now = time.monotonic()
                ping_interval = min(PING_INTERVAL_S, self._ping_timeout_s * 2.0)
                if now - last_ping >= ping_interval:
                    last_ping = now
                    dead_pings: list[tuple[int, AsyncWebSocket]] = []
                    for idx, ws in list(self._open_sockets.items()):
                        opened = self._socket_opened_at.get(idx)
                        if opened is not None and now - opened >= 10.0:
                            self._reconnect_attempts[idx] = 0
                        try:
                            await ws.send_text('{"t":"ping"}')
                            self._arm_ping_deadline(idx, ws, is_wake_probe=False)
                        except Exception:
                            dead_pings.append((idx, ws))
                    for idx, ws in dead_pings:
                        await self._handle_endpoint_closed(idx, ws, abort=True)
        except asyncio.CancelledError:
            pass

    async def _handle_ws_text(self, idx: int, raw: str, ws_ref: Optional[AsyncWebSocket] = None) -> None:
        if self._closed:
            return
        if ws_ref is not None and self._open_sockets.get(idx) is not ws_ref:
            return
        try:
            msg = json.loads(raw)
        except Exception:
            return
        if not isinstance(msg, dict):
            return
        t = msg.get("t") or msg.get("type")
        is_rate_limited_err = t == "error" and msg.get("code") in ("rate-limited", "app-rate-limited")
        if idx not in self._wake_probe_active or t == "pong" or is_rate_limited_err:
            self._clear_ping_state(idx)
        if t == "pong":
            self._reconnect_attempts[idx] = 0
            return
        if t == "error":
            code = str(msg.get("code") or "unknown")
            emsg = msg.get("message") if isinstance(msg.get("message"), str) else None
            if code in _FATAL_RELAY_ERROR_CODES:
                self._fatal_eps.add(idx)
                rt = self._reconnect_tasks.pop(idx, None)
                if rt is not None:
                    rt.cancel()
            else:
                self._reconnect_attempts[idx] = max(1, self._reconnect_attempts.get(idx, 0) + 1)
            self._events.put_nowait(
                RoomEvent(type="relay_error", code=code, message=emsg, endpoint_index=idx)
            )
            return
        if t == "peers":
            self._reconnect_attempts[idx] = 0
            raw_peers = msg.get("peers")
            if isinstance(raw_peers, list):
                self._endpoint_rosters[idx] = [
                    p for p in raw_peers if _is_valid_peer_id(p) and p != self.peer_id
                ][:MAX_ROSTER_PEERS]
                await self._sync_roster()
        elif t == "peer-joined":
            p = msg.get("peer")
            if _is_valid_peer_id(p) and p != self.peer_id:
                cur = self._endpoint_rosters.setdefault(idx, [])
                if p not in cur and len(cur) < MAX_ROSTER_PEERS:
                    cur.append(p)
                await self._sync_roster()
        elif t == "peer-left":
            p = msg.get("peer")
            if isinstance(p, str):
                cur = self._endpoint_rosters.get(idx, [])
                self._endpoint_rosters[idx] = [x for x in cur if x != p]
                await self._sync_roster()
        elif t == "signal":
            frm = msg.get("from")
            if isinstance(frm, str) and "payload" in msg:
                pl = msg["payload"]
                pl_str = pl if isinstance(pl, str) else json.dumps(pl)
                await self._feed({"type": "ws_signal", "from": frm, "payload": pl_str})

    async def _rtc_loop(self) -> None:
        try:
            while not self._closed:
                item = await self._rtc_queue.get()
                if item is None or self._closed:
                    break
                await self._feed(item)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    def _enqueue_rtc(self, payload: dict[str, Any]) -> None:
        if self._closed:
            return
        try:
            self._rtc_queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    def _schedule_feed(self, payload: dict[str, Any]) -> None:
        if not self._closed:
            self._loop.call_soon_threadsafe(self._enqueue_rtc, payload)

    async def _feed(self, payload: dict[str, Any]) -> None:
        deferred: list[Callable[[], None]] = []
        dead: list[tuple[int, AsyncWebSocket]] = []
        async with self._feed_lock:
            await self._feed_locked(payload, deferred, dead)
        for idx, ws in dead:
            await self._handle_endpoint_closed(idx, ws)
        for fn in deferred:
            try:
                fn()
            except Exception:
                pass

    async def _feed_locked(
        self,
        payload: dict[str, Any],
        deferred: list[Callable[[], None]],
        dead: list[tuple[int, AsyncWebSocket]],
    ) -> None:
        if self._closed:
            return
        if "pc_gen" in payload:
            gen = payload.pop("pc_gen", None)
            pid = payload.get("peer_id") or payload.get("from")
            if isinstance(gen, int) and isinstance(pid, str) and self._peer_pc_gens.get(pid) != gen:
                return
        now_ms = int(time.time() * 1000)
        cmds = json.loads(_wrap(self._engine.handle_input_json, now_ms, json.dumps(payload)))
        await self._dispatch_cmds_locked(cmds, deferred, dead)
        if payload.get("type") in ("dc_open", "dc_closed") and isinstance(payload.get("peer_id"), str):
            self._refresh_peer_transport(payload["peer_id"])

    async def _dispatch_cmds_locked(
        self,
        cmds: list[dict[str, Any]],
        deferred: list[Callable[[], None]],
        dead: list[tuple[int, AsyncWebSocket]],
    ) -> None:
        trust_updates: list[tuple[str, bool]] = []
        for cmd in cmds:
            ct = cmd.get("type")
            if ct == "send_ws_signal":
                to = cmd["to"]
                pv = cmd["payload"]
                try:
                    pv = json.loads(pv)
                except Exception:
                    pass
                frame_str = json.dumps({"t": "signal", "to": to, "payload": pv})
                for idx, ws in list(self._open_sockets.items()):
                    try:
                        await ws.send_text(frame_str)
                    except Exception:
                        dead.append((idx, ws))
            elif ct == "send_dc_text":
                a = self._peers.get(cmd["to"])
                if a is not None:
                    txt = cmd["text"]
                    deferred.append(lambda a=a, txt=txt: a.send_text(txt))
            elif ct == "send_dc_binary":
                a = self._peers.get(cmd["to"])
                if a is not None:
                    data = base64.b64decode(cmd["data_b64"])
                    deferred.append(lambda a=a, data=data: a.send_binary(data))
            elif ct == "create_peer_connection" and self._rtc_factory is not None:
                remote = cmd["peer_id"]
                old = self._peers.pop(remote, None)
                if old is not None:
                    deferred.append(lambda a=old: a.close())
                pc_gen = self._peer_pc_gens.get(remote, 0) + 1
                self._peer_pc_gens[remote] = pc_gen
                cbs = RtcCallbacks(
                    on_local_offer=lambda sdp, r=remote, g=pc_gen: self._schedule_feed(
                        {"type": "local_offer", "peer_id": r, "sdp": sdp, "pc_gen": g}
                    ),
                    on_local_answer=lambda sdp, r=remote, g=pc_gen: self._schedule_feed(
                        {"type": "local_answer", "peer_id": r, "sdp": sdp, "pc_gen": g}
                    ),
                    on_local_ice_candidate=lambda c, r=remote, g=pc_gen: self._schedule_feed(
                        {
                            "type": "local_ice_candidate",
                            "peer_id": r,
                            "candidate": c.candidate if c else None,
                            "sdp_mid": c.sdp_mid if c else None,
                            "sdp_mline_index": c.sdp_mline_index if c else None,
                            "pc_gen": g,
                        }
                    ),
                    on_dc_open=lambda r=remote, g=pc_gen: self._schedule_feed(
                        {"type": "dc_open", "peer_id": r, "pc_gen": g}
                    ),
                    on_dc_closed=lambda r=remote, g=pc_gen: self._schedule_feed(
                        {"type": "dc_closed", "peer_id": r, "pc_gen": g}
                    ),
                    on_dc_text=lambda t, r=remote, g=pc_gen: self._schedule_feed(
                        {"type": "dc_text", "from": r, "text": t, "pc_gen": g}
                    ),
                    on_dc_binary=lambda d, r=remote, g=pc_gen: self._schedule_feed(
                        {
                            "type": "dc_binary",
                            "from": r,
                            "data_b64": base64.b64encode(d).decode("ascii"),
                            "pc_gen": g,
                        }
                    ),
                )
                self._peers[remote] = self._rtc_factory(
                    remote,
                    cmd["channel_label"],
                    bool(cmd["relay_only"]),
                    bool(cmd["ice_restart"]),
                    cbs,
                )
            elif ct == "create_offer":
                a = self._peers.get(cmd["peer_id"])
                if a is not None:
                    deferred.append(lambda a=a: a.create_offer())
            elif ct == "create_answer":
                a = self._peers.get(cmd["peer_id"])
                if a is not None:
                    sdp = cmd["remote_sdp"]
                    deferred.append(lambda a=a, sdp=sdp: a.create_answer(sdp))
            elif ct == "set_remote_answer":
                a = self._peers.get(cmd["peer_id"])
                if a is not None:
                    sdp = cmd["remote_sdp"]
                    deferred.append(lambda a=a, sdp=sdp: a.set_remote_answer(sdp))
            elif ct == "add_ice_candidate":
                a = self._peers.get(cmd["peer_id"])
                if a is not None:
                    cand = cmd.get("candidate")
                    payload_c = (
                        IceCandidatePayload(
                            candidate=cand,
                            sdp_mid=cmd.get("sdp_mid"),
                            sdp_mline_index=cmd.get("sdp_mline_index"),
                        )
                        if cand is not None
                        else None
                    )
                    deferred.append(lambda a=a, p=payload_c: a.add_ice_candidate(p))
            elif ct == "close_peer_connection":
                remote = cmd["peer_id"]
                self._peer_pc_gens[remote] = self._peer_pc_gens.get(remote, 0) + 1
                a = self._peers.pop(remote, None)
                if a is not None:
                    deferred.append(lambda a=a: a.close())
                self._refresh_peer_transport(remote)
            elif ct == "emit_peer_verified":
                id_obj = cmd.get("identity")
                fp = Fingerprint(hex=id_obj["hex"], emoji=id_obj["emoji"]) if id_obj else None
                del_obj = cmd.get("delegation")
                del_info = PeerDelegationInfo.from_dict(del_obj) if isinstance(del_obj, dict) else None
                if self._revocations is not None and fp is not None:
                    try:
                        _wrap(self._engine.export_revocations_into, self._revocations.raw)
                    except Exception:
                        pass
                remote = cmd["peer_id"]
                if fp is not None:
                    self._peer_fps[remote] = fp
                pk_raw = _wrap(self._engine.peer_public_keys_json, remote)
                pks = PeerPublicKeys.from_json(pk_raw) if pk_raw is not None else None
                if pks is not None:
                    self._peer_keys[remote] = pks
                self._events.put_nowait(
                    RoomEvent(type="peer_verified", peer_id=remote, identity=fp, public_keys=pks, delegation=del_info)
                )
                self._refresh_peer_transport(remote)
                trusted = False
                try:
                    trusted = self._allows_direct(remote, fp) is True
                except Exception:
                    pass
                trust_updates.append((remote, trusted))
            elif ct == "emit_identity_revoked":
                tomb = cmd.get("tombstone")
                root_obj = cmd.get("root")
                if self._revocations is not None:
                    try:
                        _wrap(self._engine.export_revocations_into, self._revocations.raw)
                    except Exception:
                        pass
                if isinstance(root_obj, dict) and isinstance(tomb, dict):
                    self._events.put_nowait(
                        RoomEvent(
                            type="identity_revoked",
                            root=Fingerprint(hex=root_obj["hex"], emoji=root_obj["emoji"]),
                            tombstone=tomb,
                        )
                    )
            elif ct == "emit_self_delegation_invalid":
                self._events.put_nowait(
                    RoomEvent(
                        type="self_delegation_invalid",
                        reason=str(cmd.get("reason", "invalid")),
                    )
                )
            elif ct == "emit_peer_left":
                pid_left = cmd["peer_id"]
                self._peer_pc_gens[pid_left] = self._peer_pc_gens.get(pid_left, 0) + 1
                self._peer_transports.pop(pid_left, None)
                self._peer_fps.pop(pid_left, None)
                self._peer_keys.pop(pid_left, None)
                self._events.put_nowait(
                    RoomEvent(type="peer_left", peer_id=pid_left)
                )
            elif ct == "emit_message":
                self._events.put_nowait(
                    RoomEvent(type="message", peer_id=cmd["from"], payload=cmd["payload"])
                )
            elif ct == "emit_binary":
                self._events.put_nowait(
                    RoomEvent(
                        type="binary",
                        peer_id=cmd["from"],
                        data=base64.b64decode(cmd["data_b64"]),
                    )
                )
            elif ct == "emit_assembly_dropped":
                self._events.put_nowait(
                    RoomEvent(
                        type="assembly_dropped",
                        peer_id=cmd["from"],
                        id=cmd["id"],
                        reason=cmd["reason"],
                    )
                )
            elif ct == "emit_direct_policy_changed":
                self._events.put_nowait(
                    RoomEvent(
                        type="direct_policy_changed",
                        peer_id=cmd["peer_id"],
                        allow_direct=bool(cmd["allow_direct"]),
                    )
                )
                self._refresh_peer_transport(cmd["peer_id"])
            elif ct == "emit_media_epoch_changed":
                self._events.put_nowait(
                    RoomEvent(
                        type="media_epoch_changed",
                        peer_id=cmd["peer_id"],
                        epoch=cmd.get("epoch"),
                        gen=int(cmd.get("gen", 0)),
                        purge_prior=bool(cmd.get("purge_prior", False)),
                    )
                )
            elif ct == "emit_media_signal":
                self._events.put_nowait(
                    RoomEvent(
                        type="media_signal",
                        peer_id=cmd["from"],
                        payload=cmd.get("payload"),
                    )
                )
        for target, trusted in trust_updates:
            await self._feed_locked(
                {"type": "set_peer_direct_trust", "peer_id": target, "trusted": trusted},
                deferred,
                dead,
            )

    def self_delegation_usable(self) -> bool:
        if self._closed:
            return False
        return bool(_wrap(self._engine.self_delegation_usable, int(time.time() * 1000)))

    async def send_json(self, payload: Any) -> None:
        if not self.self_delegation_usable():
            await self._feed({"type": "send_json", "payload": payload})
            raise Ap2pError("local delegated identity expired or revoked")
        await self._feed({"type": "send_json", "payload": payload})

    async def send_binary(self, data: bytes) -> None:
        if not self.self_delegation_usable():
            await self._feed(
                {"type": "send_binary", "data_b64": base64.b64encode(data).decode("ascii")}
            )
            raise Ap2pError("local delegated identity expired or revoked")
        await self._feed(
            {"type": "send_binary", "data_b64": base64.b64encode(data).decode("ascii")}
        )

    async def _flush_pending_commands_locked(
        self,
        deferred: list[Callable[[], None]],
        dead: list[tuple[int, AsyncWebSocket]],
    ) -> None:
        if self._closed:
            return
        try:
            raw = _wrap(self._engine.drain_pending_commands_json)
            cmds = json.loads(raw)
            if cmds:
                await self._dispatch_cmds_locked(cmds, deferred, dead)
        except Exception:
            pass

    async def send_json_to(self, to: str, payload: Any) -> None:
        if self._closed:
            raise Ap2pError("room closed")
        deferred: list[Callable[[], None]] = []
        dead: list[tuple[int, AsyncWebSocket]] = []
        async with self._feed_lock:
            try:
                raw = _wrap(self._engine.send_json_to_json, int(time.time() * 1000), to, json.dumps(payload))
                await self._dispatch_cmds_locked(json.loads(raw), deferred, dead)
            except BaseException:
                await self._flush_pending_commands_locked(deferred, dead)
                raise
        for idx, ws in dead:
            await self._handle_endpoint_closed(idx, ws)
        for fn in deferred:
            try:
                fn()
            except Exception:
                pass

    async def send_binary_to(self, to: str, data: bytes) -> None:
        if self._closed:
            raise Ap2pError("room closed")
        deferred: list[Callable[[], None]] = []
        dead: list[tuple[int, AsyncWebSocket]] = []
        async with self._feed_lock:
            try:
                raw = _wrap(self._engine.send_binary_to_json, int(time.time() * 1000), to, bytes(data))
                await self._dispatch_cmds_locked(json.loads(raw), deferred, dead)
            except BaseException:
                await self._flush_pending_commands_locked(deferred, dead)
                raise
        for idx, ws in dead:
            await self._handle_endpoint_closed(idx, ws)
        for fn in deferred:
            try:
                fn()
            except Exception:
                pass

    async def send_blob(self, to: str, plaintext: bytes, chunk_size: int = DEFAULT_BLOB_CHUNK_SIZE) -> BlobSender:
        sender = BlobSender(to, plaintext, chunk_size)
        await self.send_binary_to(to, sender.offer_frame())
        return sender

    def peer_public_keys(self, peer_id: str) -> Optional[PeerPublicKeys]:
        if self._closed:
            return None
        cached = self._peer_keys.get(peer_id)
        if cached is not None:
            return cached
        raw = _wrap(self._engine.peer_public_keys_json, peer_id)
        return PeerPublicKeys.from_json(raw) if raw is not None else None

    def peer_identity(self, peer_id: str) -> Optional[PeerIdentityInfo]:
        if self._closed:
            return None
        fp = self._peer_fps.get(peer_id)
        pks = self.peer_public_keys(peer_id)
        if fp is None or pks is None:
            return None
        return PeerIdentityInfo(fingerprint=fp, public_keys=pks, delegation=self.peer_delegation(peer_id))

    def peer_transport(self, peer_id: str) -> Optional[str]:
        if self._closed:
            return None
        return _wrap(self._engine.peer_transport, peer_id)

    async def set_peer_direct_trust(self, peer_id: str, trusted: bool) -> None:
        await self._feed(
            {"type": "set_peer_direct_trust", "peer_id": peer_id, "trusted": trusted}
        )

    async def send_revocation(self, tombstone: dict[str, Any]) -> None:
        await self._feed({"type": "send_revocation", "tombstone": tombstone})

    async def ingest_revocation(self, tombstone: dict[str, Any]) -> None:
        await self._feed({"type": "ingest_revocation", "tombstone": tombstone})

    async def pin_root(self, root_fp_hex: str) -> None:
        if self._closed:
            raise Ap2pError("room closed")
        _wrap(self._engine.pin_root, root_fp_hex)
        if self._revocations is not None:
            try:
                self._revocations.pin_root(root_fp_hex)
            except Exception:
                pass

    def peer_delegation(self, peer_id: str) -> Optional[PeerDelegationInfo]:
        raw = _wrap(self._engine.peer_delegation_json, peer_id)
        return PeerDelegationInfo.from_dict(json.loads(raw)) if raw is not None else None

    def revocations_json(self) -> str:
        if self._closed:
            if self._cached_revocations_json is not None:
                return self._cached_revocations_json
            raise Ap2pError("room closed")
        return _wrap(self._engine.revocations_json)

    def verified_peers(self) -> list[str]:
        return json.loads(_wrap(self._engine.verified_peers_json))

    def peer_allow_direct(self, peer_id: str) -> bool:
        return bool(_wrap(self._engine.peer_allow_direct, peer_id))

    async def enable_media(self, enabled: bool = True) -> None:
        if self._closed:
            raise Ap2pError("room closed")
        await self._feed({"type": "enable_media", "enabled": bool(enabled)})

    async def send_media_signal(self, to: str, payload: Any) -> None:
        if self._closed:
            raise Ap2pError("room closed")
        await self._feed({"type": "send_media_signal", "to": to, "payload": payload})

    def media_enabled(self) -> bool:
        if self._closed:
            return False
        return bool(_wrap(self._engine.media_enabled))

    async def rotate_media_epoch(self) -> None:
        if self._closed:
            raise Ap2pError("room closed")
        deferred: list[Callable[[], None]] = []
        dead: list[tuple[int, AsyncWebSocket]] = []
        async with self._feed_lock:
            cmds_json = _wrap(self._engine.rotate_media_epoch_json, int(time.time() * 1000))
            await self._dispatch_cmds_locked(json.loads(cmds_json), deferred, dead)
        for idx, ws in dead:
            await self._handle_endpoint_closed(idx, ws)
        for fn in deferred:
            try:
                fn()
            except Exception:
                pass

    def outbound_media_key(self) -> MediaEpochKey:
        if self._closed:
            raise Ap2pError("room closed")
        return MediaEpochKey(_wrap(self._engine.outbound_media_key, int(time.time() * 1000)))

    def inbound_media_key(self, peer_id: str) -> Optional[MediaEpochKey]:
        if self._closed:
            return None
        raw = _wrap(self._engine.inbound_media_key, peer_id, int(time.time() * 1000))
        return MediaEpochKey(raw) if raw is not None else None

    def peer_media_rtc_policy(self, peer_id: str) -> MediaRtcPolicy:
        if self._closed:
            return MediaRtcPolicy(allowed=False, relay_only=True)
        p = _wrap(self._engine.peer_media_rtc_policy, peer_id, int(time.time() * 1000))
        return MediaRtcPolicy(allowed=bool(p.allowed), relay_only=bool(p.relay_only))

    def peer_safety_number(self, peer_id: str) -> Optional[list[str]]:
        if self._closed:
            return None
        res = _wrap(self._engine.peer_safety_number, peer_id, int(time.time() * 1000))
        return list(res) if res is not None else None

    def media_safety_number(self) -> Optional[list[str]]:
        if self._closed:
            return None
        res = _wrap(self._engine.media_safety_number, int(time.time() * 1000))
        return list(res) if res is not None else None

    async def close(self) -> None:
        async with self._feed_lock:
            if self._closed:
                return
            self._closed = True
            peers = list(self._peers.values())
            self._peers.clear()
            sockets = list(self._open_sockets.values())
            self._open_sockets.clear()
            self._endpoint_rosters.clear()
            self._peer_pc_gens.clear()
            try:
                self._cached_revocations_json = _wrap(self._engine.revocations_json)
            except Exception:
                pass
            self._engine.dispose()
        try:
            self._rtc_queue.put_nowait(None)
        except asyncio.QueueFull:
            pass
        for t in self._dial_tasks:
            t.cancel()
        for t in list(self._reconnect_tasks.values()):
            t.cancel()
        self._reconnect_tasks.clear()
        for t in list(self._connecting_tasks.values()):
            t.cancel()
        self._connecting_tasks.clear()
        for t in list(self._probe_tasks.values()):
            t.cancel()
        self._probe_tasks.clear()
        self._ping_deadlines.clear()
        self._wake_probe_active.clear()
        self._connecting_eps.clear()
        for t in self._tasks:
            t.cancel()
        try:
            for a in peers:
                try:
                    a.close()
                except Exception:
                    pass
            for ws in sockets:
                try:
                    await asyncio.wait_for(ws.send_text('{"t":"leave"}'), timeout=2.0)
                except Exception:
                    pass
        finally:
            for ws in sockets:
                try:
                    await asyncio.wait_for(ws.close(), timeout=2.0)
                except Exception:
                    pass
            self._events.put_nowait(None)

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__


class LoopbackRtcRegistry:
    """Deterministic in-memory RTC factory for testing trusted_direct isolation."""

    def __init__(self) -> None:
        self.recorded: dict[tuple[str, str], bool] = {}

    def factory_for(self, owner: str) -> RtcFactory:
        def _create(
            remote: str,
            _label: str,
            relay_only: bool,
            _restart: bool,
            _cbs: RtcCallbacks,
        ) -> RtcPeerAdapter:
            self.recorded[(owner, remote)] = relay_only
            return _DummyAdapter()

        return _create


class _DummyAdapter:
    def create_offer(self) -> None: ...
    def create_answer(self, remote_sdp: str) -> None: ...
    def set_remote_answer(self, remote_sdp: str) -> None: ...
    def add_ice_candidate(self, candidate: Optional[IceCandidatePayload]) -> None: ...
    def send_text(self, text: str) -> None: ...
    def send_binary(self, data: bytes) -> None: ...
    def close(self) -> None: ...
