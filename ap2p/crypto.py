from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass
from typing import Any, Optional

from ._ffi import ffi


class Ap2pError(Exception):
    pass


class PeerNotFoundError(Ap2pError):
    def __init__(self, peer_id: str) -> None:
        super().__init__(f"peer not found: {peer_id}")
        self.peer_id = peer_id


def _wrap(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except ffi.FfiError.PeerNotFound as exc:
        pid = getattr(exc, "peer_id", str(exc))
        raise PeerNotFoundError(pid) from exc
    except ffi.FfiError as exc:
        raise Ap2pError(str(exc)) from exc


CAP_ROOM = 0x01
CAP_SESSION = 0x02
CAP_MAILBOX = 0x04
CAP_ALL = CAP_ROOM | CAP_SESSION | CAP_MAILBOX


@dataclass(frozen=True)
class Fingerprint:
    hex: str
    emoji: str


def _b64url_decode(s: str) -> bytes:
    rem = len(s) % 4
    padded = s + ("=" * (4 - rem) if rem else "")
    return base64.urlsafe_b64decode(padded.encode("ascii"))


@dataclass(frozen=True)
class PeerPublicKeys:
    ed25519: bytes
    mldsa65: bytes
    ed25519_b64url: str
    mldsa65_b64url: str
    root_ed25519: Optional[bytes] = None
    root_mldsa65: Optional[bytes] = None
    root_ed25519_b64url: Optional[str] = None
    root_mldsa65_b64url: Optional[str] = None

    @property
    def effective_ed25519(self) -> bytes:
        return self.root_ed25519 if self.root_ed25519 is not None else self.ed25519

    @property
    def effective_mldsa65(self) -> bytes:
        return self.root_mldsa65 if self.root_mldsa65 is not None else self.mldsa65

    @classmethod
    def from_json(cls, raw: str) -> PeerPublicKeys:
        obj = json.loads(raw)
        ed_b64 = str(obj["ed_pub"])
        ml_b64 = str(obj["mldsa_pub"])
        r_ed_b64 = obj.get("root_ed_pub")
        r_ml_b64 = obj.get("root_mldsa_pub")
        return cls(
            ed25519=_b64url_decode(ed_b64),
            mldsa65=_b64url_decode(ml_b64),
            ed25519_b64url=ed_b64,
            mldsa65_b64url=ml_b64,
            root_ed25519=_b64url_decode(r_ed_b64) if r_ed_b64 else None,
            root_mldsa65=_b64url_decode(r_ml_b64) if r_ml_b64 else None,
            root_ed25519_b64url=r_ed_b64,
            root_mldsa65_b64url=r_ml_b64,
        )


@dataclass(frozen=True)
class PeerIdentityInfo:
    fingerprint: Fingerprint
    public_keys: PeerPublicKeys
    delegation: Optional[PeerDelegationInfo] = None


@dataclass(frozen=True)
class RoomConnectionStatus:
    state: str  # "connecting" | "joined" | "reconnecting" | "closed"
    active_endpoints: int = 0
    total_endpoints: int = 0
    attempt: int = 0
    reason: Optional[str] = None


@dataclass(frozen=True)
class PeerDelegationInfo:
    root: Fingerprint
    device: Fingerprint
    device_label: str
    serial: int
    issued_at: int
    expires_at: int
    capabilities: int

    @classmethod
    def from_dict(cls, obj: dict[str, Any]) -> PeerDelegationInfo:
        return cls(
            root=Fingerprint(hex=obj["root"]["hex"], emoji=obj["root"]["emoji"]),
            device=Fingerprint(hex=obj["device"]["hex"], emoji=obj["device"]["emoji"]),
            device_label=str(obj["device_label"]),
            serial=int(obj["serial"]),
            issued_at=int(obj["issued_at"]),
            expires_at=int(obj["expires_at"]),
            capabilities=int(obj["capabilities"]),
        )


@dataclass(frozen=True)
class SealedExport:
    blob: bytes
    generation: int
    save_token: bytes

    def __repr__(self) -> str:
        return "<redacted>"

    __str__ = __repr__


@dataclass(frozen=True)
class SessionOpenOutcome:
    status: str  # "opened" | "again" | "drop"
    plaintext: Optional[bytes] = None

    def __repr__(self) -> str:
        if self.status == "opened":
            return "SessionOpenOutcome(status='opened', plaintext=<redacted>)"
        return f"SessionOpenOutcome(status={self.status!r})"

    __str__ = __repr__


class NamespaceConfig:
    def __init__(
        self,
        namespace: str,
        *,
        channel_label: Optional[str] = None,
        storage_prefix: Optional[str] = None,
    ) -> None:
        self._raw = _wrap(ffi.FfiNamespaceConfig, namespace, channel_label, storage_prefix)

    @property
    def raw(self) -> Any:
        return self._raw

    def namespace(self) -> str:
        return _wrap(self._raw.namespace)

    def channel_label(self) -> str:
        return _wrap(self._raw.channel_label)

    def storage_prefix(self) -> str:
        return _wrap(self._raw.storage_prefix)

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> NamespaceConfig:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class RoomSecret:
    def __init__(self, raw: Any) -> None:
        self._raw = raw

    @property
    def raw(self) -> Any:
        return self._raw

    @classmethod
    def generate(cls) -> RoomSecret:
        return cls(_wrap(ffi.FfiRoomSecret.generate))

    @classmethod
    def from_bytes(cls, data: bytes) -> RoomSecret:
        return cls(_wrap(ffi.FfiRoomSecret.from_bytes, data))

    @classmethod
    def from_b64url(cls, s: str) -> RoomSecret:
        return cls(_wrap(ffi.FfiRoomSecret.from_b64url, s))

    def to_b64url(self) -> str:
        return _wrap(self._raw.to_b64url)

    def as_bytes(self) -> bytes:
        return _wrap(self._raw.as_bytes)

    def dispose(self) -> None:
        self._raw.dispose()

    @property
    def is_disposed(self) -> bool:
        return bool(self._raw.is_disposed())

    def __enter__(self) -> RoomSecret:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class HybridIdentity:
    def __init__(self, raw: Any) -> None:
        self._raw = raw

    @property
    def raw(self) -> Any:
        return self._raw

    @classmethod
    def generate(cls, cfg: NamespaceConfig) -> HybridIdentity:
        return cls(_wrap(ffi.FfiHybridIdentity.generate, cfg.raw))

    @classmethod
    def from_seed(cls, seed: bytes, cfg: NamespaceConfig) -> HybridIdentity:
        return cls(_wrap(ffi.FfiHybridIdentity.from_seed, seed, cfg.raw))

    @classmethod
    def from_seed_b64url(cls, seed_b64url: str, cfg: NamespaceConfig) -> HybridIdentity:
        return cls(_wrap(ffi.FfiHybridIdentity.from_seed_b64url, seed_b64url, cfg.raw))

    @classmethod
    def from_key_seeds(cls, ed_seed: bytes, mldsa_seed: bytes) -> HybridIdentity:
        return cls(_wrap(ffi.FfiHybridIdentity.from_key_seeds, bytes(ed_seed), bytes(mldsa_seed)))

    @classmethod
    def from_key_seeds_b64url(cls, ed_seed_b64url: str, mldsa_seed_b64url: str) -> HybridIdentity:
        return cls(
            _wrap(ffi.FfiHybridIdentity.from_key_seeds_b64url, ed_seed_b64url, mldsa_seed_b64url)
        )

    def ed_pub(self) -> bytes:
        return _wrap(self._raw.ed_pub)

    def mldsa_pub(self) -> bytes:
        return _wrap(self._raw.mldsa_pub)

    def fingerprint(self) -> Fingerprint:
        obj = json.loads(_wrap(self._raw.fingerprint_json))
        return Fingerprint(hex=obj["hex"], emoji=obj["emoji"])

    def assert_for_room(
        self, cfg: NamespaceConfig, room_id: str, peer_id: str, rk_b64url: str = ""
    ) -> str:
        return _wrap(self._raw.assert_for_room, cfg.raw, room_id, peer_id, rk_b64url)

    def with_delegation(self, cfg: NamespaceConfig, cert: dict[str, Any]) -> HybridIdentity:
        return HybridIdentity(_wrap(self._raw.with_delegation_json, cfg.raw, json.dumps(cert)))

    def delegation(self) -> Optional[dict[str, Any]]:
        raw = _wrap(self._raw.delegation_json)
        return json.loads(raw) if raw is not None else None

    def effective_fingerprint(self) -> Fingerprint:
        obj = json.loads(_wrap(self._raw.effective_fingerprint_json))
        return Fingerprint(hex=obj["hex"], emoji=obj["emoji"])

    def create_device_link_request(self, cfg: NamespaceConfig, device_label: str) -> dict[str, Any]:
        return json.loads(_wrap(self._raw.create_device_link_request_json, cfg.raw, device_label))

    def issue_delegation_cert(
        self,
        cfg: NamespaceConfig,
        req: dict[str, Any],
        serial: int,
        issued_at: int,
        expires_at: int,
        capabilities: int = CAP_ALL,
    ) -> dict[str, Any]:
        return json.loads(
            _wrap(
                self._raw.issue_delegation_cert_json,
                cfg.raw,
                json.dumps(req),
                serial,
                issued_at,
                expires_at,
                capabilities,
            )
        )

    def issue_revocation_tombstone(
        self,
        cfg: NamespaceConfig,
        rev_seq: int,
        issued_at: int,
        *,
        revoked_device_hex: Optional[str] = None,
        revoked_serial: Optional[int] = None,
        min_valid_serial: int = 1,
    ) -> dict[str, Any]:
        return json.loads(
            _wrap(
                self._raw.issue_revocation_tombstone_json,
                cfg.raw,
                rev_seq,
                issued_at,
                revoked_device_hex,
                revoked_serial,
                min_valid_serial,
            )
        )

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> HybridIdentity:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class PrivateBundle:
    def __init__(self, raw: Any) -> None:
        self._raw = raw

    @property
    def raw(self) -> Any:
        return self._raw

    @classmethod
    def generate(cls) -> PrivateBundle:
        return cls(ffi.FfiPrivateBundle.generate())

    @classmethod
    def from_seeds(cls, kx: bytes, xw: bytes, mk: bytes) -> PrivateBundle:
        return cls(_wrap(ffi.FfiPrivateBundle.from_seeds, kx, xw, mk))

    def public_bundle_json(self, bundle_id_json: Optional[str] = None) -> str:
        return _wrap(self._raw.public_bundle_json, bundle_id_json)

    def public_bundle_b64url(self, bundle_id_json: Optional[str] = None) -> str:
        return _wrap(self._raw.public_bundle_b64url, bundle_id_json)

    def sign_with_identity(self, identity: HybridIdentity, cfg: NamespaceConfig) -> str:
        return _wrap(self._raw.sign_with_identity, identity.raw, cfg.raw)

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> PrivateBundle:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class SealedStateGuard:
    def __init__(self, raw: Any = None) -> None:
        self._raw = raw if raw is not None else ffi.FfiSealedStateGuard()

    @property
    def raw(self) -> Any:
        return self._raw

    @classmethod
    def for_slot(cls, slot: str) -> SealedStateGuard:
        return cls(_wrap(ffi.FfiSealedStateGuard.for_slot, slot))

    @classmethod
    def with_expected(cls, generation: int, save_token: bytes) -> SealedStateGuard:
        return cls(_wrap(ffi.FfiSealedStateGuard.with_expected, generation, save_token))

    def set_slot(self, slot: str) -> None:
        _wrap(self._raw.set_slot, slot)

    @property
    def slot(self) -> Optional[str]:
        return _wrap(self._raw.slot)

    @property
    def last_generation(self) -> Optional[int]:
        return _wrap(self._raw.last_generation)

    @property
    def last_save_token(self) -> Optional[bytes]:
        return _wrap(self._raw.last_save_token)

    def dispose(self) -> None:
        self._raw.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class RevocationStore:
    def __init__(self, raw: Any = None) -> None:
        self._raw = raw if raw is not None else ffi.FfiRevocationStore()

    @property
    def raw(self) -> Any:
        return self._raw

    @classmethod
    def from_json(cls, cfg: NamespaceConfig, store_json: str) -> RevocationStore:
        return cls(_wrap(ffi.FfiRevocationStore.from_json, cfg.raw, store_json))

    def to_json(self) -> str:
        return _wrap(self._raw.to_json)

    def pin_root(self, root_fp_hex: str) -> None:
        _wrap(self._raw.pin_root, root_fp_hex)

    def unpin_root(self, root_fp_hex: str) -> None:
        _wrap(self._raw.unpin_root, root_fp_hex)

    def is_pinned(self, root_fp_hex: str) -> bool:
        return bool(_wrap(self._raw.is_pinned, root_fp_hex))

    def ingest(self, cfg: NamespaceConfig, tombstone: dict[str, Any]) -> bool:
        return bool(_wrap(self._raw.ingest_json, cfg.raw, json.dumps(tombstone)))

    def ingest_tracked(self, cfg: NamespaceConfig, tombstone: dict[str, Any]) -> bool:
        return bool(_wrap(self._raw.ingest_tracked_json, cfg.raw, json.dumps(tombstone)))

    def observe_root(self, root_fp_hex: str) -> None:
        _wrap(self._raw.observe_root, root_fp_hex)

    def is_cert_revoked(self, cfg: NamespaceConfig, cert: dict[str, Any]) -> bool:
        return bool(_wrap(self._raw.is_cert_revoked_json, cfg.raw, json.dumps(cert)))

    def generation(self) -> int:
        return int(_wrap(self._raw.generation))

    def min_valid_serial(self, root_fp_hex: str) -> int:
        return int(_wrap(self._raw.min_valid_serial, root_fp_hex))

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> RevocationStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class Session:
    def __init__(self, raw: Any, revocations: Optional[RevocationStore] = None) -> None:
        self._raw = raw
        self._revocations = revocations

    @classmethod
    def begin(
        cls,
        cfg: NamespaceConfig,
        me: PrivateBundle,
        their_bundle_json: str,
        context: str,
        my_id_json: Optional[str] = None,
        *,
        now_unix_s: Optional[int] = None,
        revocations: Optional[RevocationStore] = None,
    ) -> Session:
        eff_now = int(time.time()) if now_unix_s is None else now_unix_s
        return cls(
            _wrap(
                ffi.FfiSession.begin_at,
                cfg.raw,
                me.raw,
                my_id_json,
                their_bundle_json,
                context,
                eff_now,
                revocations.raw if revocations is not None else None,
            ),
            revocations,
        )

    @classmethod
    def accept(
        cls,
        cfg: NamespaceConfig,
        me: PrivateBundle,
        envelope: bytes,
        context: str,
        my_id_json: Optional[str] = None,
        *,
        now_unix_s: Optional[int] = None,
        revocations: Optional[RevocationStore] = None,
    ) -> Optional[tuple[Session, bytes]]:
        eff_now = int(time.time()) if now_unix_s is None else now_unix_s
        res = _wrap(
            ffi.ffi_session_accept_at,
            cfg.raw,
            me.raw,
            my_id_json,
            envelope,
            context,
            eff_now,
            revocations.raw if revocations is not None else None,
        )
        if res is None:
            return None
        try:
            sess = _wrap(res.session)
            pt = bytes(_wrap(res.take_plaintext))
            return cls(sess, revocations), pt
        finally:
            res.dispose()

    def prepare_responder_turn(self) -> None:
        _wrap(self._raw.prepare_responder_turn)

    def can_seal(self) -> bool:
        return bool(_wrap(self._raw.can_seal))

    def seal(
        self,
        plaintext: bytes,
        *,
        their_bundle_json: Optional[str] = None,
        context: Optional[str] = None,
        now_unix_s: Optional[int] = None,
        revocations: Optional[RevocationStore] = None,
    ) -> bytes:
        eff_now = int(time.time()) if now_unix_s is None else now_unix_s
        eff_rev = revocations if revocations is not None else self._revocations
        return bytes(
            _wrap(
                self._raw.seal_at,
                their_bundle_json,
                context,
                plaintext,
                eff_now,
                eff_rev.raw if eff_rev is not None else None,
            )
        )

    def open(
        self,
        envelope: bytes,
        *,
        now_unix_s: Optional[int] = None,
        revocations: Optional[RevocationStore] = None,
    ) -> SessionOpenOutcome:
        eff_now = int(time.time()) if now_unix_s is None else now_unix_s
        eff_rev = revocations if revocations is not None else self._revocations
        obj = json.loads(
            _wrap(
                self._raw.open_at_json,
                envelope,
                eff_now,
                eff_rev.raw if eff_rev is not None else None,
            )
        )
        st = obj["status"]
        if st == "opened":
            return SessionOpenOutcome(status="opened", plaintext=base64.b64decode(obj["plaintext_b64"]))
        return SessionOpenOutcome(status=st)

    def peer_delegation_valid(
        self,
        *,
        now_unix_s: Optional[int] = None,
        revocations: Optional[RevocationStore] = None,
    ) -> bool:
        eff_now = int(time.time()) if now_unix_s is None else now_unix_s
        eff_rev = revocations if revocations is not None else self._revocations
        return bool(
            _wrap(
                self._raw.peer_delegation_valid,
                eff_now,
                eff_rev.raw if eff_rev is not None else None,
            )
        )

    def matches_header_tag(self, envelope: bytes) -> bool:
        return bool(_wrap(self._raw.matches_header_tag, envelope))

    def safety_number(self) -> str:
        return _wrap(self._raw.safety_number)

    def safety_number_groups(self) -> list[str]:
        return json.loads(_wrap(self._raw.safety_number_json))

    def session_hash(self) -> bytes:
        return base64.b64decode(_wrap(self._raw.session_hash_b64))

    def peer_identity(self) -> Optional[Fingerprint]:
        raw = _wrap(self._raw.peer_identity_json)
        if raw is None:
            return None
        obj = json.loads(raw)
        return Fingerprint(hex=obj["hex"], emoji=obj["emoji"])

    def peer_delegation(self) -> Optional[PeerDelegationInfo]:
        raw = _wrap(self._raw.peer_delegation_json)
        if raw is None:
            return None
        return PeerDelegationInfo.from_dict(json.loads(raw))

    def export_sealed(self, storage_key: bytes, guard: SealedStateGuard) -> SealedExport:
        obj = json.loads(_wrap(self._raw.export_sealed_json, storage_key, guard.raw))
        return SealedExport(
            blob=base64.b64decode(obj["blob_b64"]),
            generation=int(obj["generation"]),
            save_token=base64.b64decode(obj["save_token_b64"]),
        )

    @classmethod
    def import_sealed(
        cls,
        cfg: NamespaceConfig,
        storage_key: bytes,
        blob: bytes,
        expected: SealedStateGuard,
        *,
        now_unix_s: Optional[int] = None,
        revocations: Optional[RevocationStore] = None,
    ) -> tuple[Session, SealedStateGuard]:
        eff_now = int(time.time()) if now_unix_s is None else now_unix_s
        res = _wrap(
            ffi.ffi_session_import_sealed_at,
            cfg.raw,
            storage_key,
            blob,
            expected.raw,
            eff_now,
            revocations.raw if revocations is not None else None,
        )
        return cls(res.session, revocations), SealedStateGuard(res.guard)

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> Session:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


def verify_identity_assertion(
    cfg: NamespaceConfig,
    room_id: str,
    peer_id: str,
    rk_b64url: str,
    assertion_json: str,
    *,
    now_unix_s: Optional[int] = None,
    revocations: Optional[RevocationStore] = None,
) -> Optional[Fingerprint]:
    res = verify_identity_assertion_at(
        cfg,
        room_id,
        peer_id,
        rk_b64url,
        assertion_json,
        now_unix_s=now_unix_s,
        revocations=revocations,
    )
    return res[0] if res is not None else None


def verify_identity_assertion_at(
    cfg: NamespaceConfig,
    room_id: str,
    peer_id: str,
    rk_b64url: str,
    assertion_json: str,
    *,
    now_unix_s: Optional[int] = None,
    revocations: Optional[RevocationStore] = None,
) -> Optional[tuple[Fingerprint, Optional[PeerDelegationInfo]]]:
    eff_now = int(time.time()) if now_unix_s is None else now_unix_s
    raw = _wrap(
        ffi.ffi_verify_identity_assertion_at_json,
        cfg.raw,
        room_id,
        peer_id,
        rk_b64url,
        assertion_json,
        eff_now,
        revocations.raw if revocations is not None else None,
    )
    if raw is None:
        return None
    obj = json.loads(raw)
    fp = Fingerprint(hex=obj["identity"]["hex"], emoji=obj["identity"]["emoji"])
    d = PeerDelegationInfo.from_dict(obj["delegation"]) if obj.get("delegation") else None
    return fp, d


def pairing_safety_number(
    cfg: NamespaceConfig,
    root_ed_pub: bytes,
    root_mldsa_pub: bytes,
    req: dict[str, Any],
) -> list[str]:
    return json.loads(
        _wrap(
            ffi.ffi_pairing_safety_number_json,
            cfg.raw,
            root_ed_pub,
            root_mldsa_pub,
            json.dumps(req),
        )
    )


def delegation_cert_hash(cfg: NamespaceConfig, cert: dict[str, Any]) -> Optional[bytes]:
    raw = _wrap(ffi.ffi_delegation_cert_hash_b64, cfg.raw, json.dumps(cert))
    return base64.b64decode(raw) if raw is not None else None


def verify_delegation_cert(
    cfg: NamespaceConfig,
    cert: dict[str, Any],
    required_cap: int = CAP_ROOM,
    *,
    now_unix_s: Optional[int] = None,
    revocations: Optional[RevocationStore] = None,
) -> Optional[PeerDelegationInfo]:
    eff_now = int(time.time()) if now_unix_s is None else now_unix_s
    raw = _wrap(
        ffi.ffi_verify_delegation_cert_json,
        cfg.raw,
        json.dumps(cert),
        required_cap,
        eff_now,
        revocations.raw if revocations is not None else None,
    )
    if raw is None:
        return None
    return PeerDelegationInfo.from_dict(json.loads(raw))


def verify_revocation_tombstone(
    cfg: NamespaceConfig,
    tombstone: dict[str, Any],
) -> Optional[Fingerprint]:
    raw = _wrap(ffi.ffi_verify_revocation_tombstone_json, cfg.raw, json.dumps(tombstone))
    if raw is None:
        return None
    obj = json.loads(raw)
    return Fingerprint(hex=obj["hex"], emoji=obj["emoji"])


def generate_peer_id() -> str:
    return ffi.ffi_generate_peer_id()


def is_valid_peer_id(peer_id: str) -> bool:
    return bool(ffi.ffi_is_valid_peer_id(peer_id))


def derive_room_id(secret: RoomSecret, cfg: NamespaceConfig) -> str:
    return _wrap(ffi.ffi_derive_room_id, secret.raw, cfg.raw)


def parse_public_bundle_b64url(b64url: str) -> Optional[str]:
    return ffi.ffi_parse_public_bundle_b64url(b64url)


def scrub_ice_candidate(candidate: str, allow_direct: bool) -> Optional[str]:
    return ffi.ffi_scrub_ice_candidate(candidate, allow_direct)


def sanitize_and_validate_sdp(sdp: str, allow_direct: bool) -> Optional[str]:
    return ffi.ffi_sanitize_and_validate_sdp(sdp, allow_direct)


@dataclass(frozen=True)
class SFrameKidParts:
    epoch: bytes
    ratchet_step: int
    stream_slot: int


@dataclass(frozen=True)
class SFrameHeader:
    kid_hex: str
    ctr_hex: str
    encoded_len: int


@dataclass(frozen=True)
class DerivedSFrameKey:
    kid_hex: str
    key: bytes
    salt: bytes

    def __repr__(self) -> str:
        return f"DerivedSFrameKey(kid_hex={self.kid_hex!r}, key=<redacted>)"

    __str__ = __repr__


@dataclass(frozen=True)
class MediaRtcPolicy:
    allowed: bool
    relay_only: bool


def sframe_make_kid(epoch: bytes, ratchet_step: int, stream_slot: int) -> str:
    return _wrap(ffi.ffi_sframe_make_kid, epoch, ratchet_step, stream_slot)


def sframe_split_kid(kid_hex: str) -> SFrameKidParts:
    p = _wrap(ffi.ffi_sframe_split_kid, kid_hex)
    return SFrameKidParts(
        epoch=bytes(p.epoch),
        ratchet_step=int(p.ratchet_step),
        stream_slot=int(p.stream_slot),
    )


def sframe_encode_header(kid_hex: str, ctr_hex: str) -> bytes:
    return bytes(_wrap(ffi.ffi_sframe_encode_header, kid_hex, ctr_hex))


def sframe_decode_header(data: bytes) -> Optional[SFrameHeader]:
    h = ffi.ffi_sframe_decode_header(data)
    if h is None:
        return None
    return SFrameHeader(
        kid_hex=h.kid_hex,
        ctr_hex=h.ctr_hex,
        encoded_len=int(h.encoded_len),
    )


class MediaEpochKey:
    def __init__(self, raw: Any) -> None:
        self._raw = raw

    @property
    def raw(self) -> Any:
        return self._raw

    def epoch(self) -> bytes:
        return bytes(_wrap(self._raw.epoch))

    def gen(self) -> int:
        return int(_wrap(self._raw.gen))

    def sender_peer_id(self) -> str:
        return str(_wrap(self._raw.sender_peer_id))

    def derive_step_key(self, ratchet_step: int, stream_slot: int) -> DerivedSFrameKey:
        d = _wrap(self._raw.derive_step_key, ratchet_step, stream_slot)
        return DerivedSFrameKey(
            kid_hex=d.kid_hex,
            key=bytes(d.key),
            salt=bytes(d.salt),
        )

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> MediaEpochKey:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class SFrameSender:
    def __init__(self, epoch_key: Optional[MediaEpochKey], stream_slot: int) -> None:
        if epoch_key is not None:
            self._raw = _wrap(ffi.FfiSFrameSender, epoch_key.raw, stream_slot)
        else:
            self._raw = ffi.FfiSFrameSender.new_empty(stream_slot)

    def is_active(self) -> bool:
        return bool(_wrap(self._raw.is_active))

    def install_epoch(self, epoch_key: MediaEpochKey) -> str:
        return str(_wrap(self._raw.install_epoch, epoch_key.raw))

    def ratchet_forward(self) -> str:
        return str(_wrap(self._raw.ratchet_forward))

    def clear(self) -> None:
        _wrap(self._raw.clear)

    def seal(
        self,
        frame: bytes,
        metadata: bytes = b"",
        unencrypted_prefix_bytes: int = 0,
    ) -> bytes:
        return bytes(_wrap(self._raw.seal, frame, metadata, unencrypted_prefix_bytes))

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> SFrameSender:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__


class SFrameReceiver:
    def __init__(self, sender_peer_id: str) -> None:
        self._raw = _wrap(ffi.FfiSFrameReceiver, sender_peer_id)

    def install_epoch(
        self,
        epoch_key: MediaEpochKey,
        now_ms: Optional[int] = None,
        purge_prior: bool = False,
    ) -> bool:
        eff_now = int(time.time() * 1000) if now_ms is None else now_ms
        return bool(_wrap(self._raw.install_epoch, epoch_key.raw, eff_now, purge_prior))

    def purge_prior_epochs(self) -> None:
        _wrap(self._raw.purge_prior_epochs)

    def clear(self) -> None:
        _wrap(self._raw.clear)

    def open(
        self,
        frame: bytes,
        metadata: bytes = b"",
        unencrypted_prefix_bytes: int = 0,
        now_ms: Optional[int] = None,
    ) -> Optional[bytes]:
        eff_now = int(time.time() * 1000) if now_ms is None else now_ms
        res = _wrap(self._raw.open, eff_now, frame, metadata, unencrypted_prefix_bytes)
        return bytes(res) if res is not None else None

    def dispose(self) -> None:
        self._raw.dispose()

    def __enter__(self) -> SFrameReceiver:
        return self

    def __exit__(self, *_: object) -> None:
        self.dispose()

    def __repr__(self) -> str:
        return self._raw.redacted_string()

    __str__ = __repr__
