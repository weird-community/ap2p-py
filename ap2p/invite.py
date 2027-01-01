from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Sequence

from ._ffi import ffi
from .crypto import RoomSecret, _wrap


@dataclass
class InviteData:
    secret: RoomSecret
    endpoints: list[str]


def encode_invite_fragment(secret: RoomSecret, param: Optional[str] = None) -> str:
    return _wrap(ffi.ffi_encode_invite_fragment, secret.raw, param)


def encode_multi_invite_fragment(
    secret: RoomSecret,
    endpoints: Sequence[str],
    param: Optional[str] = None,
) -> str:
    return _wrap(ffi.ffi_encode_multi_invite_fragment, secret.raw, list(endpoints), param)


def parse_invite_fragment(fragment: str, param: Optional[str] = None) -> Optional[RoomSecret]:
    raw = ffi.ffi_parse_invite_fragment(fragment, param)
    return RoomSecret(raw) if raw is not None else None


def parse_multi_invite_fragment(fragment: str, param: Optional[str] = None) -> Optional[InviteData]:
    raw = ffi.ffi_parse_multi_invite_fragment(fragment, param)
    if raw is None:
        return None
    try:
        secret = RoomSecret(_wrap(raw.take_secret))
        endpoints = list(_wrap(raw.endpoints))
        return InviteData(secret=secret, endpoints=endpoints)
    finally:
        raw.dispose()


def scrubbed_url_without_fragment(url: str) -> str:
    return ffi.ffi_scrubbed_url_without_fragment(url)
