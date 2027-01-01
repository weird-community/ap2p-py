#!/usr/bin/env bash
set -euo pipefail

SDK_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -f "$SDK_ROOT/rust/Cargo.toml" ]; then
  RUST_ROOT="$SDK_ROOT/rust"
else
  RUST_ROOT="$(cd "$SDK_ROOT/../.." && pwd)"
fi

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
RUSTUP_HOME_DIR="${RUSTUP_HOME:-$HOME/.rustup}"
MAP_FLAGS="--remap-path-prefix=${HOME}=/build --remap-path-prefix=${CARGO_HOME_DIR}=/cargo --remap-path-prefix=${RUSTUP_HOME_DIR}=/rustup --remap-path-prefix=${RUST_ROOT}=/src --cfg curve25519_dalek_backend=\"serial\""
export RUSTFLAGS="${MAP_FLAGS} ${RUSTFLAGS:-}"

echo "1) Building ap2p-ffi (release, path-remapped) from ${RUST_ROOT}..."
cargo build --locked --release --manifest-path "$RUST_ROOT/Cargo.toml" -p ap2p-ffi

OUT_DIR="$SDK_ROOT/ap2p/_ffi"
mkdir -p "$OUT_DIR"
COPIED_FILES=()
for name in libap2p_ffi.dylib libap2p_ffi.so ap2p_ffi.dll; do
  SRC="$RUST_ROOT/target/release/$name"
  if [ -f "$SRC" ]; then
    if [ "$name" = "libap2p_ffi.dylib" ] && command -v install_name_tool >/dev/null 2>&1; then
      install_name_tool -id "@rpath/libap2p_ffi.dylib" "$SRC"
    fi
    cp "$SRC" "$OUT_DIR/$name"
    if [ "$name" = "libap2p_ffi.dylib" ] && command -v install_name_tool >/dev/null 2>&1; then
      install_name_tool -id "@rpath/libap2p_ffi.dylib" "$OUT_DIR/$name"
    fi
    COPIED_FILES+=("$OUT_DIR/$name")
  fi
done

if [ "${#COPIED_FILES[@]}" -eq 0 ]; then
  echo "FAIL: no compiled ap2p-ffi shared library found" >&2
  exit 1
fi

python3 - "${COPIED_FILES[@]}" <<'PY'
import os, re, sys
from pathlib import Path
user_tok = os.path.basename(os.path.expanduser("~")).encode("utf-8")
for arg in sys.argv[1:]:
    p = Path(arg)
    data = p.read_bytes()
    for needle in [b"/" + b"home/", user_tok]:
        if needle and needle in data:
            raise SystemExit(f"FAIL: leaked {needle!r} inside {p}")
    for m in re.finditer(rb"/" + b"Users/[^\\x00\"'\\s]{0,80}", data):
        s = m.group(0)
        if not s.startswith(b"/" + b"Users/runner/"):
            raise SystemExit(f"FAIL: leaked personal path {s!r} inside {p}")
    for m in re.finditer(rb"/build/(?!\.)[^\x00\"'\s]{1,80}", data):
        s = m.group(0)
        if not re.match(rb"/build/[a-z0-9_]+-[a-z0-9_-]+/stage\d+-std/", s):
            raise SystemExit(f"FAIL: leaked unremapped /build/ path {s!r} inside {p}")
    print(f"OK: {p.name} ({len(data)} bytes, zero personal or /build/ paths)")
PY
