from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path

from ap2p import (
    NamespaceConfig,
    PrivateBundle,
    RoomSecret,
    SealedStateGuard,
    Session,
    HybridIdentity,
    derive_room_id,
    encode_invite_fragment,
    parse_invite_fragment,
    sanitize_and_validate_sdp,
    scrub_ice_candidate,
)
from ap2p._ffi import ffi

_LOCAL_VECTORS = Path(__file__).resolve().parents[1] / "spec" / "vectors"
VECTORS = (
    _LOCAL_VECTORS
    if _LOCAL_VECTORS.is_dir()
    else Path(__file__).resolve().parents[3] / "spec" / "vectors"
)


def _load(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def _b64(s: str) -> bytes:
    return base64.b64decode(s)


def _b64u(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


class VectorsTest(unittest.TestCase):
    def test_pq_cryptokit(self) -> None:
        v = _load("pq-cryptokit.json")
        self.assertEqual(ffi.ffi_xwing_public(_b64(v["xwing_seed"])), _b64(v["xwing_pub"]))
        self.assertEqual(ffi.ffi_xwing_decaps(_b64(v["xwing_seed"]), _b64(v["xwing_ct"])), _b64(v["xwing_ss"]))
        self.assertEqual(ffi.ffi_mlkem1024_public(_b64(v["mlkem1024_seed"])), _b64(v["mlkem1024_pub"]))
        self.assertEqual(ffi.ffi_mlkem1024_decaps(_b64(v["mlkem1024_seed"]), _b64(v["mlkem1024_ct"])), _b64(v["mlkem1024_ss"]))

    def test_padding(self) -> None:
        v = _load("padding.json")
        for c in v["cases"]:
            self.assertEqual(ffi.ffi_padded_length(c["input_len"]), c["padded_len"])
            if c.get("sample_hex"):
                data = bytes((0x31 + i) & 0xFF for i in range(c["input_len"]))
                self.assertEqual(ffi.ffi_pad(data).hex(), c["sample_hex"])
                self.assertEqual(ffi.ffi_unpad(bytes.fromhex(c["sample_hex"])), data)
        for n in v["invalid_lengths"]:
            self.assertIsNone(ffi.ffi_unpad(bytes([0x80]) * n))

    def test_room_and_replay(self) -> None:
        v = _load("room.json")
        sec = RoomSecret.from_b64url(v["secret_b64url"])
        ids = set()
        for d in v["derivations"]:
            cfg = NamespaceConfig(d["namespace"])
            rid = derive_room_id(sec, cfg)
            self.assertEqual(rid, d["room_id"])
            self.assertEqual(ffi.ffi_derive_pubsub_topic(sec.raw, cfg.raw), d["pubsub_topic"])
            self.assertEqual(ffi.ffi_derive_mailbox_room_id(sec.raw, cfg.raw, "static"), d["mailbox_room_id_static"])
            self.assertEqual(ffi.ffi_derive_sig_key(sec.raw, cfg.raw, v["peer_a"]).hex(), d["k_sig_a_hex"])
            ids.add(rid)
        self.assertEqual(len(ids), len(v["derivations"]))

        c = v["control"]
        cfg = NamespaceConfig(c["namespace"])
        k_sig = ffi.ffi_derive_sig_key(sec.raw, cfg.raw, c["from"])
        rw = ffi.FfiReplayWindow()
        self.assertIsNotNone(rw.open_control(cfg.raw, c["room_id"], c["from"], c["to"], k_sig, c["hello_envelope"], 32))
        self.assertIsNone(rw.open_control(cfg.raw, c["room_id"], c["from"], c["to"], k_sig, c["hello_envelope"], 32))
        self.assertIsNotNone(rw.open_control(cfg.raw, c["room_id"], c["from"], c["to"], k_sig, c["restart_envelope"], 32))

    def test_sender_keys(self) -> None:
        v = _load("sender-keys.json")
        cfg = NamespaceConfig(v["namespace"])
        kem = ffi.FfiEphemeralRoomKem.from_seed(_b64u(v["receiver_rk_seed_b64url"]))
        rx = ffi.FfiInboundSenderKey.unwrap_skey(cfg.raw, v["room_id"], v["from"], v["to"], kem, json.dumps(v["skey"]))
        self.assertEqual(rx.open_data_json(cfg.raw, v["room_id"], v["from"], v["msg0_envelope"]).decode(), v["msg0_plaintext"])
        self.assertEqual(rx.open_data_json(cfg.raw, v["room_id"], v["from"], v["msg3_envelope"]).decode(), v["msg3_plaintext"])
        self.assertEqual(rx.open_data_json(cfg.raw, v["room_id"], v["from"], v["msg1_envelope"]).decode(), v["msg1_plaintext"])
        self.assertIsNone(rx.open_data_json(cfg.raw, v["room_id"], v["from"], v["msg1_envelope"]))
        self.assertEqual(rx.open_data_binary(cfg.raw, v["room_id"], v["from"], bytes.fromhex(v["bin_envelope_hex"])).hex(), v["bin_plaintext_hex"])
        late = ffi.FfiInboundSenderKey.unwrap_skey(cfg.raw, v["room_id"], v["from"], v["to"], kem, json.dumps(v["late_skey"]))
        self.assertIsNone(late.open_data_json(cfg.raw, v["room_id"], v["from"], v["msg0_envelope"]))

    def test_mailbox_rotation(self) -> None:
        v = _load("mailbox-rotation.json")
        cfg = NamespaceConfig(v["namespace"])
        sec = RoomSecret.from_b64url(v["secret_b64url"])
        self.assertEqual(ffi.ffi_mailbox_bucket_for_write(v["midday_unix_s"], "daily_utc", 3), v["daily_bucket"])
        self.assertEqual(json.loads(ffi.ffi_mailbox_buckets_for_read_json(v["midday_unix_s"], "daily_utc", 3)), v["midday_read_buckets"])
        self.assertEqual(json.loads(ffi.ffi_mailbox_buckets_for_read_json(v["near_midnight_unix_s"], "daily_utc", 2)), v["midnight_read_buckets"])
        b = v["daily_bucket"]
        self.assertEqual(ffi.ffi_derive_mailbox_room_id(sec.raw, cfg.raw, b), v["daily_mailbox_room_id"])
        self.assertEqual(ffi.ffi_derive_mailbox_room_id(sec.raw, cfg.raw, "static"), v["static_mailbox_room_id"])
        k_mbx = ffi.ffi_derive_mailbox_key(sec.raw, cfg.raw, b)
        blob = ffi.ffi_seal_mailbox_blob(cfg.raw, v["daily_mailbox_room_id"], k_mbx, bytes.fromhex(v["iv_hex"]), v["inner_json"])
        self.assertEqual(blob.hex(), v["blob_hex"])
        self.assertIsNotNone(ffi.ffi_open_mailbox_blob(cfg.raw, v["daily_mailbox_room_id"], k_mbx, blob, 32))

    def test_identity_and_invites(self) -> None:
        v = _load("identity.json")
        cfg = NamespaceConfig(v["namespace"])
        self.assertEqual(json.loads(ffi.ffi_emoji64_json()), v["emoji64"])
        ident = HybridIdentity.from_seed_b64url(v["identity_seed_b64url"], cfg)
        fp = ident.fingerprint()
        self.assertEqual(fp.hex, v["fingerprint_hex"])
        self.assertEqual(fp.emoji, v["fingerprint_emoji"])
        self.assertIsNotNone(ffi.ffi_verify_identity_assertion(cfg.raw, v["room_id"], v["peer_id"], v["rk_b64url"], json.dumps(v["assertion"])))
        bad = dict(v["assertion"])
        bad["mldsa_sig"] = "AAAA" + bad["mldsa_sig"][4:]
        self.assertIsNone(ffi.ffi_verify_identity_assertion(cfg.raw, v["room_id"], v["peer_id"], v["rk_b64url"], json.dumps(bad)))
        sec = RoomSecret.from_b64url(v["invite_secret_b64url"])
        self.assertEqual(encode_invite_fragment(sec), v["invite_bare"])
        self.assertEqual(encode_invite_fragment(sec, "k"), v["invite_named_k"])
        self.assertEqual(parse_invite_fragment(v["invite_named_k"], "k").to_b64url(), v["invite_secret_b64url"])

    def test_chunking(self) -> None:
        v = _load("chunking.json")
        payload = bytes(i % 251 for i in range(v["payload_len"]))
        chunks = json.loads(ffi.ffi_split_into_chunks_json(v["enc"], payload, v["slice_size"]))
        self.assertEqual(len(chunks), v["chunk_count"])
        self.assertEqual(chunks[0]["id"], v["chunk0_id"])
        self.assertEqual(len(chunks[0]["d"]), v["chunk0_d_len"])
        self.assertEqual(chunks[-1]["i"], v["last_chunk_i"])
        re = ffi.FfiChunkReassembler(8, 8 * 1024 * 1024, 60_000)
        self.assertEqual(json.loads(re.push_json(1000, json.dumps(chunks[2])))["status"], "pending")
        self.assertEqual(json.loads(re.push_json(1001, json.dumps(chunks[2])))["status"], "duplicate")
        self.assertEqual(json.loads(re.push_json(1002, json.dumps(chunks[0])))["status"], "pending")
        done = json.loads(re.push_json(1003, json.dumps(chunks[1])))
        self.assertEqual(done["status"], "complete")
        self.assertEqual(done["id"], v["chunk_id"])
        self.assertEqual(_b64(done["payload_b64"]), payload)
        re.push_json(1010, json.dumps(chunks[0]))
        bad = dict(chunks[0], d=base64.b64encode(b"conflict").decode())
        drop = json.loads(re.push_json(1011, json.dumps(bad)))
        self.assertEqual(drop["status"], "dropped")
        self.assertEqual(drop["reason"], "conflict")

    def test_ip_privacy(self) -> None:
        v = _load("ip-privacy.json")
        c = v["candidates"]
        self.assertEqual(scrub_ice_candidate("candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host", False) is None, c["host_v4_dropped"])
        self.assertEqual(scrub_ice_candidate("candidate:2 1 udp 1686052607 203.0.113.9 54322 typ srflx raddr 192.168.1.42 rport 54321", False) is None, c["srflx_v4_dropped"])
        self.assertEqual(scrub_ice_candidate(c["relay_v4_in"], False), c["relay_v4_out"])
        self.assertEqual(scrub_ice_candidate(c["relay_v6_in"], False), c["relay_v6_out"])
        sdp = v["sdp"]
        self.assertEqual(sanitize_and_validate_sdp(sdp["raw"], False), sdp["sanitized_relay_only"])
        self.assertEqual(sanitize_and_validate_sdp(sdp["raw"].replace("a=fingerprint:sha-256", "a=fingerprint:sha-1"), False) is None, sdp["weak_hash_rejected"])
        m = v["mesh"]
        self.assertEqual(ffi.ffi_allows_direct_in_mesh(m["members"][0], m["members"][1], json.dumps(m["members"]), m["max_direct_peers"]), m["pair_0_1_allowed"])
        self.assertEqual(ffi.ffi_allows_direct_in_mesh(m["members"][0], m["members"][2], json.dumps(m["members"]), m["max_direct_peers"]), m["pair_0_2_allowed"])

    def test_session_sealed(self) -> None:
        v = _load("session.json")
        cfg = NamespaceConfig(v["namespace"])
        bob_b = PrivateBundle.from_seeds(_b64u(v["bob_kx_seed_b64url"]), _b64u(v["bob_xw_seed_b64url"]), _b64u(v["bob_mk_seed_b64url"]))
        bob_id = json.dumps(v["bob_public_bundle"]["id"])
        start_env = _b64(v["start_envelope_b64"])
        bob, pt = Session.accept(cfg, bob_b, start_env, v["context"], my_id_json=bob_id)
        self.assertEqual(pt.decode(), v["start_plaintext"])
        self.assertEqual(bob.session_hash().hex(), v["session_hash_hex"])
        self.assertEqual(bob.safety_number(), " ".join(v["safety_number_ana"]))
        bad = bytearray(start_env)
        bad[50] ^= 0xFF
        self.assertIsNone(Session.accept(cfg, bob_b, bytes(bad), v["context"], my_id_json=bob_id))
        storage_key = bytes((0xAA + i) & 0xFF for i in range(32))
        tok = bytes.fromhex(v["sealed_state_token_hex"])
        blob = bytes.fromhex(v["sealed_state_hex"])
        exp = SealedStateGuard.with_expected(v["sealed_state_gen"], tok)
        ana, _ = Session.import_sealed(cfg, storage_key, blob, exp)
        ongoing = _b64(v["ongoing_envelope_b64"])
        self.assertTrue(ana.matches_header_tag(ongoing))
        o1 = ana.open(ongoing)
        self.assertEqual(o1.status, "opened")
        self.assertEqual(o1.plaintext.decode(), v["ongoing_plaintext"])
        self.assertEqual(ana.open(ongoing).status, "again")
        higher = SealedStateGuard.with_expected(v["sealed_state_gen"] + 1, tok)
        with self.assertRaises(Exception):
            Session.import_sealed(cfg, storage_key, blob, higher)

    def test_delegation_vectors(self) -> None:
        from ap2p import (
            CAP_ROOM,
            CAP_SESSION,
            RevocationStore,
            pairing_safety_number,
            verify_delegation_cert,
            verify_revocation_tombstone,
        )

        v = _load("delegation.json")
        cfg = NamespaceConfig(v["namespace"])
        self.assertEqual(
            pairing_safety_number(
                cfg,
                _b64u(v["root_ed_pub_b64url"]),
                _b64u(v["root_mldsa_pub_b64url"]),
                v["device1_link_request"],
            ),
            v["pairing_safety_number"],
        )
        info = verify_delegation_cert(cfg, v["cert1"], CAP_ROOM, now_unix_s=v["now_unix_s"])
        self.assertIsNotNone(info)
        self.assertEqual(info.root.hex, v["root_fingerprint"]["hex"])
        self.assertEqual(info.device.hex, v["device1_fingerprint"]["hex"])
        self.assertIsNone(verify_delegation_cert(cfg, v["cert1"], CAP_ROOM, now_unix_s=v["expires_at"]))
        self.assertIsNone(verify_delegation_cert(cfg, v["cert2_room_only"], CAP_SESSION, now_unix_s=v["now_unix_s"]))

        rev_fp = verify_revocation_tombstone(cfg, v["revoke_device1"])
        self.assertIsNotNone(rev_fp)
        self.assertEqual(rev_fp.hex, v["root_fingerprint"]["hex"])

        store = RevocationStore()
        self.assertTrue(store.ingest(cfg, v["revoke_device1"]))
        self.assertFalse(store.ingest(cfg, v["revoke_device1"]))
        self.assertTrue(store.is_cert_revoked(cfg, v["cert1"]))
        self.assertFalse(store.is_cert_revoked(cfg, v["cert2"]))
        self.assertTrue(store.ingest(cfg, v["revoke_floor_3"]))
        self.assertEqual(store.min_valid_serial(v["root_fingerprint"]["hex"]), 3)
        self.assertTrue(store.is_cert_revoked(cfg, v["cert2"]))
        self.assertFalse(store.ingest(cfg, v["revoke_device1"]))
        self.assertEqual(store.min_valid_serial(v["root_fingerprint"]["hex"]), 3)

        bob_b = PrivateBundle.from_seeds(
            _b64u(v["bob_kx_seed_b64url"]),
            _b64u(v["bob_xw_seed_b64url"]),
            _b64u(v["bob_mk_seed_b64url"]),
        )
        bob_id = json.dumps(v["bob_public_bundle"]["id"])
        acc = Session.accept(
            cfg,
            bob_b,
            _b64(v["session_start_envelope_b64"]),
            v["session_context"],
            my_id_json=bob_id,
            now_unix_s=v["now_unix_s"],
        )
        self.assertIsNotNone(acc)
        sess, pt = acc
        self.assertEqual(pt.decode(), "hello delegated")
        self.assertEqual(sess.safety_number_groups(), v["session_safety_number"])
        self.assertEqual(sess.peer_identity().hex, v["root_fingerprint"]["hex"])
        self.assertEqual(sess.peer_delegation().device.hex, v["device1_fingerprint"]["hex"])
        self.assertIsNone(
            Session.accept(
                cfg,
                bob_b,
                _b64(v["session_start_envelope_b64"]),
                v["session_context"],
                my_id_json=bob_id,
                now_unix_s=v["now_unix_s"],
                revocations=store,
            )
        )
        opened = ffi.ffi_open_mailbox_blob(
            cfg.raw,
            v["mailbox_room_id"],
            _b64(v["mailbox_key_b64"]),
            bytes.fromhex(v["mailbox_revoke_blob_hex"]),
            32,
        )
        self.assertIsNotNone(opened)
        parsed = json.loads(opened)
        self.assertEqual(parsed["kind"], "revoke")
        self.assertEqual(parsed["tombstone"]["rev_seq"], v["revoke_device1"]["rev_seq"])
        sess.dispose()
        bob_b.dispose()
        store.dispose()
        cfg.dispose()

    def test_sframe_media_vectors(self) -> None:
        from ap2p import (
            sframe_decode_header,
            sframe_encode_header,
            sframe_make_kid,
            sframe_split_kid,
        )

        v = _load("sframe-media.json")
        epoch = bytes.fromhex(v["epoch_hex"])
        kid_hex = sframe_make_kid(epoch, 2, 7)
        parts = sframe_split_kid(kid_hex)
        self.assertEqual(parts.epoch, epoch)
        self.assertEqual(parts.ratchet_step, 2)
        self.assertEqual(parts.stream_slot, 7)
        self.assertEqual(
            sframe_encode_header("0000000000000003", "0000000000000005").hex(),
            v["header_small_hex"],
        )
        large = sframe_encode_header(kid_hex, "0000000001000000")
        self.assertEqual(large.hex(), v["header_large_hex"])
        dec = sframe_decode_header(large)
        self.assertIsNotNone(dec)
        assert dec is not None
        self.assertEqual(dec.kid_hex, kid_hex)
        self.assertEqual(dec.ctr_hex, "0000000001000000")
        for bad in (b"\x80\x03", b"\x90\x00\x08", b"\x08\x05", b"\x09\x00\x08"):
            self.assertIsNone(sframe_decode_header(bad))
