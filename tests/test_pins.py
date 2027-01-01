import asyncio
import base64
import json
import struct
import unittest
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

from ap2p.pins import (
    BlobReceiver,
    BlobSender,
    PinClient,
    PinEndpoint,
    _pin_transfer_timeout,
    cidv1_from_base32,
    cidv1_raw_from_bytes,
    cidv1_to_base32,
    decode_ap2f_frame,
    encode_ap2f_frame,
    pack_encrypted_blob_to_car,
    unpack_and_decrypt_car,
    verify_blob_merkle_proof,
    verify_blob_plaintext,
)

_LOCAL_VEC = Path(__file__).resolve().parents[1] / "spec" / "vectors" / "blob-merkle.json"
VEC_PATH = (
    _LOCAL_VEC
    if _LOCAL_VEC.is_file()
    else Path(__file__).resolve().parents[3] / "spec" / "vectors" / "blob-merkle.json"
)


def _make_fake_server(token: str):
    cars: dict[str, bytes] = {}
    blocks: dict[str, bytes] = {}
    state = {"corrupt_next": False}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send(self, code: int, ct: str, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            if self.path == "/pin-credentials":
                self._send(200, "application/json", json.dumps({"token": token, "ttl": 3600}).encode())
                return
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send(401, "application/json", b"{}")
                return
            if self.path.startswith("/pins/v1/car/"):
                d = cars.get("root")
                if d is None:
                    self._send(404, "application/json", b"{}")
                    return
                if state["corrupt_next"]:
                    state["corrupt_next"] = False
                    ba = bytearray(d)
                    ba[-1] ^= 0xFF
                    d = bytes(ba)
                self._send(200, "application/vnd.ipld.car", d)
                return
            if self.path.startswith("/pins/v1/blocks/"):
                cid = self.path[len("/pins/v1/blocks/"):]
                d = blocks.get(cid)
                if d is None:
                    self._send(404, "application/json", b"{}")
                else:
                    self._send(200, "application/octet-stream", d)
                return
            self._send(404, "application/json", b"{}")

        def do_POST(self):
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send(401, "application/json", b"{}")
                return
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n)
            if self.path == "/pins/v1/car":
                cars["root"] = body
                self._send(201, "application/json", b"{}")
                return
            self._send(404, "application/json", b"{}")

        def do_PUT(self):
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send(401, "application/json", b"{}")
                return
            n = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(n)
            if self.path.startswith("/pins/v1/blocks/"):
                blocks[self.path[len("/pins/v1/blocks/"):]] = body
                self._send(201, "application/json", b"{}")
                return
            self._send(404, "application/json", b"{}")

        def do_HEAD(self):
            if self.headers.get("Authorization") != f"Bearer {token}":
                self.send_response(401)
                self.end_headers()
                return
            if self.path.startswith("/pins/v1/blocks/"):
                cid = self.path[len("/pins/v1/blocks/"):]
                self.send_response(200 if cid in blocks else 404)
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_DELETE(self):
            if self.headers.get("Authorization") != f"Bearer {token}":
                self._send(401, "application/json", b"{}")
                return
            cars.pop("root", None)
            self._send(200, "application/json", b"{}")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, state, f"http://127.0.0.1:{srv.server_address[1]}"


class PinsTests(unittest.TestCase):
    def test_blob_merkle_vectors(self):
        v = json.loads(VEC_PATH.read_text())
        pt = bytes.fromhex(v["plaintext_hex"])
        desc, car = pack_encrypted_blob_to_car(pt, v["key_b64url"], v["chunk_size"])
        self.assertEqual(desc, v["descriptor"])
        self.assertEqual(len(car), v["car_len"])
        self.assertEqual(unpack_and_decrypt_car(car, desc), pt)
        self.assertTrue(verify_blob_plaintext(desc, pt))
        self.assertFalse(verify_blob_plaintext(desc, bytes(len(pt))))

        cid = cidv1_raw_from_bytes(b"ap2p-merkle-vector")
        self.assertEqual(cid.hex(), v["sample_raw_cid_hex"])
        self.assertEqual(cidv1_to_base32(cid), v["sample_raw_cid_base32"])
        self.assertEqual(cidv1_from_base32(v["sample_raw_cid_base32"]), cid)

        ct1 = base64.b64decode(v["chunk_1_ct_b64"])
        proof1 = bytes.fromhex(v["chunk_1_proof_hex"])
        mr = v["merkle_root_b64url"]
        root = base64.urlsafe_b64decode(mr + "=" * ((4 - len(mr) % 4) % 4))
        self.assertTrue(verify_blob_merkle_proof(ct1, proof1, root))
        self.assertFalse(verify_blob_merkle_proof(b"bad", proof1, root))

        f = decode_ap2f_frame(bytes.fromhex(v["ap2f_sample_hex"]))
        self.assertIsNotNone(f)
        self.assertEqual(f.kind, 3)
        self.assertEqual(f.index, 1)
        self.assertEqual(f.total, 3)
        self.assertEqual(f.target_peer, "0f1e2d3c4b5a69788796a5b4c3d2e1f0")

    def test_pin_client_failover_and_ap2f_resume(self):
        s1, st1, u1 = _make_fake_server("p1")
        s2, _st2, u2 = _make_fake_server("p2")
        try:
            async def run():
                client = PinClient(endpoints=[PinEndpoint(u1), PinEndpoint(u2)])
                data = bytes((i * 23 + 9) & 0xFF for i in range(20_000))
                desc = await client.put_blob(data, 4096)
                st1["corrupt_next"] = True
                got = await client.get_blob(desc)
                self.assertEqual(got, data)
                cid = await client.put_block(b"py-blk")
                self.assertTrue(await client.has_block(cid))
                self.assertEqual(await client.get_block(cid), b"py-blk")
                await client.delete_pin(desc["cid"])
                with self.assertRaises(ValueError):
                    PinClient("http://abc.onion")

                alice = "a" * 32
                bob = "b" * 32
                mallory = "c" * 32
                sender = BlobSender(bob, data, 4096, 3)
                recv = BlobReceiver(bob)
                offer = sender.offer_frame()
                r0, _ = recv.handle_frame(alice, offer)
                win = sender.handle_frame(bob, r0[0])
                self.assertEqual(len(win), 3)
                forged = bytearray(win[0])
                forged[-1] ^= 1
                self.assertEqual(recv.handle_frame(alice, bytes(forged))[0], [])
                self.assertEqual(recv.handle_frame(mallory, win[0])[0], [])
                recv.handle_frame(alice, win[0])
                resume = recv.resume_request(sender.transfer_id_hex)
                q = list(sender.handle_frame(bob, resume))
                done_id = None
                while q:
                    frame = q.pop(0)
                    acks, done = recv.handle_frame(alice, frame)
                    if done:
                        done_id = done
                    for a in acks:
                        q.extend(sender.handle_frame(bob, a))
                self.assertEqual(done_id, sender.transfer_id_hex)
                got_stream = recv.take_completed(sender.transfer_id_hex)
                self.assertEqual(got_stream, data)
                self.assertTrue(verify_blob_plaintext(sender.descriptor, got_stream))
                for bad in (b"[]", b"null"):
                    bad_offer = encode_ap2f_frame(0x01, b"\x77" * 16, 0, 1, bob, bad)
                    self.assertEqual(recv.handle_frame(alice, bad_offer)[0], [])
                sw = BlobSender(bob, data, 4096, 3)
                total = (len(data) + 4095) // 4096
                fake_ack = encode_ap2f_frame(0x04, sw.transfer_id, total, total, alice, struct.pack(">I", total))
                self.assertEqual(sw.handle_frame(bob, fake_ack), [])
                rr = encode_ap2f_frame(0x02, sw.transfer_id, 0, total, alice, struct.pack(">II", 0, total))
                self.assertEqual(len(sw.handle_frame(bob, rr)), 3)

            asyncio.run(run())
        finally:
            s1.shutdown()
            s2.shutdown()
            s1.server_close()
            s2.server_close()

    def test_pin_transfer_timeout_scaling(self):
        self.assertEqual(_pin_transfer_timeout(-1), 45.0)
        self.assertEqual(_pin_transfer_timeout(0), 45.0)
        self.assertEqual(_pin_transfer_timeout(1), 45.0)
        self.assertEqual(_pin_transfer_timeout(30 * 65_536), 45.0)
        self.assertEqual(_pin_transfer_timeout(30 * 65_536 + 1), 46.0)
        self.assertEqual(_pin_transfer_timeout(32 * 1024 * 1024), 527.0)
        self.assertEqual(_pin_transfer_timeout(64 * 1024 * 1024), 1039.0)


if __name__ == "__main__":
    unittest.main()
