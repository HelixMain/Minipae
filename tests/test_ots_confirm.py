"""OTS confirmation: poll a pending attestation to a verified Bitcoin block.

Two layers are proven here:

* offline and always: a synthetic Bitcoin block (header + txids) is built
  locally, an OTS proof is placed over its merkle root, and confirmation is
  granted only when the header hashes to the block hash, the header's merkle
  field equals the root recomputed from the txids, and the proof message
  equals that root. Tampering the header digest, the txids, the block hash
  or the proof message each fails verification with the failing check named.
  A proof with no Bitcoin attestation stays ``unconfirmed``, and polling a
  calendar with no upgrade yet reports ``pending`` with ``anchored: False``.
* live, only with NIPAE_OTS_LIVE=1: a frozen real upgrade captured from
  alice's calendar (height 980089) is verified against the real block API,
  and a freshly submitted digest is polled once and must stay pending.
"""
from __future__ import annotations

import hashlib
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ots_calendar as ots  # noqa: E402

# Frozen real upgrade from https://alice.btc.calendar.opentimestamps.org for
# the demo commitment below; captured 2026-12-14 (966 bytes, height 980089).
REAL_MSG = ("6b1f7824109d3192934003f28e54307bb913f89d92fc937d73e198a6a10bc33a0f"
            "c2f2f56205a9f89fb91d98")
REAL_PROOF = bytes.fromhex(
    "08f120ef9a96dfdbc3a5807bc38146714993bfc60b7b4bde1b88039b8c7dc51785ede008f1206066196b2bf29117e2ff167c4fee3fcdb3b48a22039fffa888a5933c4b9715d108f120c1196988bf4c1d02ab2436a2a9a1e4463f729f2325dfd4"
    "c0abd06a9b1ac979de08f1200ec24f07ea493b841c12dd66d7b87f2f92e820daa3cb5f3298f67727278b83f508f120dda9e0068aca6403d84ccc178ab56bb825414dd46a11a01feb63051a42fbb96708f120dd2a38d58f0ad8a6c6d6ae730923"
    "761779757074d18f3c492ef286fd5d5b70c608f120ad53a6efd27a95e62dd7b489b6b353f4243f6a1d4cea92f3ef372c710c99f01f08f02084bb2a4f7db895956afaa5739783cc717ef1703138be7ed755e4fe2e81b8bdd208f12094af5cfb63"
    "268f06a955e6df96e705075db74c8fa0149beb28fdc80495b83afb08f02041096bac3f2f1298d56ae70ac03af9e80f5c39b43f768049750d5157810b77ac08f020dc550cb903d4b1ddf9f22ba814951c692ecaf08999e5bd4f98380a9c299c0e"
    "3908f159010000000182b103326e8999d391a0cdfb1deadf713b6ec5aedc0ed39c3631bd832327897a0000000000feffffff023abf02000000000016001463935ed8d6f31136e18119f5f1ddb3926e6fdc310000000000000000226a20f00477"
    "f40e000808f0206575bc524842732af1b5116e543e173ef114a708ad008faa384c5993738c099a0808f120c7c733e3c872452c0eb7bb35eca2df68cfb3f122a6cd54e2a610b5405091cf2b0808f0201a7191658bc2821c603ec50e48d3fbcd31"
    "aef6151ed7e6686e0feb04450daf050808f120704d64c4b1b646d776ec6e532811421b3c17f00d37d20f190d7154dd6aa210c40808f0206a60890c97652c47ea7e59a4f2bb421572052b0e9b9a1fdcdc9a965d36c65f6e0808f120f0c9523d2d"
    "9440daf96cce48a6366d04d1160fd68fed68c6b30e61cf1fac10ab0808f02008bca9e3fd8d5fc1a06ffe4d8a1caed5e7e90cd58db4bda886922a554be51c520808f020f2a101947469f41a9a3ecef973fff6d6c8950789e6f27feebdea17b18a"
    "f952eb0808f0207d1b076726689a89bb4b45b8100111757f05c39b7e605e7957df7fea07963b610808f02025f4301054d2f4538af9b2a44acac7e8ce5adec32c26f5168eb6abb3d9829a530808f020ca42eb167768ff84e183cdecc3ecbabe76"
    "6a449812356b7bd78ca6b7aedc57cb0808f020c5e89362fc7e89815fc27f0ae9f2b10f6f36b83b9475aa70859661a2945fa7570808f020a4158e7dcafe7250bbaa0eb9da28fa29c5c81e9361f95a6ff997bf02a9a080760808000588960d73d7"
    "190103f9e83b"
)
REAL_HEIGHT = 980089
REAL_BLOCK_HASH = "00000000000000000000a76cd0b7d35b95c0ef1e819943acbc3a7e2d13ba6cfe"

def build_block(txids: list[str], *, height: int = 800_000,
                timestamp: int = 1_700_000_000) -> dict:
    """A synthetic block whose header commits to the merkle root of txids."""
    root = ots.merkle_root(txids)
    header = bytearray(80)
    header[0:4] = (2).to_bytes(4, "little")
    header[4:36] = bytes.fromhex("11" * 32)      # previous block hash
    header[36:68] = root                          # merkle root field
    header[68:72] = int(timestamp).to_bytes(4, "little")
    header[72:76] = (0x1D00FFFF).to_bytes(4, "little")
    header[76:80] = (42).to_bytes(4, "little")
    raw = bytes(header)
    return {
        "height": height,
        "block_hash": ots.sha256d(raw)[::-1].hex(),
        "header": raw.hex(),
        "txids": list(txids),
    }


def bitcoin_proof(msg: bytes, height: int) -> bytes:
    return b"\x00" + ots.TAG_BITCOIN + ots.encode_varbytes(ots.encode_varuint(height))


def pending_proof(uri: str = "https://alice.btc.calendar.opentimestamps.org") -> bytes:
    payload = ots.encode_varbytes(uri.encode())
    return b"\x00" + ots.TAG_PENDING + ots.encode_varbytes(payload)


def fake_fetch(block: dict):
    def fetch(height: int) -> dict:
        if int(height) != block["height"]:
            raise KeyError(f"no block at height {height}")
        return block
    return fetch


TXIDS = [
    "aa" * 32,
    "bb" * 32,
    "cc" * 32,
    "dd" * 32,
    "ee" * 32,
]


class MerkleAndHeaderTests(unittest.TestCase):
    def test_merkle_root_matches_bitcoin_construction(self):
        self.assertEqual(len(ots.merkle_root(["11" * 32])), 32)
        pair = ots.sha256d(bytes.fromhex("11" * 32)[::-1] * 2)
        self.assertEqual(ots.merkle_root(["11" * 32, "11" * 32]), pair)
        with self.assertRaises(ots.CalendarError):
            ots.merkle_root([])

    def test_odd_leaf_count_duplicates_last(self):
        root_odd = ots.merkle_root(TXIDS)
        root_even = ots.merkle_root(TXIDS + [TXIDS[-1]])
        self.assertEqual(root_odd, root_even)

    def test_synthetic_block_is_self_consistent(self):
        block = build_block(TXIDS)
        raw = bytes.fromhex(block["header"])
        self.assertEqual(len(raw), 80)
        self.assertEqual(ots.sha256d(raw)[::-1].hex(), block["block_hash"])
        self.assertEqual(raw[36:68], ots.merkle_root(TXIDS))


class ConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.block = build_block(TXIDS)
        self.root = ots.merkle_root(TXIDS).hex()
        self.proof = bitcoin_proof(bytes.fromhex(self.root), self.block["height"])

    def test_confirmed_only_with_real_merkle_check(self):
        report = ots.parse_confirmation(self.proof, self.root,
                                        fetch_block=fake_fetch(self.block))
        self.assertEqual(report["state"], "confirmed")
        self.assertTrue(report["verified"])
        checks = report["verification"]
        self.assertTrue(checks["header_hash_ok"])
        self.assertTrue(checks["merkle_ok"])
        self.assertTrue(checks["msg_matches_root"])
        self.assertEqual(checks["height"], self.block["height"])
        self.assertEqual(checks["block_hash"], self.block["block_hash"])

    def test_tampered_header_digest_fails(self):
        block = dict(self.block)
        raw = bytearray(bytes.fromhex(block["header"]))
        raw[40] ^= 0x01  # inside the merkle field
        block["header"] = bytes(raw).hex()
        report = ots.parse_confirmation(self.proof, self.root, fetch_block=fake_fetch(block))
        self.assertEqual(report["state"], "unconfirmed")
        self.assertFalse(report["verified"])
        self.assertFalse(report["verification"]["header_hash_ok"])
        self.assertFalse(report["verification"]["merkle_ok"])
        self.assertTrue(report["verification"]["reasons"])

    def test_tampered_block_hash_fails(self):
        block = dict(self.block, block_hash="00" * 32)
        report = ots.parse_confirmation(self.proof, self.root, fetch_block=fake_fetch(block))
        self.assertFalse(report["verified"])
        self.assertIn("header hashes to", " ".join(report["verification"]["reasons"]))

    def test_tampered_txids_fail_merkle_check(self):
        block = dict(self.block, txids=TXIDS[:-1] + ["ff" * 32])
        report = ots.parse_confirmation(self.proof, self.root, fetch_block=fake_fetch(block))
        self.assertFalse(report["verified"])
        self.assertTrue(report["verification"]["header_hash_ok"])
        self.assertFalse(report["verification"]["merkle_ok"])
        self.assertIn("merkle", " ".join(report["verification"]["reasons"]))

    def test_proof_over_another_message_fails(self):
        other = ots.merkle_root(["99" * 32]).hex()
        proof = bitcoin_proof(bytes.fromhex(other), self.block["height"])
        report = ots.parse_confirmation(proof, other, fetch_block=fake_fetch(self.block))
        self.assertFalse(report["verified"])
        self.assertFalse(report["verification"]["msg_matches_root"])

    def test_pending_only_proof_is_unconfirmed(self):
        report = ots.parse_confirmation(pending_proof(), self.root,
                                        fetch_block=fake_fetch(self.block))
        self.assertEqual(report["state"], "unconfirmed")
        self.assertFalse(report["has_bitcoin_attestation"])
        self.assertTrue(report["pending"])

    def test_block_fetch_failure_is_reported(self):
        report = ots.parse_confirmation(self.proof, self.root,
                                        fetch_block=fake_fetch(build_block(TXIDS, height=1)))
        self.assertFalse(report["verified"])
        self.assertIn("block fetch failed", " ".join(report["verification"]["reasons"]))

    def test_malformed_proof_bytes_raise(self):
        with self.assertRaises(ots.CalendarError):
            ots.parse_confirmation(self.proof[:-5], self.root, fetch_block=fake_fetch(self.block))


class PollingTests(unittest.TestCase):
    def setUp(self):
        self.block = build_block(TXIDS)
        self.root = ots.merkle_root(TXIDS).hex()
        self.confirmed_proof = bitcoin_proof(bytes.fromhex(self.root), self.block["height"])

    @staticmethod
    def _upgrade(body: bytes, status: int = 200) -> dict:
        return {"calendar": "wss://calendar.example", "msg": "x", "ok": True,
                "http_status": status, "pending": False, "body": body, "error": None}

    def test_pending_until_calendar_upgrades(self):
        pending = {"calendar": "c", "msg": "x", "ok": True, "http_status": 404,
                   "pending": True, "body": b"Pending confirmation in Bitcoin blockchain",
                   "error": None}
        report = ots.poll_confirmation(self.root, "https://calendar.example",
                                       fetch_upgrade_fn=lambda *a, **k: pending)
        self.assertEqual(report["state"], "pending")
        self.assertFalse(report["anchored"])

    def test_poll_reports_error_on_wire_failure(self):
        failure = {"calendar": "c", "msg": "x", "ok": False, "http_status": 500,
                   "pending": False, "body": b"", "error": "HTTP 500 Internal Server Error"}
        report = ots.poll_confirmation(self.root, "https://calendar.example",
                                       fetch_upgrade_fn=lambda *a, **k: failure)
        self.assertEqual(report["state"], "error")
        self.assertFalse(report["anchored"])
        self.assertIn("500", report["error"])

    def test_poll_confirms_after_pending(self):
        pending = {"calendar": "c", "msg": "x", "ok": True, "http_status": 404,
                   "pending": True, "body": b"", "error": None}
        replies = iter([pending, self._upgrade(self.confirmed_proof)])
        report = ots.poll_confirmation(self.root, "https://calendar.example",
                                       attempts=3, interval=0,
                                       fetch_upgrade_fn=lambda *a, **k: next(replies),
                                       fetch_block=fake_fetch(self.block))
        self.assertEqual(report["state"], "confirmed")
        self.assertTrue(report["anchored"])
        self.assertEqual(report["attempts"], 2)
        self.assertEqual(report["height"], self.block["height"])

    def test_upgrade_without_bitcoin_attestation_stays_unconfirmed(self):
        report = ots.poll_confirmation(self.root, "https://calendar.example",
                                       fetch_upgrade_fn=lambda *a, **k: self._upgrade(
                                           pending_proof()))
        self.assertEqual(report["state"], "unconfirmed")
        self.assertFalse(report["anchored"])

    def test_attempts_must_be_positive(self):
        with self.assertRaises(ValueError):
            ots.poll_confirmation(self.root, "https://calendar.example", attempts=0)


@unittest.skipUnless(ots.live_enabled(), f"live block/calendar checks; set {ots.LIVE_ENV}=1")
class LiveConfirmationTests(unittest.TestCase):
    def test_frozen_real_upgrade_verifies_against_real_block(self):
        report = ots.parse_confirmation(REAL_PROOF, REAL_MSG)
        print("\n[ots-confirm-live] state:", report["state"],
              "height:", report.get("height"),
              "checks:", {k: report["verification"][k] for k in
                          ("header_hash_ok", "merkle_ok", "msg_matches_root")})
        self.assertEqual(report["state"], "confirmed")
        self.assertTrue(report["verified"])
        self.assertEqual(report["height"], REAL_HEIGHT)
        self.assertEqual(report["verification"]["block_hash"], REAL_BLOCK_HASH)
        self.assertTrue(report["verification"]["merkle_ok"])

    def test_fresh_digest_polls_as_pending_never_anchored(self):
        digest = hashlib.sha256(b"minipae-ots-confirm-live-probe").hexdigest()
        submitted = ots.submit_digest(digest, "https://a.pool.opentimestamps.org/digest")
        self.assertTrue(submitted["ok"])
        tree = ots.parse_timestamp(bytes.fromhex(submitted["proof"]),
                                   bytes.fromhex(digest))
        msg = ots.all_attestations(tree)[0]["msg"]
        report = ots.poll_confirmation(msg, submitted["pending_uri"], attempts=1)
        print("\n[ots-confirm-live] pending state:", report["state"],
              "http:", report.get("http_status"))
        self.assertEqual(report["state"], "pending")
        self.assertFalse(report["anchored"])


if __name__ == "__main__":
    unittest.main()
