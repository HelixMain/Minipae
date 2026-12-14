"""OpenTimestamps *wire* interop for minipae anchor digests (round 4 closure).

What is proven here:

* offline, always: the OTS binary format minipae sends and receives is
  parsed exactly — a frozen response captured from a real public calendar
  (a.pool) round-trips to the original bytes, its attestation chain
  recomputes from the submitted digest, and a hand-built proof (two
  attestations, two ops) round-trips too. Malformed proofs fail closed:
  trailing garbage, truncation, unknown op tag, a repeated op, a bad
  pending URI, an unsupported keccak op, an invalid digest.
* offline, always: a failed wire exchange is reported (ok False + the exact
  error), never raised, so a caller can record the endpoint failure; an
  anchor that does not verify is refused before any digest is submitted.
* live, only with NIPAE_OTS_LIVE=1: a fresh digest is POSTed to real
  calendars and at least one must return a digest-rooted proof that
  round-trips. This is skipped by default because it depends on the network.

HARD RULE: a proof obtained here must never be copied into a SID
certificate ``time.ots_proof`` / ``anchored=true`` claim, and a pending
calendar attestation is not an "anchored in Bitcoin" claim. This module
attests minipae's own anchor digest only.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import memory_anchor as ma  # noqa: E402
import ots_calendar as ots  # noqa: E402

# A real a.pool.opentimestamps.org /digest response for this exact digest,
# captured 2026-12-14. Frozen so the offline tests cover the real wire bytes.
VECTOR_DIGEST = hashlib.sha256(b"minipae-ots-vector-2026-12-14").digest()
VECTOR_BLOB = bytes.fromhex(
    "f008554312aaeb5a283b08f01020cf971c77615c140538cd3c2bac222608f020cb867d4b"
    "b98a786be3a852d86b5ec5921b522db2c31467a126fe092d9dce504b08f12035692326"
    "089dfe54fc9462edaf759459b9a5b9411bf336c90faf57c75a6d238108f1046b1f7824"
    "f0086205a9f89fb91d980083dfe30d2ef90c8e2e2d68747470733a2f2f616c6963652e"
    "6274632e63616c656e6461722e6f70656e74696d657374616d70732e6f7267"
)
# Reference (python-opentimestamps) agreement for that blob: the pending
# attestation commits to this message and names this calendar.
VECTOR_ATT_MSG = (
    "6b1f7824109d3192934003f28e54307bb913f89d92fc937d73e198a6a10bc33a0fc2"
    "f2f56205a9f89fb91d98"
)
VECTOR_ATT_URI = "https://alice.btc.calendar.opentimestamps.org"


def _pending(tag_uri: str) -> bytes:
    payload = ots.encode_varbytes(tag_uri.encode())
    return b"\x00" + ots.TAG_PENDING + ots.encode_varbytes(payload)


def _build_synthetic(digest: bytes) -> bytes:
    """Two ops (append, sha256) and two attestations at the leaf."""
    nonce = bytes.fromhex("0011223344556677")
    bitcoin = b"\x00" + ots.TAG_BITCOIN + ots.encode_varbytes(ots.encode_varuint(880000))
    pending = _pending("https://bob.btc.calendar.opentimestamps.org")
    # canonical order inside a node is tag-sorted: bitcoin (05..) < pending (83..)
    return (b"\xf0" + ots.encode_varbytes(nonce) + b"\x08"
            + b"\xff" + bitcoin + pending)


class OtsOffline(unittest.TestCase):
    def test_real_calendar_response_roundtrips(self):
        tree = ots.parse_timestamp(VECTOR_BLOB, VECTOR_DIGEST)
        self.assertEqual(ots.serialize_timestamp(tree), VECTOR_BLOB)

    def test_real_calendar_attestation_matches_reference_implementation(self):
        tree = ots.parse_timestamp(VECTOR_BLOB, VECTOR_DIGEST)
        found = ots.all_attestations(tree)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["kind"], "pending")
        self.assertEqual(found[0]["uri"], VECTOR_ATT_URI)
        self.assertEqual(found[0]["msg"], VECTOR_ATT_MSG)

    def test_synthetic_two_attestations_roundtrip(self):
        blob = _build_synthetic(VECTOR_DIGEST)
        tree = ots.parse_timestamp(blob, VECTOR_DIGEST)
        self.assertEqual(ots.serialize_timestamp(tree), blob)
        kinds = {a["kind"] for a in ots.all_attestations(tree)}
        self.assertEqual(kinds, {"pending", "bitcoin"})
        bitcoin = next(a for a in ots.all_attestations(tree) if a["kind"] == "bitcoin")
        self.assertEqual(bitcoin["height"], 880000)

    def test_wrong_root_digest_still_parses_but_attests_other_message(self):
        blob = _build_synthetic(VECTOR_DIGEST)
        other = ots.parse_timestamp(blob, bytes.fromhex("11" * 32))
        self.assertEqual(ots.serialize_timestamp(other), blob)
        self.assertNotEqual(
            {a["msg"] for a in ots.all_attestations(other)},
            {a["msg"] for a in ots.all_attestations(ots.parse_timestamp(blob, VECTOR_DIGEST))},
        )

    def test_trailing_garbage_fails_closed(self):
        with self.assertRaises(ots.CalendarError):
            ots.parse_timestamp(VECTOR_BLOB + b"\x00", VECTOR_DIGEST)

    def test_truncation_fails_closed(self):
        with self.assertRaises(ots.CalendarError):
            ots.parse_timestamp(VECTOR_BLOB[:-3], VECTOR_DIGEST)
        with self.assertRaises(ots.CalendarError):
            ots.parse_timestamp(b"", VECTOR_DIGEST)

    def test_unknown_op_tag_fails_closed(self):
        with self.assertRaises(ots.CalendarError):
            ots.parse_timestamp(b"\xee" + _pending(VECTOR_ATT_URI), VECTOR_DIGEST)

    def test_repeated_op_fails_closed(self):
        blob = b"\xff" + b"\x08" + b"\x08" + _pending(VECTOR_ATT_URI)
        with self.assertRaises(ots.CalendarError):
            ots.parse_timestamp(blob, VECTOR_DIGEST)

    def test_bad_pending_uri_fails_closed(self):
        payload = ots.encode_varbytes(b"https://example.org/?q=1")
        blob = b"\x00" + ots.TAG_PENDING + ots.encode_varbytes(payload)
        with self.assertRaises(ots.CalendarError):
            ots.parse_timestamp(blob, VECTOR_DIGEST)

    def test_trailing_payload_in_attestation_fails_closed(self):
        payload = ots.encode_varbytes(b"https://example.org") + b"\x00"
        blob = b"\x00" + ots.TAG_PENDING + ots.encode_varbytes(payload)
        with self.assertRaises(ots.CalendarError):
            ots.parse_timestamp(blob, VECTOR_DIGEST)

    def test_keccak_op_is_named_unsupported(self):
        blob = b"\x67" + _pending(VECTOR_ATT_URI)
        with self.assertRaises(ots.CalendarError) as ctx:
            ots.parse_timestamp(blob, VECTOR_DIGEST)
        self.assertIn("keccak256", str(ctx.exception))

    def test_digest_validation(self):
        for bad in ["zz", "00" * 31, b"\x00" * 31, 5, None]:
            with self.assertRaises(ots.CalendarError):
                ots.submit_digest(bad, "http://127.0.0.1:1/digest", timeout=0.2)

    def test_unreachable_calendar_is_reported_not_raised(self):
        result = ots.submit_digest(VECTOR_DIGEST, "http://127.0.0.1:1/digest", timeout=0.5)
        self.assertFalse(result["ok"])
        self.assertIsNone(result["http_status"])
        self.assertIsNotNone(result["error"])
        self.assertFalse(result["roundtrip"])

    def test_invalid_anchor_is_never_submitted(self):
        anchor = ma.create_anchor({"mem/x/a": "v"}, secrets.token_bytes(32))
        tampered = dict(anchor, root="00" * 32)
        with self.assertRaises(ValueError):
            ots.stamp_anchor(tampered, "http://127.0.0.1:1/digest", timeout=0.5)

    def test_valid_anchor_digest_is_what_gets_submitted(self):
        anchor = ma.create_anchor({"mem/x/a": "v"}, secrets.token_bytes(32))
        result = ots.stamp_anchor(anchor, "http://127.0.0.1:1/digest", timeout=0.5)
        self.assertEqual(result["digest"], ma._anchor_digest(anchor).hex())
        self.assertFalse(result["ok"])


@unittest.skipUnless(ots.live_enabled(), f"live calendar probe; set {ots.LIVE_ENV}=1")
class OtsLive(unittest.TestCase):
    def test_real_calendar_accepts_anchor_digest_and_proof_roundtrips(self):
        anchor = ma.create_anchor({"mem/ots/live": "probe"}, secrets.token_bytes(32))
        digest = ma._anchor_digest(anchor).hex()
        results = ots.stamp_anchor_calendars(anchor, timeout=45.0)
        for result in results:
            print(f"\n[ots-live] {result['calendar']} -> ok={result['ok']} "
                  f"http={result['http_status']} bytes={result['bytes']} "
                  f"roundtrip={result['roundtrip']} "
                  f"pending={result['pending_uri']} error={result['error']}")
        ok = [r for r in results if r["ok"] and r["roundtrip"]]
        self.assertTrue(ok, f"no calendar accepted digest {digest}: {results}")
        self.assertTrue(any(r["pending_uri"] for r in ok))


if __name__ == "__main__":
    unittest.main()
