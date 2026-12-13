"""Round 4 (SID spec §26-28, locked order 12), minipae side: memory-root
anchoring and RECOVERY proof — not just issuance.

What is proven here, offline, with throwaway keys only:

1. issuance: entries -> memory root -> agent-signed anchor -> calendar
   (OpenTimestamps-shaped) attestation; tampering any signed field, the
   manifest, the root, or the attestation breaks verification;
2. recovery from a plain recovered-entry dict: an exact reconstruction
   (any order, tombstones absent) proves ok; a missing, mismatched or
   extra entry each fail the proof and are NAMED in the report — a
   partial recovery is a failing report, never a silent success;
3. recovery from raw relay events through minipae's own read path
   (select_heads signature check -> decode_body): newest head per slug
   wins, tombstone heads read as absent, heads signed by anyone other
   than the anchored agent fail the proof as ``foreign``;
4. pins: a wrong expected agent pubkey or calendar pubkey fails, even
   when the signatures themselves are internally consistent.

Open by design (routed through Bino, not guessed here): speaking the
real OpenTimestamps wire protocol to a public calendar, and whatever
SID-side interface consumes/produces these anchors. The calendar proof
in memory_anchor.py is minipae's own format carrying the same claim an
OTS stamp makes (this anchor digest existed by this time, per this
calendar) WITHOUT claiming OTS wire interop.
"""
from __future__ import annotations

import copy
import json
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import minipae as m  # noqa: E402
import memory_anchor as ma  # noqa: E402


def _key() -> bytes:
    while True:
        k = secrets.token_bytes(32)
        if 0 < int.from_bytes(k, "big") < m.N:
            return k


ENTRIES = {
    "mem/oneagent/profile/display-name": "Ada",
    "mem/oneagent/callers/ada/preferences": "prefers morning calls",
    "mem/oneagent/promises/call-1/status": {"state": "callback booked", "at": 1762600000},
}


class _AnchorCase(unittest.TestCase):
    def setUp(self):
        self.sk = _key()
        self.pk = m.pubkey_from_secret(int.from_bytes(self.sk, "big"))
        self.cal_sk = _key()
        self.cal_pk = m.pubkey_from_secret(int.from_bytes(self.cal_sk, "big")).hex()
        self.anchor = ma.create_anchor(ENTRIES, self.sk, created_at=1762600100)
        self.proof = ma.create_calendar_proof(
            self.anchor, self.cal_sk, attested_at=1762600200
        )


class TestIssuance(_AnchorCase):
    def test_root_is_order_independent_and_tombstone_free(self):
        shuffled = dict(reversed(list(ENTRIES.items())))
        shuffled["mem/oneagent/old/deleted"] = None  # tombstone: absent memory
        self.assertEqual(ma.memory_root(shuffled), self.anchor["root"])
        self.assertEqual(ma.root_manifest(shuffled), self.anchor["manifest"])
        self.assertEqual(self.anchor["entry_count"], len(ENTRIES))

    def test_anchor_verifies_and_pins(self):
        self.assertTrue(ma.verify_anchor(self.anchor))
        self.assertTrue(
            ma.verify_anchor(self.anchor, expected_pubkey=self.pk.hex())
        )
        self.assertFalse(
            ma.verify_anchor(self.anchor, expected_pubkey="00" * 32)
        )

    def test_every_anchor_tamper_fails(self):
        slug = next(iter(self.anchor["manifest"]))
        for mutate in (
            lambda a: a.__setitem__("root", "00" * 32),
            lambda a: a["manifest"].__setitem__(slug, "00" * 32),
            lambda a: a["manifest"].__setitem__("mem/oneagent/extra/x", "11" * 32),
            lambda a: a.__setitem__("entry_count", self.anchor["entry_count"] + 1),
            lambda a: a.__setitem__("created_at", self.anchor["created_at"] + 1),
            lambda a: a.__setitem__("sig", "00" * 64),
            lambda a: a.__setitem__("pubkey", self.cal_pk),
            lambda a: a.__setitem__("manifest_sha256", "00" * 32),
            lambda a: a.__setitem__("schema", "nope"),
        ):
            bad = copy.deepcopy(self.anchor)
            mutate(bad)
            self.assertFalse(ma.verify_anchor(bad))
        self.assertFalse(ma.verify_anchor(None))
        self.assertFalse(ma.verify_anchor({"schema": ma.ANCHOR_SCHEMA}))

    def test_calendar_proof_binds_anchor_and_time(self):
        self.assertTrue(ma.verify_calendar_proof(self.proof, self.anchor))
        self.assertTrue(
            ma.verify_calendar_proof(
                self.proof, self.anchor, expected_calendar_pubkey=self.cal_pk
            )
        )
        # wrong calendar pin fails even though the signature is self-consistent
        self.assertFalse(
            ma.verify_calendar_proof(
                self.proof, self.anchor, expected_calendar_pubkey="00" * 32
            )
        )
        for mutate in (
            lambda p: p.__setitem__("attested_at", self.proof["attested_at"] - 1),
            lambda p: p.__setitem__("anchor_root", "00" * 32),
            lambda p: p.__setitem__("anchor_digest", "00" * 32),
            lambda p: p.__setitem__("sig", "00" * 64),
            lambda p: p.__setitem__("calendar_pubkey", self.pk.hex()),
        ):
            bad = copy.deepcopy(self.proof)
            mutate(bad)
            self.assertFalse(ma.verify_calendar_proof(bad, self.anchor))
        # a proof minted for one anchor does not attest another memory
        other = ma.create_anchor(
            {"mem/oneagent/profile/display-name": "Grace"}, self.sk,
            created_at=1762600100,
        )
        self.assertFalse(ma.verify_calendar_proof(self.proof, other))

    def test_no_attestation_for_a_bogus_anchor(self):
        bad = copy.deepcopy(self.anchor)
        bad["root"] = "00" * 32
        with self.assertRaises(ValueError):
            ma.create_calendar_proof(bad, self.cal_sk)

    def test_invalid_slug_refused_at_issuance(self):
        with self.assertRaises(ValueError):
            ma.create_anchor({"mem/UPPER/bad": "x"}, self.sk)


class TestRecoveryFromDict(_AnchorCase):
    def test_exact_reconstruction_proves_ok_through_json(self):
        # anchor + proof survive a JSON round-trip (exported bundle shape),
        # recovered entries arrive in a different order with a tombstone
        anchor = json.loads(json.dumps(self.anchor))
        proof = json.loads(json.dumps(self.proof))
        recovered = dict(reversed(list(ENTRIES.items())))
        recovered["mem/oneagent/old/deleted"] = None
        rep = ma.recover(
            recovered, anchor, proof,
            expected_agent_pubkey=self.pk.hex(),
            expected_calendar_pubkey=self.cal_pk,
        )
        self.assertTrue(rep["ok"], rep)
        self.assertTrue(rep["anchor_valid"])
        self.assertTrue(rep["calendar_valid"])
        self.assertEqual(rep["root"], rep["anchored_root"])
        self.assertEqual(rep["recovered"], sorted(ENTRIES))
        self.assertEqual(rep["missing"], [])
        self.assertEqual(rep["mismatched"], [])
        self.assertEqual(rep["extra"], [])

    def test_missing_entry_fails_and_is_named(self):
        recovered = dict(ENTRIES)
        gone = recovered.pop("mem/oneagent/callers/ada/preferences")
        self.assertTrue(gone)
        rep = ma.recover(recovered, self.anchor, self.proof)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["missing"], ["mem/oneagent/callers/ada/preferences"])

    def test_mismatched_value_fails_and_is_named(self):
        recovered = dict(ENTRIES)
        recovered["mem/oneagent/profile/display-name"] = "Mallory"
        rep = ma.recover(recovered, self.anchor, self.proof)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["mismatched"], ["mem/oneagent/profile/display-name"])
        self.assertNotEqual(rep["root"], rep["anchored_root"])

    def test_extra_entry_fails_and_is_named(self):
        recovered = dict(ENTRIES)
        recovered["mem/oneagent/unexpected/x"] = "smuggled"
        rep = ma.recover(recovered, self.anchor, self.proof)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["extra"], ["mem/oneagent/unexpected/x"])

    def test_bad_pins_and_bad_calendar_fail_even_on_exact_entries(self):
        rep = ma.recover(
            ENTRIES, self.anchor, self.proof, expected_agent_pubkey="00" * 32
        )
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["anchor_valid"])
        bad_proof = copy.deepcopy(self.proof)
        bad_proof["attested_at"] += 1
        rep = ma.recover(ENTRIES, self.anchor, bad_proof)
        self.assertFalse(rep["ok"])
        self.assertFalse(rep["calendar_valid"])

    def test_empty_memory_anchors_and_recovers(self):
        anchor = ma.create_anchor({}, self.sk, created_at=1762600100)
        self.assertEqual(anchor["entry_count"], 0)
        rep = ma.recover({}, anchor)
        self.assertTrue(rep["ok"], rep)
        rep = ma.recover({"mem/oneagent/x/y": "not in the empty anchor"}, anchor)
        self.assertFalse(rep["ok"])


class TestRecoveryFromEvents(_AnchorCase):
    def setUp(self):
        super().setUp()
        self.owner_sk = _key()
        self.owner_pk = m.pubkey_from_secret(int.from_bytes(self.owner_sk, "big"))
        self.kc = m.conversation_key(self.sk, self.owner_pk)

    def _event(self, slug, value, *, sk=None, created_at=None):
        ev = m.build_event(
            slug, {"slug": slug, "value": value}, sk or self.sk, self.owner_pk
        )
        if created_at is not None:  # re-sign at a chosen time (head ordering)
            ev["created_at"] = created_at
            ev["id"] = m.event_id(ev)
            ev["sig"] = m.schnorr_sign(
                bytes.fromhex(ev["id"]),
                int.from_bytes(sk or self.sk, "big"),
                secrets.token_bytes(32),
            ).hex()
        return ev

    def test_events_reconstruct_and_prove_recovery(self):
        # a stale head for one slug (older value) must lose to the newest
        name_slug = "mem/oneagent/profile/display-name"
        events = [
            self._event(name_slug, "Old Name", created_at=1762600000),
            self._event(name_slug, "Ada", created_at=1762600300),
            self._event("mem/oneagent/callers/ada/preferences",
                        "prefers morning calls"),
            self._event("mem/oneagent/promises/call-1/status",
                        {"state": "callback booked", "at": 1762600000}),
            # a tombstone head for a slug that is not in the anchor
            self._event("mem/oneagent/old/deleted", None),
        ]
        rep = ma.recover_from_events(
            events, self.kc, self.anchor, self.proof,
            expected_agent_pubkey=self.pk.hex(),
            expected_calendar_pubkey=self.cal_pk,
        )
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["foreign"], [])
        self.assertEqual(
            ma.entries_from_events(events, self.kc, expected_pubkey=self.pk.hex()),
            ENTRIES,
        )

    def test_missing_event_fails_and_is_named(self):
        events = [self._event(s, v) for s, v in ENTRIES.items()
                  if not s.endswith("display-name")]
        rep = ma.recover_from_events(events, self.kc, self.anchor, self.proof)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["missing"], ["mem/oneagent/profile/display-name"])

    def test_tampered_event_value_fails_as_mismatched(self):
        events = [
            self._event(s, "Mallory" if s.endswith("display-name") else v)
            for s, v in ENTRIES.items()
        ]
        rep = ma.recover_from_events(events, self.kc, self.anchor, self.proof)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["mismatched"], ["mem/oneagent/profile/display-name"])

    def test_foreign_signer_head_fails_the_proof(self):
        events = [self._event(s, v) for s, v in ENTRIES.items()]
        foreign = self._event(
            "mem/oneagent/callers/ada/preferences", "prefers morning calls",
            sk=_key(),
        )
        rep = ma.recover_from_events(
            events + [foreign], self.kc, self.anchor, self.proof
        )
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["foreign"], [foreign["id"]])


class TestExternalRoot(_AnchorCase):
    """Option A (Bino-routed SID decision; export shape published in
    sid-memory-adapters 1a673f6): the anchor signs SID's namespace_root
    + index manifest verbatim. Minipae never recomputes SID's Merkle
    fold and never byte-compares the two roots. Shape exactly:
    {namespace_root: 64-hex, ns_id: 16-hex, count: int,
     entries: {slug: {d_tag: 64-hex, content_hash: 64-hex}}} slug-sorted,
    live engrams only; content_hash = sha256(sealed stored blob)."""

    def setUp(self):
        super().setUp()
        self.owner_pk = m.pubkey_from_secret(int.from_bytes(_key(), "big"))
        self.kc = m.conversation_key(self.sk, self.owner_pk)
        self.events = [
            m.build_event(s, {"slug": s, "value": v}, self.sk, self.owner_pk)
            for s, v in ENTRIES.items()
        ]
        self.index = ma.external_index_from_events(
            self.events, self.kc, expected_pubkey=self.pk.hex()
        )
        self.assertEqual(sorted(self.index), sorted(ENTRIES))
        # a SID-style root: any 64-hex digest; minipae must not recompute it
        self.namespace_root = __import__("hashlib").sha256(b"sid-root-seed").hexdigest()
        self.ns_id = "0123456789abcdef"
        self.payload = {
            "namespace_root": self.namespace_root,
            "ns_id": self.ns_id,
            "count": len(self.index),
            "entries": {s: dict(self.index[s]) for s in sorted(self.index)},
        }
        self.ext_anchor = ma.create_external_anchor(
            self.payload, self.sk, created_at=1762600100
        )
        self.ext_proof = ma.create_calendar_proof(
            self.ext_anchor, self.cal_sk, attested_at=1762600200
        )

    def test_external_anchor_signs_sid_root_verbatim_and_verifies(self):
        a = self.ext_anchor
        self.assertEqual(a["schema"], ma.EXTERNAL_ANCHOR_SCHEMA)
        self.assertEqual(a["mode"], "external")
        self.assertEqual(a["root"], self.namespace_root)
        self.assertEqual(a["namespace_root"], self.namespace_root)
        self.assertEqual(a["index"], self.index)
        self.assertEqual(a["ns_id"], self.ns_id)
        self.assertEqual(a["count"], len(ENTRIES))
        self.assertEqual(a["entry_count"], len(ENTRIES))
        # the two roots differ by construction and are never equal-compared
        self.assertNotEqual(a["root"], self.anchor["root"])
        self.assertTrue(ma.verify_anchor(a))
        self.assertTrue(ma.verify_anchor(a, expected_pubkey=self.pk.hex()))
        self.assertFalse(ma.verify_anchor(a, expected_pubkey="00" * 32))
        # minipae calendar proof still binds it (minipae format only; it
        # must never be copied into a SID cert time.ots_proof claim)
        self.assertTrue(ma.verify_calendar_proof(self.ext_proof, a))
        self.assertNotIn("ots_proof", json.dumps(self.ext_proof))

    def test_external_tampers_fail(self):
        slug = next(iter(self.ext_anchor["index"]))
        for mutate in (
            lambda a: a.__setitem__("root", "00" * 32),
            lambda a: a.__setitem__("namespace_root", "00" * 32),
            lambda a: a["index"].__setitem__(
                slug, {**a["index"][slug], "content_hash": "00" * 32}),
            lambda a: a["index"].__setitem__(
                "mem/oneagent/extra/x",
                {"d_tag": "11" * 32, "content_hash": "22" * 32}),
            lambda a: a.__setitem__("entry_count", a["entry_count"] + 1),
            lambda a: a.__setitem__("ns_id", "fedcba9876543210"),
            lambda a: a.__setitem__("count", a["count"] + 1),
            lambda a: a.__setitem__("created_at", a["created_at"] + 1),
            lambda a: a.__setitem__("sig", "00" * 64),
            lambda a: a.__setitem__("pubkey", self.cal_pk),
            lambda a: a.__setitem__("index_sha256", "00" * 32),
            lambda a: a.__setitem__("mode", "internal"),
            lambda a: a.__setitem__("schema", ma.ANCHOR_SCHEMA),
        ):
            bad = copy.deepcopy(self.ext_anchor)
            mutate(bad)
            self.assertFalse(ma.verify_anchor(bad), bad)

    def test_malformed_or_partial_external_input_fails_closed(self):
        slug0 = sorted(self.index)[0]
        good_entry = self.payload["entries"][slug0]
        def P(entries, **kw):
            d = {"namespace_root": self.namespace_root, "ns_id": self.ns_id,
                 "count": len(entries) if isinstance(entries, dict) else 1,
                 "entries": entries}
            d.update(kw)
            return d
        bad_payloads = [
            P({}, namespace_root="xyz"),
            P({}, namespace_root="00" * 16),
            {"namespace_root": self.namespace_root},  # unstamped: no entries/ns_id/count
            {"entries": {}},  # unstamped: no root
            {k: v for k, v in self.payload.items() if k != "ns_id"},
            {k: v for k, v in self.payload.items() if k != "count"},
            {**self.payload, "surprise": 1},
            P(self.payload["entries"], count=len(self.index) + 1),  # count lie
            P(self.payload["entries"], count=True),
            P(self.payload["entries"], count="3"),
            P(self.payload["entries"], ns_id="xyz"),
            P(self.payload["entries"], ns_id="00" * 16),  # 32 hex, not 16
            P(self.payload["entries"], ns_id=1234567890123456),
            # old guessed list shape is NOT the published SID shape
            P([{"slug": slug0, **good_entry}]),
            P({slug0: {**good_entry, "content_hash": "zz" * 32}}),
            P({slug0: {k: v for k, v in good_entry.items() if k != "d_tag"}}),
            P({"mem/UPPER/bad": good_entry}),
            P({slug0: {**good_entry, "extra_key": "11" * 32}}),
            "not-a-payload",
        ]
        for p in bad_payloads:
            with self.assertRaises(ValueError, msg=repr(p)):
                ma.create_external_anchor(p, self.sk)
        # create_anchor: partial or mixed external input refuses
        with self.assertRaises(ValueError):
            ma.create_anchor(None, self.sk, external_root=self.namespace_root)
        with self.assertRaises(ValueError):
            ma.create_anchor(None, self.sk, external_index=self.index)
        with self.assertRaises(ValueError):
            ma.create_anchor(ENTRIES, self.sk, external_root=self.namespace_root,
                             external_index=self.index)
        with self.assertRaises(ValueError):
            ma.create_anchor(None, self.sk)

    def test_uppercase_hex_is_normalised_not_accepted_verbatim(self):
        payload = copy.deepcopy(self.payload)
        payload["namespace_root"] = payload["namespace_root"].upper()
        a = ma.create_external_anchor(payload, self.sk, created_at=1762600100)
        self.assertEqual(a["namespace_root"], self.namespace_root)
        self.assertTrue(ma.verify_anchor(a))

    def test_recover_external_index_exact_and_named_failures(self):
        anchor = json.loads(json.dumps(self.ext_anchor))
        proof = json.loads(json.dumps(self.ext_proof))
        rep = ma.recover_external_index(
            self.index, anchor, proof,
            expected_agent_pubkey=self.pk.hex(),
            expected_calendar_pubkey=self.cal_pk)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["mode"], "external")
        self.assertFalse(rep["root_recomputed"])
        self.assertEqual(rep["recovered"], sorted(ENTRIES))
        # recover() dispatches on the external schema too
        self.assertTrue(ma.recover(dict(self.index), anchor, proof)["ok"])
        # missing
        partial = dict(self.index)
        partial.pop("mem/oneagent/profile/display-name")
        rep = ma.recover_external_index(partial, anchor)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["missing"], ["mem/oneagent/profile/display-name"])
        # mismatched content_hash and d_tag are both named by slug
        for field in ("content_hash", "d_tag"):
            tampered = copy.deepcopy(self.index)
            slug = "mem/oneagent/profile/display-name"
            tampered[slug] = {**tampered[slug], field: "00" * 32}
            rep = ma.recover_external_index(tampered, anchor)
            self.assertFalse(rep["ok"], field)
            self.assertEqual(rep["mismatched"], [slug], field)
        # extra
        extra = dict(self.index)
        extra["mem/oneagent/unexpected/x"] = {
            "d_tag": "11" * 32, "content_hash": "22" * 32}
        rep = ma.recover_external_index(extra, anchor)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["extra"], ["mem/oneagent/unexpected/x"])
        # malformed recovered input fails closed, never silently ok
        rep = ma.recover_external_index({"mem/oneagent/profile/display-name": "Ada"}, anchor)
        self.assertFalse(rep["ok"])
        self.assertIn("malformed", rep)

    def test_plaintext_cannot_recover_against_external_anchor(self):
        rep = ma.recover(ENTRIES, self.ext_anchor)
        self.assertFalse(rep["ok"], rep)
        self.assertEqual(rep["recovered"], [])
        self.assertIn("content_hash", rep["error"])
        # and an external index cannot recover against the internal anchor
        with self.assertRaises(ValueError):
            ma.recover_external_index(self.index, self.anchor)

    def test_recover_from_events_against_external_anchor(self):
        rep = ma.recover_from_events(
            self.events, self.kc, self.ext_anchor, self.ext_proof,
            expected_agent_pubkey=self.pk.hex(),
            expected_calendar_pubkey=self.cal_pk)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["foreign"], [])
        # tampered value changes the sealed content -> mismatched by slug
        # (only that one event is rebuilt: sealed blobs are stored, not
        # re-encrypted, and encryption is randomised per build)
        tampered = list(self.events)
        for i, ev in enumerate(tampered):
            body = m.decode_body(ev, self.kc)
            if body.get("slug", "").endswith("display-name"):
                tampered[i] = m.build_event(
                    body["slug"], {"slug": body["slug"], "value": "Mallory"},
                    self.sk, self.owner_pk)
        rep = ma.recover_from_events(tampered, self.kc, self.ext_anchor)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["mismatched"], ["mem/oneagent/profile/display-name"])
        # missing event -> missing by slug
        rep = ma.recover_from_events(self.events[:-1], self.kc, self.ext_anchor)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["missing"], [sorted(ENTRIES)[-1]])
        # foreign signer -> named event id, proof fails
        foreign = m.build_event(
            "mem/oneagent/profile/display-name",
            {"slug": "mem/oneagent/profile/display-name", "value": "Ada"},
            _key(), self.owner_pk)
        rep = ma.recover_from_events(
            self.events + [foreign], self.kc, self.ext_anchor)
        self.assertFalse(rep["ok"])
        self.assertEqual(rep["foreign"], [foreign["id"]])

    def test_sid_aligned_index_entry_for_entry(self):
        # SID adjudication (probe-proven): same d_tag formula/domain,
        # different key by construction; content_hash over the inner
        # sealed value, never the NIP-44 envelope.
        import hashlib as _hl, hmac as _hm
        ns_key = _key()  # stand-in for SID namespace_key (HMAC-derived SID-side)
        self.assertNotEqual(ns_key, self.kc)
        idx = ma.external_index_from_events(
            self.events, self.kc, expected_pubkey=self.pk.hex(),
            dtag_key=ns_key)
        expected = {
            s: {"d_tag": _hm.new(ns_key, b"agent-memory/v1/d-tag\x00" + s.encode(), _hl.sha256).hexdigest(),
                "content_hash": _hl.sha256(str(v).encode()).hexdigest()}
            for s, v in ENTRIES.items()}
        self.assertEqual(idx, expected)
        # content_hash is the inner value's hash, NOT sha256(ev["content"])
        ev0 = next(e for e in self.events
                   if m.decode_body(e, self.kc)["slug"] == "mem/oneagent/profile/display-name")
        slug = "mem/oneagent/profile/display-name"
        self.assertEqual(idx[slug]["content_hash"],
                         _hl.sha256(str(ENTRIES[slug]).encode()).hexdigest())
        self.assertNotEqual(idx[slug]["content_hash"],
                            _hl.sha256(ev0["content"].encode()).hexdigest())
        # d_tag under the DECODE key differs (the old one-key behaviour),
        # content_hash is key-independent
        idx_kc = ma.external_index_from_events(
            self.events, self.kc, expected_pubkey=self.pk.hex())
        for s in ENTRIES:
            self.assertEqual(idx_kc[s]["d_tag"], m.d_tag(s, self.kc))
            self.assertNotEqual(idx_kc[s]["d_tag"], idx[s]["d_tag"])
            self.assertEqual(idx_kc[s]["content_hash"], idx[s]["content_hash"])
        # a second, wrong dtag_key changes d_tags only
        idx_wrong = ma.external_index_from_events(
            self.events, self.kc, expected_pubkey=self.pk.hex(),
            dtag_key=_key())
        for s in ENTRIES:
            self.assertNotEqual(idx_wrong[s]["d_tag"], idx[s]["d_tag"])
            self.assertEqual(idx_wrong[s]["content_hash"], idx[s]["content_hash"])
        # fail closed on a malformed dtag_key
        for bad_key in (b"", "not-bytes", 1234):
            with self.assertRaises(ValueError, msg=repr(bad_key)):
                ma.external_index_from_events(self.events, self.kc, dtag_key=bad_key)

    def test_recover_from_events_with_sid_dtag_key(self):
        # a SID-shaped anchor (namespace_key d_tags, inner-value hashes)
        # recovers from raw events only when decode and d_tag keys split
        import hashlib as _hl
        ns_key = _key()
        sid_index = ma.external_index_from_events(
            self.events, self.kc, expected_pubkey=self.pk.hex(),
            dtag_key=ns_key)
        payload = {"namespace_root": _hl.sha256(b"sid-root-seed").hexdigest(),
                   "ns_id": self.ns_id, "count": len(sid_index),
                   "entries": sid_index}
        anchor = ma.create_external_anchor(payload, self.sk, created_at=1762600100)
        self.assertTrue(ma.verify_anchor(anchor))
        rep = ma.recover_from_events(self.events, self.kc, anchor, dtag_key=ns_key)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual(rep["recovered"], sorted(ENTRIES))
        # without the split, every slug mismatches on d_tag (named, fail-closed)
        rep = ma.recover_from_events(self.events, self.kc, anchor)
        self.assertFalse(rep["ok"], rep)
        self.assertEqual(rep["mismatched"], sorted(ENTRIES))
        # wrong dtag_key likewise; bad key refuses outright
        rep = ma.recover_from_events(self.events, self.kc, anchor, dtag_key=_key())
        self.assertFalse(rep["ok"], rep)
        self.assertEqual(rep["mismatched"], sorted(ENTRIES))
        with self.assertRaises(ValueError):
            ma.recover_from_events(self.events, self.kc, anchor, dtag_key=b"")
        # and tampering the inner value still mismatches by slug
        tampered = list(self.events)
        for i, ev in enumerate(tampered):
            body = m.decode_body(ev, self.kc)
            if body.get("slug", "").endswith("display-name"):
                tampered[i] = m.build_event(
                    body["slug"], {"slug": body["slug"], "value": "Mallory"},
                    self.sk, self.owner_pk)
        rep = ma.recover_from_events(tampered, self.kc, anchor, dtag_key=ns_key)
        self.assertFalse(rep["ok"], rep)
        self.assertEqual(rep["mismatched"], ["mem/oneagent/profile/display-name"])

    def test_empty_external_index_anchors_and_recovers(self):
        # SID empty-namespace semantics: root = sha256("sidmem/empty-root")
        import hashlib as _hl
        empty_root = _hl.sha256(b"sidmem/empty-root").hexdigest()
        a = ma.create_external_anchor(
            {"namespace_root": empty_root, "ns_id": self.ns_id,
             "count": 0, "entries": {}}, self.sk)
        self.assertEqual(a["entry_count"], 0)
        self.assertEqual(a["count"], 0)
        self.assertEqual(a["ns_id"], self.ns_id)
        self.assertTrue(ma.verify_anchor(a))
        self.assertTrue(ma.recover_external_index({}, a)["ok"])
        self.assertTrue(ma.recover_from_events([], self.kc, a)["ok"])

    def test_recover_from_full_sid_export_payload(self):
        # recovery accepts SID's exact anchor_export shape, not just a
        # bare index, and a foreign ns_id / lying count fail closed
        rep = ma.recover_external_index(self.payload, self.ext_anchor)
        self.assertTrue(rep["ok"], rep)
        foreign = copy.deepcopy(self.payload)
        foreign["ns_id"] = "fedcba9876543210"
        rep = ma.recover_external_index(foreign, self.ext_anchor)
        self.assertFalse(rep["ok"], rep)
        self.assertIn("ns_id", rep.get("malformed", ""))
        lying = copy.deepcopy(self.payload)
        lying["count"] = lying["count"] + 1
        rep = ma.recover_external_index(lying, self.ext_anchor)
        self.assertFalse(rep["ok"], rep)
        self.assertIn("malformed", rep)

    def test_create_anchor_extracts_ns_id_from_full_payload(self):
        a = ma.create_anchor(None, self.sk,
                             external_root=self.namespace_root,
                             external_index=self.payload)
        self.assertEqual(a["ns_id"], self.ns_id)
        self.assertEqual(a["count"], len(ENTRIES))
        self.assertTrue(ma.verify_anchor(a))
        with self.assertRaises(ValueError):
            ma.create_anchor(None, self.sk,
                             external_root=self.namespace_root,
                             external_index=self.payload,
                             ns_id="fedcba9876543210")

    def test_legacy_external_anchor_without_ns_id_still_verifies(self):
        # anchors minted under the pre-publication shape (943f2fa) carry
        # no ns_id/count binding and must keep verifying
        a = ma.create_anchor(None, self.sk,
                             external_root=self.namespace_root,
                             external_index=self.index)
        self.assertIsNone(a["ns_id"])
        self.assertTrue(ma.verify_anchor(a))
        self.assertTrue(ma.recover_external_index(self.index, a)["ok"])


if __name__ == "__main__":
    unittest.main()
