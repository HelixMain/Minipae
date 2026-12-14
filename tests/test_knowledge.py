"""Checklist §9, second slice: knowledge ingestion and chunk retrieval with
provenance, short-term vs long-term memory, and continuity across two doors.

Offline throughout: throwaway keys, in-memory event log, no relay.

Honesty notes enforced by these tests:
* chunk hashes and document hashes are recomputed from stored bytes, never
  taken on trust;
* retrieval is lexical and chunk-level, and the eval asserts the exact
  fractions it produces (1/4, 1/2, 2/2) and the micro average, including the
  bad rows;
* a session entry never appears in long-term memory until ``promote`` is
  called, and ``close`` reports what was never promoted while writing nothing;
* two doors of one SID read identical engrams and anchors; another identity
  or namespace sees none.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import knowledge as kb  # noqa: E402
import memory_ops as mo  # noqa: E402
import minipae as m  # noqa: E402

NOW = 1_800_000_000

DOCS = {
    "docs/refund-policy.txt":
        "Refunds are processed within 30 days of an invoice dispute. A double charge is refunded in full.",
    "docs/delivery-sla.txt":
        "Delivery to the Krakow warehouse takes 5 business days. Delay claims must be filed within 48 hours.",
    "docs/invoice-guide.txt":
        "Invoice 4471 was disputed because of a double charge. The invoice guide covers corrections and credit notes.",
    "docs/onboarding.txt":
        "New warehouse staff complete onboarding in two days.",
    "docs/holiday.txt":
        "Holiday calendar 2027 includes 12 public holidays.",
    "docs/operations.txt":
        ("Forklift maintenance happens every second Tuesday and is logged by the shift lead. " * 3)
        + ("Cold storage temperature logs are recorded twice daily and reviewed by quality control. " * 3)
        + ("Safety drills run in March and September with full staff participation. " * 2),
}


def make_kb(namespace: str = "acme", log=None, sk=None, name: str = "kb-log"):
    sk = sk or secrets.token_bytes(32)
    log = log or mo.MemoryEventLog(name)
    repo = mo.EngramRepo(log, sk, clock=lambda: NOW)
    tenant = mo.Tenant(repo, namespace)
    return kb.KnowledgeBase(tenant, clock=lambda: NOW), repo, log, sk


def seed_corpus(base: kb.KnowledgeBase) -> dict:
    manifests = {}
    for source, text in DOCS.items():
        manifests[source] = base.ingest_text(source, text, created_at=NOW)
    return manifests


class ChunkingTests(unittest.TestCase):
    def test_chunking_is_deterministic_and_snapped_to_words(self):
        text = " ".join(["word"] * 300)
        first = kb.chunk_text(text, size=120, overlap=20)
        second = kb.chunk_text(text, size=120, overlap=20)
        self.assertEqual(first, second)
        self.assertGreater(len(first), 2)
        for chunk in first:
            self.assertLessEqual(len(chunk), 120)
            self.assertEqual(chunk, chunk.strip())
            self.assertFalse(chunk.startswith(" "))

    def test_chunking_validation(self):
        with self.assertRaises(ValueError):
            kb.chunk_text("x", size=0)
        with self.assertRaises(ValueError):
            kb.chunk_text("x", size=10, overlap=10)
        with self.assertRaises(ValueError):
            kb.chunk_text(None)  # type: ignore[arg-type]
        self.assertEqual(kb.chunk_text("   \n  "), [])

    def test_short_document_is_one_chunk(self):
        self.assertEqual(len(kb.chunk_text(DOCS["docs/holiday.txt"])), 1)


class IngestionTests(unittest.TestCase):
    def setUp(self):
        self.kb, self.repo, self.log, self.sk = make_kb()

    def test_chunk_hashes_are_recomputable_from_stored_bytes(self):
        manifest = self.kb.ingest_text("docs/refund-policy.txt",
                                       DOCS["docs/refund-policy.txt"], created_at=NOW)
        self.assertEqual(manifest["chunks"], 1)
        for slug, expected in zip(manifest["chunk_slugs"], manifest["chunk_sha256"]):
            stored = self.repo.get(slug)
            self.assertEqual(hashlib.sha256(stored.encode()).hexdigest(), expected)

    def test_document_hash_matches_normalised_text(self):
        manifest = self.kb.ingest_text("docs/refund-policy.txt",
                                       DOCS["docs/refund-policy.txt"], created_at=NOW)
        normalised = " ".join(DOCS["docs/refund-policy.txt"].split())
        self.assertEqual(manifest["doc_sha256"],
                         hashlib.sha256(normalised.encode()).hexdigest())

    def test_every_chunk_carries_full_provenance(self):
        manifest = seed_corpus(self.kb)["docs/operations.txt"]
        self.assertEqual(manifest["chunks"], 2)
        for index, slug in enumerate(manifest["chunk_slugs"]):
            meta = self.repo.index("acme")[slug]
            provenance = meta["provenance"]
            self.assertEqual(provenance["schema"], kb.CHUNK_SCHEMA)
            self.assertEqual(provenance["source"], "docs/operations.txt")
            self.assertEqual(provenance["doc_id"], manifest["doc_id"])
            self.assertEqual(provenance["doc_sha256"], manifest["doc_sha256"])
            self.assertEqual(provenance["chunk_index"], index)
            self.assertEqual(provenance["chunk_total"], 2)
            self.assertEqual(len(provenance["chunk_sha256"]), 64)

    def test_manifest_names_every_chunk(self):
        manifests = seed_corpus(self.kb)
        documents = self.kb.documents()
        self.assertEqual(len(documents), len(DOCS))
        for manifest in manifests.values():
            stored = json.loads(self.repo.get(manifest["manifest_slug"]))
            self.assertEqual(stored["schema"], kb.MANIFEST_SCHEMA)
            self.assertEqual(stored["chunk_slugs"], manifest["chunk_slugs"])
            self.assertEqual(stored["source"], manifest["source"])

    def test_ingest_rejects_empty_document_and_bad_source(self):
        with self.assertRaises(ValueError):
            self.kb.ingest_text("docs/empty.txt", "   ")
        with self.assertRaises(ValueError):
            self.kb.ingest_text("", "some text")

    def test_ingest_file_reads_from_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "note.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("Holiday calendar 2027 includes 12 public holidays.")
            manifest = self.kb.ingest_file(path)
            self.assertEqual(manifest["chunks"], 1)
            self.assertIn("note-txt", manifest["doc_id"])
            self.assertTrue(manifest["doc_id"].endswith(manifest["doc_sha256"][:8]))

    def test_reingest_keeps_the_same_chunk_identity(self):
        first = self.kb.ingest_text("docs/holiday.txt", DOCS["docs/holiday.txt"],
                                    created_at=NOW)
        second = self.kb.ingest_text("docs/holiday.txt", DOCS["docs/holiday.txt"],
                                     created_at=NOW + 1)
        self.assertEqual(first["doc_id"], second["doc_id"])
        self.assertEqual(first["chunk_sha256"], second["chunk_sha256"])
        self.assertEqual(len(self.kb.documents()), 1)

    def test_two_sources_with_same_text_are_two_documents(self):
        first = self.kb.ingest_text("docs/holiday.txt", DOCS["docs/holiday.txt"])
        second = self.kb.ingest_text("docs/holiday-copy.txt", DOCS["docs/holiday.txt"])
        self.assertNotEqual(first["doc_id"], second["doc_id"])
        self.assertEqual(first["doc_sha256"], second["doc_sha256"])

    def test_ingested_text_is_not_stored_in_clear(self):
        seed_corpus(self.kb)
        blob = json.dumps([ev["content"] for ev in self.log.query()])
        self.assertNotIn("Krakow warehouse takes 5 business days", blob)


class KnowledgeSearchTests(unittest.TestCase):
    def setUp(self):
        self.kb, self.repo, self.log, self.sk = make_kb()
        self.manifests = seed_corpus(self.kb)

    def _hit(self, query, **kwargs):
        hits = self.kb.search(query, **kwargs)
        self.assertTrue(hits, f"no hit for {query!r}")
        return hits[0]

    def test_hit_carries_source_and_chunk_provenance(self):
        hit = self._hit("holiday calendar")
        self.assertEqual(hit["namespace"], "acme")
        self.assertEqual(hit["source"], "docs/holiday.txt")
        self.assertEqual(hit["doc_id"], self.manifests["docs/holiday.txt"]["doc_id"])
        self.assertEqual(hit["chunk_index"], 0)
        self.assertEqual(hit["chunk_total"], 1)
        self.assertEqual(hit["chunk_sha256"],
                         hashlib.sha256(hit["value"].encode()).hexdigest())
        self.assertEqual(hit["score"], 1.0)
        self.assertEqual(hit["score_fraction"], "2/2")
        self.assertEqual(hit["source_ref"]["kind"], "nip-ae-engram")
        self.assertEqual(hit["source_ref"]["store"], "kb-log")
        self.assertEqual(hit["source_ref"]["signer_pubkey"], self.repo.agent_pubkey)
        self.assertEqual(hit["source_ref"]["event_kind"], m.KIND_AGENT_ENGRAM)
        self.assertEqual(hit["event_id"], self.repo.index("acme")[hit["slug"]]["event_id"])

    def test_hit_event_really_verifies(self):
        hit = self._hit("holiday calendar")
        event = [ev for ev in self.log.query() if ev["id"] == hit["event_id"]][0]
        self.assertTrue(m.schnorr_verify(bytes.fromhex(event["id"]),
                                         bytes.fromhex(event["pubkey"]),
                                         bytes.fromhex(event["sig"])))

    def test_scores_are_honest_partial_matches(self):
        hits = self.kb.search("invoice dispute 30 days")
        self.assertEqual(hits[0]["score_fraction"], "4/4")
        self.assertIn("1/4", {hit["score_fraction"] for hit in hits[1:]})

    def test_search_is_namespace_scoped(self):
        other_kb, _, _, _ = make_kb("globex", log=self.log, sk=self.sk, name="kb-log")
        other_kb.ingest_text("docs/globex-only.txt",
                             "Globex keeps its own refund policy separate.", created_at=NOW)
        acme_hits = self.kb.search("refund policy")
        globex_hits = other_kb.search("refund policy")
        self.assertTrue(all(h["namespace"] == "acme" for h in acme_hits))
        self.assertTrue(all(h["namespace"] == "globex" for h in globex_hits))
        self.assertEqual({h["source"] for h in globex_hits}, {"docs/globex-only.txt"})
        self.assertNotIn("docs/globex-only.txt", {h["source"] for h in acme_hits})

    def test_manifest_is_not_returned_as_a_content_hit(self):
        hits = self.kb.search("knowledge document", limit=50)
        self.assertEqual(hits, [])
        for hit in self.kb.search("warehouse", limit=50):
            self.assertNotIn("schema", hit["value"])

    def test_limit_and_empty_query(self):
        self.assertEqual(len(self.kb.search("warehouse", limit=1)), 1)
        self.assertEqual(self.kb.search("  "), [])
        with self.assertRaises(ValueError):
            self.kb.search("warehouse", limit=0)

    def test_long_document_hits_the_right_chunk(self):
        hits = self.kb.search("cold storage temperature")
        indices = {hit["chunk_index"] for hit in hits}
        self.assertTrue(indices <= {0, 1})
        self.assertTrue(all(hit["doc_id"] == self.manifests["docs/operations.txt"]["doc_id"]
                            for hit in hits))

    def test_eval_reports_exact_fractions(self):
        operations = self.manifests["docs/operations.txt"]
        fixture = kb.KnowledgeFixture(
            documents=tuple(DOCS.items()),
            queries=(
                {"query": "double charge refund", "expected": (
                    self.manifests["docs/refund-policy.txt"]["chunk_slugs"][0],
                    self.manifests["docs/invoice-guide.txt"]["chunk_slugs"][0])},
                {"query": "invoice dispute 30 days", "expected": (
                    self.manifests["docs/refund-policy.txt"]["chunk_slugs"][0],)},
                {"query": "warehouse delivery", "expected": (
                    self.manifests["docs/delivery-sla.txt"]["chunk_slugs"][0],)},
                {"query": "cold storage temperature", "expected": tuple(
                    operations["chunk_slugs"])},
                {"query": "holiday calendar", "expected": (
                    self.manifests["docs/holiday.txt"]["chunk_slugs"][0],)},
            ),
        )
        report = self.kb.evaluate(fixture, limit=10)
        rows = [(row["precision"], row["recall"]) for row in report["queries"]]
        self.assertEqual(rows, [("2/2", "2/2"), ("1/4", "1/1"), ("1/2", "1/1"),
                                ("2/2", "2/2"), ("1/1", "1/1")])
        self.assertEqual(report["micro_precision"], "7/11")
        self.assertEqual(report["micro_recall"], "7/7")
        self.assertAlmostEqual(report["micro_precision_value"], 7 / 11, places=12)
        for row in report["queries"]:
            self.assertEqual(row["missing_from_index"], [])


class TierTests(unittest.TestCase):
    def setUp(self):
        self.repo = mo.EngramRepo(mo.MemoryEventLog("tiers"), secrets.token_bytes(32),
                                  clock=lambda: NOW)
        self.acme = mo.Tenant(self.repo, "acme")
        self.session = kb.SessionMemory("session-1", clock=lambda: NOW)

    def test_session_entries_never_reach_long_term_on_their_own(self):
        self.session.put("caller.name", "Ada")
        self.session.put("caller.intent", "reschedule pickup")
        self.assertEqual(self.session.get("caller.name"), "Ada")
        self.assertEqual(self.acme.list(), {})
        self.assertEqual(self.repo.index("acme"), {})
        report = kb.assert_session_isolated(self.session, self.repo, "acme")
        self.assertTrue(report["isolated"])
        self.assertEqual(report["leaked_keys"], [])

    def test_explicit_promotion_writes_a_long_term_engram(self):
        self.session.put("caller.name", "Ada")
        event = self.session.promote(self.acme, "caller.name", slug_key="callers/ada/name",
                                     created_at=NOW)
        self.assertEqual(self.acme.get("callers/ada/name"), "Ada")
        meta = self.acme.index()["mem/acme/callers/ada/name"]
        self.assertEqual(meta["event_id"], event["id"])
        self.assertEqual(meta["provenance"]["promoted_from_session"], "session-1")
        self.assertEqual(meta["provenance"]["session_key"], "caller.name")
        self.assertEqual(self.session.unpromoted(), [])

    def test_close_reports_unpromoted_and_writes_nothing(self):
        self.session.put("scratch/a", "1")
        self.session.put("scratch/b", "2")
        self.session.promote(self.acme, "scratch/a", slug_key="notes/a", created_at=NOW)
        before = len(self.repo.store.query())
        report = self.session.close()
        self.assertEqual(report["promoted"], ["scratch/a"])
        self.assertEqual(report["unpromoted"], ["scratch/b"])
        self.assertEqual(report["dropped_entries"], 2)  # both held at close
        self.assertEqual(len(self.repo.store.query()), before)
        self.assertEqual(self.session.list(), {})
        self.assertEqual(self.acme.get("notes/a"), "1")
        self.assertIsNone(self.acme.get("notes/b"))

    def test_promote_missing_entry_fails(self):
        with self.assertRaises(KeyError):
            self.session.promote(self.acme, "nope", slug_key="notes/nope")

    def test_ttl_expiry_drops_short_term_only(self):
        clock = {"now": NOW}
        session = kb.SessionMemory("s2", clock=lambda: clock["now"], ttl_seconds=60)
        session.put("k", "v")
        session.promote(self.acme, "k", slug_key="notes/k", created_at=NOW)
        self.assertEqual(session.get("k"), "v")
        clock["now"] = NOW + 61
        self.assertIsNone(session.get("k"))
        self.assertEqual(self.acme.get("notes/k"), "v")
        with self.assertRaises(ValueError):
            kb.SessionMemory("s3", ttl_seconds=0)
        with self.assertRaises(ValueError):
            kb.SessionMemory("")

    def test_clear_only_touches_the_session(self):
        self.session.put("a", "1")
        self.session.promote(self.acme, "a", slug_key="notes/a", created_at=NOW)
        self.session.clear()
        self.assertEqual(self.session.list(), {})
        self.assertEqual(self.acme.get("notes/a"), "1")


class ContinuityTests(unittest.TestCase):
    def setUp(self):
        self.log = mo.MemoryEventLog("shared-relay")
        self.sk = secrets.token_bytes(32)
        self.repo_a = mo.EngramRepo(self.log, self.sk, clock=lambda: NOW)
        self.repo_b = mo.EngramRepo(self.log, self.sk, clock=lambda: NOW)
        self.door_a = mo.Tenant(self.repo_a, "acme")
        self.door_b = mo.Tenant(self.repo_b, "acme")
        self.door_a.put("callers/ada/name", "Ada", created_at=NOW - 10)
        self.door_a.put("callers/ada/plan", "monthly pickup", created_at=NOW - 5)

    def test_two_doors_see_the_same_long_term_memory(self):
        report = kb.continuity_proof(self.door_a, self.door_b,
                                     mo.Tenant(self.repo_a, "globex"),
                                     created_at=NOW)
        self.assertTrue(report["same_identity"])
        self.assertEqual(report["entries_a"], 2)
        self.assertEqual(report["entries_b"], 2)
        self.assertTrue(report["slugs_equal"])
        self.assertTrue(report["values_equal"])
        self.assertTrue(report["event_ids_equal"])
        self.assertTrue(report["anchors_equal"])
        self.assertTrue(report["outsider_sees_none"])
        self.assertTrue(report["continuity_ok"])

    def test_door_b_reads_what_door_a_writes_later(self):
        self.door_a.put("callers/ada/language", "en", created_at=NOW)
        self.assertEqual(self.door_b.get("callers/ada/language"), "en")
        self.assertEqual(self.door_b.index()["mem/acme/callers/ada/language"]["created_at"], NOW)

    def test_another_identity_in_the_same_store_sees_nothing(self):
        outsider_repo = mo.EngramRepo(self.log, secrets.token_bytes(32), clock=lambda: NOW)
        outsider = mo.Tenant(outsider_repo, "acme")
        report = kb.continuity_proof(self.door_a, self.door_b, outsider, created_at=NOW)
        self.assertEqual(report["outsider_entries"], 0)
        self.assertTrue(report["outsider_sees_none"])
        self.assertEqual(outsider_repo.index("acme"), {})
        self.assertIsNone(outsider_repo.get("mem/acme/callers/ada/name"))
        self.assertEqual(outsider_repo.retrieve("ada", namespace="acme"), [])

    def test_another_company_namespace_sees_none(self):
        globex = mo.Tenant(self.repo_a, "globex")
        self.assertEqual(globex.list(), {})
        self.assertEqual(globex.index(), {})
        self.assertEqual(globex.retrieve("ada"), [])
        report = kb.continuity_proof(self.door_a, self.door_b, globex, created_at=NOW)
        self.assertTrue(report["outsider_sees_none"])

    def test_mismatched_doors_are_refused(self):
        with self.assertRaises(ValueError):
            kb.continuity_proof(self.door_a, mo.Tenant(self.repo_b, "globex"),
                                mo.Tenant(self.repo_a, "globex"))
        other_identity = mo.EngramRepo(self.log, secrets.token_bytes(32), clock=lambda: NOW)
        with self.assertRaises(ValueError):
            kb.continuity_proof(self.door_a, mo.Tenant(other_identity, "acme"),
                                mo.Tenant(self.repo_a, "globex"))

    def test_continuity_holds_for_promoted_session_memory(self):
        session = kb.SessionMemory("call-round-7", clock=lambda: NOW)
        session.put("caller.phone", "+48111222333")
        session.promote(self.door_a, "caller.phone", slug_key="callers/ada/phone",
                        created_at=NOW)
        report = kb.continuity_proof(self.door_a, self.door_b,
                                     mo.Tenant(self.repo_a, "globex"), created_at=NOW)
        self.assertTrue(report["continuity_ok"])
        self.assertEqual(self.door_b.get("callers/ada/phone"), "+48111222333")


if __name__ == "__main__":
    unittest.main()
