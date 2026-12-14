"""Checklist §9, minipae side: retention, deletion proof, export/restore,
retrieval with provenance, and tenant isolation.

Everything runs offline against an in-memory event log; no relay, no keys
beyond throwaway ones generated per test.

Honesty notes that the tests enforce, not just assert by prose:
* retention only deletes when explicitly applied, and minipae's built-in
  90-day / 500-entry policy is labelled a default;
* a deleted value is unreachable from get/list/index/retrieve, its NIP-09
  request references the original event ids, and no stored event ever holds
  the plaintext;
* an export is encrypted unless a caller explicitly opts into plaintext, and
  a restore reproduces a byte-identical anchor;
* retrieval precision/recall are asserted as exact fractions, including the
  ones below 1 (2/3, 1/2) — no rounding up;
* a tenant cannot read, write, delete, list or retrieve another namespace's
  engrams, and a second agent identity in the same store reads nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import memory_anchor as ma  # noqa: E402
import memory_ops as mo  # noqa: E402
import minipae as m  # noqa: E402
from shared_namespace import NamespaceDenied  # noqa: E402

NOW = 1_800_000_000


def make_repo(**kwargs):
    sk = secrets.token_bytes(32)
    log = mo.MemoryEventLog("test-log")
    return mo.EngramRepo(log, sk, clock=lambda: NOW, **kwargs), sk, log


class RetentionPolicyTests(unittest.TestCase):
    def test_default_is_documented_and_not_a_user_ruling(self):
        self.assertEqual(mo.DEFAULT_POLICY.max_age_seconds, 90 * 86400)
        self.assertEqual(mo.DEFAULT_POLICY.max_entries, 500)
        self.assertIn("default", mo.EngramRepo.__doc__ or "")

    def test_policy_requires_at_least_one_limit(self):
        with self.assertRaises(ValueError):
            mo.RetentionPolicy()
        with self.assertRaises(ValueError):
            mo.RetentionPolicy(max_age_seconds=0)
        with self.assertRaises(ValueError):
            mo.RetentionPolicy(max_entries=-1)

    def test_nothing_expires_until_applied(self):
        repo, _, _ = make_repo()
        repo.put("mem/acme/old/note", "very old", created_at=NOW - 400 * 86400)
        self.assertIn("mem/acme/old/note", repo.index("acme"))
        report = repo.apply_retention("acme")
        self.assertEqual(report["expired_by_age"], ["mem/acme/old/note"])
        self.assertNotIn("mem/acme/old/note", repo.index("acme"))
        self.assertEqual(repo.get("mem/acme/old/note"), None)

    def test_age_limit_keeps_fresh_entries(self):
        repo, _, _ = make_repo()
        repo.put("mem/acme/fresh/note", "new", created_at=NOW - 10 * 86400)
        repo.put("mem/acme/stale/note", "old", created_at=NOW - 100 * 86400)
        report = repo.apply_retention(
            "acme", policy=mo.RetentionPolicy(max_age_seconds=30 * 86400), now=NOW)
        self.assertEqual(report["expired_by_age"], ["mem/acme/stale/note"])
        self.assertEqual(report["remaining"], ["mem/acme/fresh/note"])

    def test_count_limit_expires_oldest_first(self):
        repo, _, _ = make_repo()
        for i in range(4):
            repo.put(f"mem/acme/batch/{i}", f"v{i}", created_at=NOW - 1000 + i)
        report = repo.apply_retention(
            "acme", policy=mo.RetentionPolicy(max_entries=2), now=NOW)
        self.assertEqual(report["expired_by_count"], ["mem/acme/batch/0", "mem/acme/batch/1"])
        self.assertEqual(report["remaining"], ["mem/acme/batch/2", "mem/acme/batch/3"])
        self.assertEqual(len(report["deleted"]), 2)
        self.assertTrue(all(d["trigger"] == "count" for d in report["deleted"]))

    def test_per_namespace_policy_override(self):
        repo, _, _ = make_repo(policies={"acme": mo.RetentionPolicy(max_entries=1)})
        repo.put("mem/acme/a/1", "x", created_at=NOW - 5)
        repo.put("mem/acme/a/2", "y", created_at=NOW - 4)
        repo.put("mem/globex/b/1", "z", created_at=NOW - 10_000)
        self.assertEqual(repo.policy_for("acme").max_entries, 1)
        self.assertEqual(repo.policy_for("globex"), mo.DEFAULT_POLICY)
        report = repo.apply_retention("acme", now=NOW)
        self.assertEqual(report["expired_by_count"], ["mem/acme/a/1"])
        self.assertIn("mem/globex/b/1", repo.index("globex"))
        self.assertIn("mem/globex/b/1", repo.list_namespace("globex"))

    def test_retention_is_namespace_scoped(self):
        repo, _, _ = make_repo()
        repo.put("mem/acme/x/a", "x", created_at=NOW - 400 * 86400)
        repo.put("mem/globex/x/a", "y", created_at=NOW - 400 * 86400)
        repo.apply_retention("acme", now=NOW)
        self.assertEqual(repo.get("mem/acme/x/a"), None)
        self.assertEqual(repo.get("mem/globex/x/a"), "y")


class DeletionProofTests(unittest.TestCase):
    def setUp(self):
        self.repo, _, self.log = make_repo()
        self.slug = "mem/acme/support/refund-policy"
        self.secret = "refund within 30 days on invoice errors"
        self.repo.put(self.slug, self.secret, created_at=NOW - 100)
        self.repo.put(self.slug, self.secret + " (rev 2)", created_at=NOW - 50)
        self.report = self.repo.delete(self.slug, reason="gdpr-request", created_at=NOW)

    def test_plaintext_is_never_stored_in_clear(self):
        for ev in self.log.query():
            self.assertNotIn(self.secret, ev["content"])

    def test_deleted_value_is_unreachable_everywhere(self):
        self.assertIsNone(self.repo.get(self.slug))
        self.assertNotIn(self.slug, self.repo.index("acme"))
        self.assertNotIn(self.slug, self.repo.list_namespace("acme"))
        self.assertEqual(self.repo.retrieve("refund policy", namespace="acme"), [])

    def test_nip09_requests_reference_every_original_event(self):
        original_ids = [ev["id"] for ev in self.log.query()
                        if ev["kind"] == m.KIND_AGENT_ENGRAM
                        and ev["id"] != self.report["tombstone_id"]]
        self.assertEqual(self.report["referenced_count"], 2)
        self.assertEqual(sorted(self.report["referenced_event_ids"]), sorted(original_ids))
        deletion_event = [ev for ev in self.log.query()
                          if ev["id"] == self.report["deletion_event_id"]][0]
        self.assertEqual(deletion_event["kind"], 5)
        self.assertEqual({t[1] for t in deletion_event["tags"] if t[0] == "e"},
                         set(original_ids))

    def test_deletion_event_is_not_mistaken_for_a_head(self):
        dtag = m.d_tag(self.slug, self.repo._kc)
        head = self.repo.heads()[dtag]
        self.assertEqual(head["kind"], m.KIND_AGENT_ENGRAM)
        self.assertEqual(head["id"], self.report["tombstone_id"])

    def test_verify_deleted_reports_state_and_caveat(self):
        report = self.repo.verify_deleted(self.slug)
        self.assertTrue(report["deleted"])
        self.assertFalse(report["in_index"])
        self.assertIsNone(report["readable_value"])
        self.assertEqual(report["tombstone_id"], self.report["tombstone_id"])
        self.assertEqual(len(report["nip09_request_ids"]), 1)
        self.assertEqual(report["historical_events_still_held"], 3)  # 2 puts + tombstone
        self.assertIn("NIP-09", report["caveat"])

    def test_delete_of_absent_slug_is_an_honest_tombstone(self):
        report = self.repo.delete("mem/acme/never/existed", reason="cleanup", created_at=NOW)
        self.assertEqual(report["referenced_count"], 0)
        self.assertTrue(self.repo.verify_deleted("mem/acme/never/existed")["deleted"])

    def test_reenlog_after_delete_is_a_new_live_head(self):
        self.repo.put(self.slug, "fresh value", created_at=NOW + 1)
        self.assertEqual(self.repo.get(self.slug), "fresh value")
        self.assertFalse(self.repo.verify_deleted(self.slug)["deleted"])


class ExportRestoreTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.sk, _ = make_repo()
        self.repo.put("mem/acme/support/refund-policy", "refund within 30 days",
                      created_at=NOW - 500)
        self.repo.put("mem/acme/support/invoice-dispute", "invoice 4471 double charge",
                      created_at=NOW - 400)

    def test_export_is_encrypted_and_self_describing(self):
        env = self.repo.export_namespace("acme", passphrase="correct horse battery",
                                         created_at=NOW)
        self.assertEqual(env["schema"], mo.EXPORT_SCHEMA)
        self.assertEqual(env["namespace"], "acme")
        self.assertEqual(env["agent_pubkey"], self.repo.agent_pubkey)
        self.assertEqual(env["owner_pubkey"], self.repo.owner_pubkey)
        self.assertEqual(env["count"], 2)
        self.assertEqual(env["cipher"]["alg"], "nip44-v2")
        self.assertEqual(env["cipher"]["kdf"], "pbkdf2-sha256")
        self.assertEqual(env["cipher"]["iterations"], mo.PBKDF2_ITERATIONS)
        self.assertTrue(ma.verify_anchor(env["anchor"]))
        self.assertNotIn("refund within 30 days", json.dumps(env["payload"]))
        self.assertNotIn("refund within 30 days", json.dumps(env["anchor"]))

    def test_export_requires_a_passphrase_unless_explicitly_plaintext(self):
        with self.assertRaises(ValueError):
            self.repo.export_namespace("acme")
        with self.assertRaises(ValueError):
            self.repo.export_namespace("acme", passphrase="short")
        plain = self.repo.export_namespace("acme", allow_plaintext=True, created_at=NOW)
        self.assertIsNone(plain["cipher"])
        self.assertIn("refund within 30 days", plain["payload"])  # dev-only leak
        fresh = mo.EngramRepo(mo.MemoryEventLog("dev"), self.sk, clock=lambda: NOW)
        result = fresh.restore_export(plain, expect_namespace="acme")
        self.assertEqual(result["restored"], 2)
        self.assertTrue(result["anchor_match"])

    def test_restore_into_fresh_store_matches_byte_for_byte(self):
        env = self.repo.export_namespace("acme", passphrase="correct horse battery",
                                         created_at=NOW)
        fresh_log = mo.MemoryEventLog("fresh")
        fresh = mo.EngramRepo(fresh_log, self.sk, clock=lambda: NOW + 10_000)
        result = fresh.restore_export(env, passphrase="correct horse battery",
                                      store=fresh_log, expect_namespace="acme")
        self.assertEqual(result["restored"], 2)
        self.assertTrue(result["anchor_verified"])
        self.assertTrue(result["anchor_match"])
        self.assertEqual(result["anchor"], env["anchor"])
        self.assertEqual(fresh.list_namespace("acme"), self.repo.list_namespace("acme"))
        self.assertEqual(mo._canonical(result["anchor"]), mo._canonical(env["anchor"]))

    def test_restored_engrams_are_signed_and_readable(self):
        env = self.repo.export_namespace("acme", passphrase="correct horse battery",
                                         created_at=NOW)
        fresh_log = mo.MemoryEventLog("fresh")
        fresh = mo.EngramRepo(fresh_log, self.sk, clock=lambda: NOW)
        fresh.restore_export(env, passphrase="correct horse battery", store=fresh_log)
        for ev in fresh_log.query():
            self.assertTrue(m.schnorr_verify(bytes.fromhex(ev["id"]),
                                             bytes.fromhex(ev["pubkey"]),
                                             bytes.fromhex(ev["sig"])))
        self.assertEqual(fresh.get("mem/acme/support/refund-policy"),
                         "refund within 30 days")

    def test_wrong_passphrase_and_tampering_fail_closed(self):
        env = self.repo.export_namespace("acme", passphrase="correct horse battery",
                                         created_at=NOW)
        fresh = mo.EngramRepo(mo.MemoryEventLog("fresh"), self.sk, clock=lambda: NOW)
        with self.assertRaises(Exception):
            fresh.restore_export(env, passphrase="wrong horse battery")
        tampered = dict(env, payload_sha256="00" * 32)
        with self.assertRaises(ValueError):
            fresh.restore_export(tampered, passphrase="correct horse battery")

    def test_wrong_namespace_or_identity_is_refused(self):
        env = self.repo.export_namespace("acme", passphrase="correct horse battery",
                                         created_at=NOW)
        other_sk = secrets.token_bytes(32)
        other = mo.EngramRepo(mo.MemoryEventLog("other"), other_sk, clock=lambda: NOW)
        with self.assertRaises(ValueError):
            other.restore_export(env, passphrase="correct horse battery")
        same = mo.EngramRepo(mo.MemoryEventLog("same"), self.sk, clock=lambda: NOW)
        with self.assertRaises(ValueError):
            same.restore_export(env, passphrase="correct horse battery",
                                expect_namespace="globex")

    def test_export_carries_only_its_namespace(self):
        self.repo.put("mem/globex/support/refund-policy", "globex refunds 14 days",
                      created_at=NOW - 300)
        env = self.repo.export_namespace("acme", passphrase="correct horse battery",
                                         created_at=NOW)
        self.assertEqual(env["count"], 2)
        with self.assertRaises(ValueError):
            env["namespace"] = "globex"
            self.repo.restore_export(env, passphrase="correct horse battery")

    def test_anchor_aux_is_reproducible(self):
        entries = {"mem/acme/a": "1", "mem/acme/b": "2"}
        first = ma.create_anchor(entries, self.sk, created_at=NOW, aux=b"\x00" * 32)
        second = ma.create_anchor(entries, self.sk, created_at=NOW, aux=b"\x00" * 32)
        self.assertEqual(first, second)
        self.assertTrue(ma.verify_anchor(first))
        random_one = ma.create_anchor(entries, self.sk, created_at=NOW)
        random_two = ma.create_anchor(entries, self.sk, created_at=NOW)
        self.assertNotEqual(random_one["sig"], random_two["sig"])
        self.assertTrue(ma.verify_anchor(random_one) and ma.verify_anchor(random_two))
        with self.assertRaises(ValueError):
            ma.create_anchor(entries, self.sk, aux=b"\x00" * 31)


class RetrievalProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.repo, _, _ = make_repo()
        mo.EVAL_FIXTURE.seed(self.repo)

    def test_result_carries_full_provenance(self):
        results = self.repo.retrieve("holiday calendar", namespace="acme")
        self.assertEqual(len(results), 1)
        hit = results[0]
        slug = hit["slug"]
        meta = self.repo.index("acme")[slug]
        self.assertEqual(hit["event_id"], meta["event_id"])
        self.assertEqual(hit["namespace"], "acme")
        self.assertEqual(hit["created_at"], meta["created_at"])
        self.assertEqual(hit["source"]["store"], "test-log")
        self.assertEqual(hit["source"]["signer_pubkey"], self.repo.agent_pubkey)
        self.assertEqual(hit["source"]["d_tag"], meta["d_tag"])
        self.assertEqual(hit["source"]["kind"], m.KIND_AGENT_ENGRAM)
        self.assertEqual(hit["value"], "Holiday calendar 2027 published for all staff")

    def test_event_id_is_the_real_signed_event(self):
        hit = self.repo.retrieve("holiday calendar", namespace="acme")[0]
        ev = [e for e in self.repo.store.query() if e["id"] == hit["event_id"]][0]
        self.assertEqual(ev["pubkey"], self.repo.agent_pubkey)
        self.assertTrue(m.schnorr_verify(bytes.fromhex(ev["id"]),
                                         bytes.fromhex(ev["pubkey"]),
                                         bytes.fromhex(ev["sig"])))

    def test_scores_and_deterministic_order(self):
        results = self.repo.retrieve("invoice dispute refund", namespace="acme")
        self.assertEqual(results[0]["score"], 2 / 3)
        self.assertEqual([r["slug"] for r in results][0],
                         "mem/acme/sales/lead-acme-poland")
        again = self.repo.retrieve("invoice dispute refund", namespace="acme")
        self.assertEqual([r["event_id"] for r in results],
                         [r["event_id"] for r in again])

    def test_empty_query_and_bad_limit(self):
        self.assertEqual(self.repo.retrieve("   ", namespace="acme"), [])
        with self.assertRaises(ValueError):
            self.repo.retrieve("refund", namespace="acme", limit=0)
        with self.assertRaises(ValueError):
            self.repo.retrieve("refund", namespace="")

    def test_eval_reports_exact_fractions_not_rounded(self):
        report = self.repo.evaluate(mo.EVAL_FIXTURE, limit=10)
        fractions = [(q["precision"], q["recall"]) for q in report["queries"]]
        self.assertEqual(fractions, [("2/3", "2/2"), ("1/2", "1/1"),
                                     ("1/2", "1/1"), ("1/1", "1/1"), ("1/1", "1/1")])
        self.assertEqual(report["micro_precision"], "6/9")
        self.assertEqual(report["micro_recall"], "6/6")
        self.assertAlmostEqual(report["micro_precision_value"], 6 / 9, places=12)
        for query in report["queries"]:
            self.assertEqual(query["missing_from_index"], [])
            self.assertEqual(query["expected_ids"], sorted(query["expected_ids"]))


class TenantIsolationTests(unittest.TestCase):
    def setUp(self):
        self.repo, self.sk, self.log = make_repo()
        self.acme = mo.Tenant(self.repo, "acme")
        self.globex = mo.Tenant(self.repo, "globex")
        self.acme.put("support/refund-policy", "acme refunds within 30 days")
        self.globex.put("support/refund-policy", "globex refunds 14 days credit note")

    def test_cross_namespace_slug_is_denied_before_store_access(self):
        for call in (
            lambda: self.acme.get("mem/globex/support/refund-policy"),
            lambda: self.acme.put("mem/globex/support/x", "v"),
            lambda: self.acme.delete("mem/globex/support/refund-policy"),
        ):
            with self.assertRaises(NamespaceDenied):
                call()

    def test_cannot_escape_scope_with_dot_segments(self):
        with self.assertRaises(ValueError):
            self.acme.put("../globex/support/x", "v")

    def test_list_and_index_are_namespace_only(self):
        self.assertEqual(list(self.acme.list()), ["mem/acme/support/refund-policy"])
        self.assertEqual(list(self.globex.list()), ["mem/globex/support/refund-policy"])
        self.assertEqual(list(self.acme.index()), ["mem/acme/support/refund-policy"])
        self.assertNotIn("mem/globex/support/refund-policy", self.acme.index())

    def test_retrieval_never_crosses_tenants(self):
        acme_hits = self.acme.retrieve("refund policy")
        globex_hits = self.globex.retrieve("refund policy")
        self.assertEqual({h["slug"] for h in acme_hits},
                         {"mem/acme/support/refund-policy"})
        self.assertEqual({h["slug"] for h in globex_hits},
                         {"mem/globex/support/refund-policy"})
        self.assertTrue(all(h["namespace"] == "acme" for h in acme_hits))
        self.assertTrue(all(h["namespace"] == "globex" for h in globex_hits))

    def test_second_identity_reads_nothing_from_the_same_store(self):
        other_sk = secrets.token_bytes(32)
        other = mo.EngramRepo(self.log, other_sk, clock=lambda: NOW)
        self.assertEqual(other.list_namespace("acme"), {})
        self.assertIsNone(other.get("mem/acme/support/refund-policy"))
        self.assertEqual(other.retrieve("refund policy", namespace="acme"), [])
        self.assertEqual(other.index("acme"), {})
        other.put("mem/acme/support/refund-policy", "impostor value", created_at=NOW + 10)
        self.assertEqual(self.acme.get("support/refund-policy"),
                         "acme refunds within 30 days")

    def test_cross_tenant_decoy_never_enters_the_other_eval(self):
        mo.EVAL_FIXTURE.seed(self.repo)
        acme = self.repo.evaluate(mo.EVAL_FIXTURE)
        self.assertEqual(acme["micro_recall"], "6/6")
        hits = self.repo.retrieve("invoice dispute", namespace="acme")
        self.assertNotIn("mem/globex/support/invoice-dispute",
                         {h["slug"] for h in hits})

    def test_tenant_namespaces_are_not_reserved_words(self):
        for bad in ("core", "mem", "sys", "Mem", ""):
            with self.assertRaises((ValueError, Exception)):
                mo.Tenant(self.repo, bad)


if __name__ == "__main__":
    unittest.main()
