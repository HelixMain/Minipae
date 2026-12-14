"""Relay-backed event log: deletion is checked per relay, and a relay that
still serves a live head is named, not hidden.

No network needed for the main branch coverage: an in-process fake relay
models both behaviours —
* honours deletion: applies the NIP-09 kind-5 request (removes referenced
  events) and/or stores the tombstone, so the newest head is the tombstone;
* ignores deletion: keeps the old event and silently drops the tombstone
  (acknowledges it, never persists it), which is the case that would
  otherwise let minipae claim a value is gone while the relay still serves it.

The adapter must report that second case as ``relay-ignored-deletion`` with
the relay URL and event id, and ``deleted`` must be False. An optional live
run against real relays is gated by NIPAE_RELAY_LIVE=1.
"""
from __future__ import annotations

import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import memory_ops as mo  # noqa: E402
import minipae as m  # noqa: E402
import relay_log  # noqa: E402

NOW = 1_800_000_000


class FakeRelay:
    """An in-process relay with an explicit deletion attitude."""

    def __init__(self, url: str, *, honour_nip09: bool = True,
                 persist_new: bool = True, down: bool = False) -> None:
        self.url = url
        self.events: list[dict] = []
        self.honour_nip09 = honour_nip09
        self.persist_new = persist_new
        self.down = down
        self.publish_calls: list[str] = []
        self.query_calls = 0

    def publish(self, relay: str, event: dict) -> dict:
        assert relay == self.url
        self.publish_calls.append(event["id"])
        if self.down:
            raise ConnectionError(f"{self.url} is unreachable")
        if event.get("kind") == 5:
            if self.honour_nip09:
                referenced = {t[1] for t in event.get("tags", []) if t[0] == "e"}
                self.events = [ev for ev in self.events if ev["id"] not in referenced]
            return {"ok": True, "message": "deletion request received"}
        if self.persist_new:
            self.events.append(dict(event))
        # acknowledged even when silently dropped: the honest-failure case
        return {"ok": True, "message": ""}

    def query(self, relay: str, authors: list[str]) -> list[dict]:
        assert relay == self.url
        self.query_calls += 1
        if self.down:
            raise ConnectionError(f"{self.url} is unreachable")
        return [dict(ev) for ev in self.events if ev.get("pubkey") in authors]


def make_repo(relays, *, sk=None):
    sk = sk or secrets.token_bytes(32)
    pubkey = m.pubkey_from_secret(int.from_bytes(sk, "big")).hex()
    log = relay_log.RelayEventLog([r.url for r in relays], pubkey_hex=pubkey,
                                  publish_fn=lambda relay, ev: relay_map(relays, relay).publish(relay, ev),
                                  query_fn=lambda relay, authors: relay_map(relays, relay).query(relay, authors),
                                  clock=lambda: NOW)
    repo = mo.EngramRepo(log, sk, clock=lambda: NOW)
    return repo, log, sk


def relay_map(relays, url):
    for relay in relays:
        if relay.url == url:
            return relay
    raise KeyError(url)


class RelayPublishQueryTests(unittest.TestCase):
    def test_publish_reports_each_relay(self):
        a = FakeRelay("wss://a.example")
        b = FakeRelay("wss://b.example")
        repo, log, _ = make_repo([a, b])
        event = repo.put("mem/acme/notes/a", "hello", created_at=NOW)
        results = log.last_publish[event["id"]]
        self.assertEqual([entry["relay"] for entry in results], [a.url, b.url])
        self.assertTrue(all(entry["ok"] for entry in results))
        self.assertEqual(len(a.events), 1)
        self.assertEqual(len(b.events), 1)

    def test_publish_fails_closed_when_every_relay_is_down(self):
        repo, log, _ = make_repo([FakeRelay("wss://a.example", down=True)])
        with self.assertRaises(RuntimeError):
            repo.put("mem/acme/notes/a", "hello", created_at=NOW)
        self.assertFalse(log.last_publish[next(iter(log.last_publish))][0]["ok"])

    def test_query_merges_relays_and_records_failures(self):
        a = FakeRelay("wss://a.example")
        b = FakeRelay("wss://b.example")
        repo, log, _ = make_repo([a, b])
        repo.put("mem/acme/notes/a", "hello", created_at=NOW - 10)
        repo.put("mem/acme/notes/b", "world", created_at=NOW - 9)
        self.assertEqual(len(repo.list_namespace("acme")), 2)
        b.down = True
        self.assertEqual(len(repo.list_namespace("acme")), 2)  # a still serves both
        self.assertEqual(log.last_query_failures[0]["relay"], b.url)
        self.assertFalse(log.last_query[b.url]["ok"])


class RelayDeletionTests(unittest.TestCase):
    def _seed(self, relays):
        repo, log, sk = make_repo(relays)
        event = repo.put("mem/acme/support/refund-policy", "refund within 30 days",
                         created_at=NOW - 100)
        return repo, log, sk, event

    def test_honoured_when_relay_applies_nip09(self):
        a = FakeRelay("wss://a.example")
        b = FakeRelay("wss://b.example")
        repo, log, _, original = self._seed([a, b])
        report = repo.delete("mem/acme/support/refund-policy", reason="test",
                             created_at=NOW)
        relay_report = report["relay_deletion"]
        self.assertFalse(relay_report["relay_ignored_deletion"])
        self.assertEqual(set(relay_report["honoured"]), {a.url, b.url})
        # NIP-09 removed the old event; only the tombstone Head is left
        self.assertEqual([ev["kind"] for ev in a.events], [m.KIND_AGENT_ENGRAM])
        statuses = {entry["relay"]: entry["status"] for entry in relay_report["relays"]}
        self.assertEqual(statuses[a.url], "tombstone-head")
        verification = repo.verify_deleted("mem/acme/support/refund-policy")
        self.assertTrue(verification["deleted"])

    def test_honoured_when_relay_keeps_ciphertext_but_stores_tombstone(self):
        a = FakeRelay("wss://a.example", honour_nip09=False)
        repo, log, _, _ = self._seed([a])
        report = repo.delete("mem/acme/support/refund-policy", created_at=NOW)
        statuses = {entry["relay"]: entry["status"] for entry in report["relay_deletion"]["relays"]}
        self.assertEqual(statuses[a.url], "tombstone-head")
        self.assertFalse(report["relay_deletion"]["relay_ignored_deletion"])
        self.assertIsNone(repo.get("mem/acme/support/refund-policy"))
        # the relay still holds the old event: honoured means unreadable, not erased
        self.assertEqual(len(a.events), 2)

    def test_silently_dropped_tombstone_is_reported_never_claimed(self):
        a = FakeRelay("wss://a.example", honour_nip09=False)
        repo, log, _, original = self._seed([a])
        a.persist_new = False  # acknowledges the tombstone, never stores it
        report = repo.delete("mem/acme/support/refund-policy", created_at=NOW)
        relay_report = report["relay_deletion"]
        self.assertTrue(relay_report["relay_ignored_deletion"])
        self.assertEqual(len(relay_report["ignored"]), 1)
        offender = relay_report["ignored"][0]
        self.assertEqual(offender["relay"], a.url)
        self.assertEqual(offender["status"], "relay-ignored-deletion")
        self.assertEqual(offender["head_event_id"], original["id"])
        self.assertTrue(offender["value_present"])
        verification = repo.verify_deleted("mem/acme/support/refund-policy")
        self.assertFalse(verification["deleted"])
        # nothing anywhere holds a tombstone, so even the local path cannot claim it
        self.assertFalse(verification["local_read_path_deleted"])
        self.assertEqual(verification["readable_value"], "refund within 30 days")
        self.assertEqual(verification["relay_deletion"]["ignored"][0]["head_event_id"],
                         original["id"])

    def test_mixed_relays_report_only_the_ignoring_one(self):
        good = FakeRelay("wss://good.example")
        bad = FakeRelay("wss://bad.example", honour_nip09=False)
        repo, log, _, original = self._seed([good, bad])
        bad.persist_new = False
        report = repo.delete("mem/acme/support/refund-policy", created_at=NOW)
        relay_report = report["relay_deletion"]
        self.assertEqual(relay_report["honoured"], [good.url])
        self.assertEqual([entry["relay"] for entry in relay_report["ignored"]], [bad.url])
        self.assertEqual(relay_report["ignored"][0]["head_event_id"], original["id"])
        verification = repo.verify_deleted("mem/acme/support/refund-policy")
        # the merged read path sees the good tombstone, the bad relay disagrees
        self.assertTrue(verification["local_read_path_deleted"])
        self.assertFalse(verification["deleted"])
        self.assertIn("relay_deletion.ignored", verification["caveat"])

    def test_unreachable_relay_fails_the_delete_closed(self):
        a = FakeRelay("wss://a.example")
        repo, log, _, original = self._seed([a])
        a.down = True
        with self.assertRaises(RuntimeError):
            repo.delete("mem/acme/support/refund-policy", created_at=NOW)
        self.assertFalse(log.last_publish[next(reversed(list(log.last_publish)))][0]["ok"])
        a.down = False
        self.assertEqual(repo.get("mem/acme/support/refund-policy"),
                         "refund within 30 days")

    def test_unreachable_relay_makes_deletion_unverifiable(self):
        a = FakeRelay("wss://a.example")
        repo, log, _, _ = self._seed([a])
        a.down = False
        report = repo.delete("mem/acme/support/refund-policy", created_at=NOW)
        a.down = True
        verification = repo.verify_deleted("mem/acme/support/refund-policy")
        relay_report = verification["relay_deletion"]
        self.assertFalse(relay_report["relay_ignored_deletion"])
        self.assertTrue(relay_report["relay_unverified"])
        self.assertEqual([entry["relay"] for entry in relay_report["unreachable"]], [a.url])
        self.assertFalse(verification["deleted"])
        self.assertIn("could not be checked", verification["caveat"])

    def test_report_carries_schema_time_and_caveat(self):
        a = FakeRelay("wss://a.example")
        repo, log, _, _ = self._seed([a])
        report = repo.delete("mem/acme/support/refund-policy", created_at=NOW)
        relay_report = report["relay_deletion"]
        self.assertEqual(relay_report["schema"], "relay_deletion_check/1")
        self.assertEqual(relay_report["checked_at"], NOW)
        self.assertEqual(relay_report["tombstone_id"], report["tombstone_id"])
        self.assertIn("not that the relay erased", relay_report["caveat"])

    def test_tombstone_only_relay_has_no_data_status(self):
        a = FakeRelay("wss://a.example", honour_nip09=True)
        repo, log, _, _ = self._seed([a])
        repo.delete("mem/acme/support/refund-policy", created_at=NOW)
        statuses = {entry["relay"]: entry["status"]
                    for entry in repo.verify_deleted(
                        "mem/acme/support/refund-policy")["relay_deletion"]["relays"]}
        self.assertIn(statuses[a.url], {"tombstone-head", "no-data"})


@unittest.skipUnless(relay_log.live_enabled(), f"live relay run; set {relay_log.LIVE_ENV}=1")
class RelayLive(unittest.TestCase):
    def test_live_publish_delete_surfaces_tombstone(self):
        import time as _time
        relays = ["wss://relay.damus.io", "wss://nos.lol"]
        sk = secrets.token_bytes(32)
        pubkey = m.pubkey_from_secret(int.from_bytes(sk, "big")).hex()
        log = relay_log.RelayEventLog(relays, pubkey_hex=pubkey)
        repo = mo.EngramRepo(log, sk)
        slug = "mem/acme/live/relay-probe"
        now = int(_time.time())  # real relays reject future-dated events
        repo.put(slug, "live delete probe", created_at=now)
        report = repo.delete(slug, reason="live-probe", created_at=now + 1)
        print("\n[live-relay] publish:", log.last_publish)
        print("[live-relay] deletion:", report["relay_deletion"])
        verification = repo.verify_deleted(slug)
        print("[live-relay] verify:", {k: verification[k] for k in
                                      ("deleted", "local_read_path_deleted",
                                       "tombstone_id", "readable_value")})
        self.assertIsNone(repo.get(slug))
        self.assertTrue(verification["local_read_path_deleted"])
        for entry in report["relay_deletion"]["relays"]:
            self.assertIn(entry["status"], {"tombstone-head", "no-data",
                                            "relay-ignored-deletion",
                                            "relay-unreachable"})


if __name__ == "__main__":
    unittest.main()
