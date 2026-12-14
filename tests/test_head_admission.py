"""Head admission: only real engrams from the expected author may become a head.

§13 sweep finding: ``select_heads`` verified each event's signature against the
event's *own* pubkey and never looked at ``kind``, so any stranger could take a
d-tag they observed on the wire, publish an event that reuses it (a NIP-09
kind-5 request, or a kind-30174 blob they cannot encrypt), and — being newer —
become the head for that slug. Every read path then fails to decode the head,
so a live engram silently disappears. No key, no membership, no relay
compromise needed: only a public d-tag and a relay that serves everyone.

These tests pin the fixed behaviour:
* a foreign kind-5 request can never outrank a live engram;
* a foreign kind-30174 event can never outrank it either, even when the caller
  did not pass an expected author;
* the agent's own tombstone (a kind-30174 with a null value) still wins, so
  deletion semantics are unchanged;
* the stranger's event is not silently trusted: it is simply not a head.
"""
from __future__ import annotations

import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import minipae as m  # noqa: E402

NOW = 1_800_000_000
SLUG = "mem/tenantalpha/notes/one"


def _dtag(ev: dict) -> str:
    return next(tag[1] for tag in ev["tags"] if tag[0] == "d")


class HeadAdmissionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sk = secrets.token_bytes(32)
        self.pub = m.pubkey_from_secret(int.from_bytes(self.sk, "big"))
        self.kc = m.conversation_key(self.sk, self.pub)
        self.live = m.build_event(
            SLUG, {"slug": SLUG, "value": "keep me"}, self.sk, self.pub
        )
        self.live["created_at"] = NOW
        self.dtag = _dtag(self.live)

    def _foreign(self, kind: int, content: str, *, later: int) -> dict:
        attacker_sk = secrets.token_bytes(32)
        ev = m.sign_event(kind, content, [["d", self.dtag]], attacker_sk)
        ev["created_at"] = later
        return ev

    def test_foreign_kind5_cannot_shadow_live_engram(self) -> None:
        foreign = self._foreign(5, "", later=NOW + 10)
        heads = m.select_heads([self.live, foreign], self.kc)
        self.assertEqual(heads[self.dtag]["id"], self.live["id"])
        self.assertEqual(m.decode_body(heads[self.dtag], self.kc)["value"], "keep me")

    def test_foreign_engram_kind_cannot_shadow_even_without_author_hint(self) -> None:
        foreign = self._foreign(30174, "not even valid nip44", later=NOW + 20)
        heads = m.select_heads([self.live, foreign], self.kc)
        self.assertEqual(heads[self.dtag]["id"], self.live["id"])

    def test_foreign_engram_cannot_shadow_with_author_hint(self) -> None:
        foreign = self._foreign(30174, "still not nip44", later=NOW + 20)
        heads = m.select_heads([self.live, foreign], self.kc, author=self.pub.hex())
        self.assertEqual(heads[self.dtag]["id"], self.live["id"])

    def test_own_tombstone_still_wins(self) -> None:
        tomb = m.build_event(
            SLUG, {"slug": SLUG, "value": None}, self.sk, self.pub
        )
        tomb["created_at"] = NOW + 30
        heads = m.select_heads([self.live, tomb], self.kc)
        self.assertEqual(heads[self.dtag]["id"], tomb["id"])
        self.assertIsNone(m.decode_body(heads[self.dtag], self.kc)["value"])

    def test_client_get_is_not_hidden_by_foreign_noise(self) -> None:
        foreign = self._foreign(5, "", later=NOW + 40)
        client = m.NipaeClient(seckey=self.sk, owner_pubkey=self.pub,
                               relays=["wss://invalid.example"])
        client._query_all = lambda since=None: [dict(self.live), dict(foreign)]
        self.assertEqual(client.get(SLUG), "keep me")

        # With only the stranger's shadowing event, there is no value to show —
        # and no crash, no invented value.
        client._query_all = lambda since=None: [dict(foreign)]
        self.assertIsNone(client.get(SLUG))


if __name__ == "__main__":
    unittest.main()
