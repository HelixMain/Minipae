"""Strict engram decode: the plaintext body must match the signed envelope.

§13 sweep finding: read paths called ``decode_body`` (decrypt + ``json.loads``)
and then trusted whatever shape came out. The signed d-tag was never compared
with the slug *inside* the ciphertext, and ``value`` was never type-checked, so
a signed event could answer a different slug's address and a non-string value
would flow into stores and files that assume text.

``decode_engram`` closes that: kind 30174, valid BIP-340 signature, NIP-44 v2
content under this key, a JSON object, a valid slug bound to the event's d-tag,
an optional exact-slug match, and ``value`` either a string or null (tombstone).
Refusal is a ``ValueError``; read paths treat it as "nothing to show", never as
a value to hand back.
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
OTHER = "mem/tenantbeta/notes/secret"


def _event(sk: bytes, owner: bytes, *, body: dict, tag_slug: str,
           kind: int = m.KIND_AGENT_ENGRAM) -> dict:
    kc = m.conversation_key(sk, owner)
    content = m.nip44_encrypt(
        __import__("json").dumps(body, separators=(",", ":")), kc
    )
    ev = {
        "kind": kind,
        "pubkey": m.pubkey_from_secret(int.from_bytes(sk, "big")).hex(),
        "created_at": NOW,
        "tags": [["d", m.d_tag(tag_slug, kc)], ["p", owner.hex()]],
        "content": content,
    }
    ev["id"] = m.event_id(ev)
    ev["sig"] = m.schnorr_sign(bytes.fromhex(ev["id"]),
                               int.from_bytes(sk, "big"), b"\x00" * 32).hex()
    return ev


class StrictDecodeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.sk = secrets.token_bytes(32)
        self.pub = m.pubkey_from_secret(int.from_bytes(self.sk, "big"))
        self.kc = m.conversation_key(self.sk, self.pub)

    def test_genuine_event_decodes(self) -> None:
        ev = m.build_event(SLUG, {"slug": SLUG, "value": "hello"}, self.sk, self.pub)
        body = m.decode_engram(ev, self.kc)
        self.assertEqual(body["value"], "hello")

    def test_expected_slug_must_match(self) -> None:
        ev = m.build_event(SLUG, {"slug": SLUG, "value": "hello"}, self.sk, self.pub)
        self.assertEqual(m.decode_engram(ev, self.kc, expected_slug=SLUG)["slug"], SLUG)
        with self.assertRaises(ValueError):
            m.decode_engram(ev, self.kc, expected_slug=OTHER)

    def test_body_slug_must_bind_to_signed_dtag(self) -> None:
        # signed envelope addresses OTHER but the ciphertext claims SLUG
        ev = _event(self.sk, self.pub, body={"slug": SLUG, "value": "x"},
                    tag_slug=OTHER)
        with self.assertRaises(ValueError):
            m.decode_engram(ev, self.kc)

    def test_non_string_value_refused(self) -> None:
        ev = _event(self.sk, self.pub, body={"slug": SLUG, "value": {"n": 1}},
                    tag_slug=SLUG)
        with self.assertRaises(ValueError):
            m.decode_engram(ev, self.kc)

    def test_wrong_kind_refused(self) -> None:
        ev = _event(self.sk, self.pub, body={"slug": SLUG, "value": "x"},
                    tag_slug=SLUG, kind=5)
        with self.assertRaises(ValueError):
            m.decode_engram(ev, self.kc)

    def test_tombstone_still_decodes(self) -> None:
        ev = m.build_event(SLUG, {"slug": SLUG, "value": None}, self.sk, self.pub)
        self.assertIsNone(m.decode_engram(ev, self.kc, expected_slug=SLUG)["value"])

    def test_client_get_never_returns_another_slugs_value(self) -> None:
        client = m.NipaeClient(seckey=self.sk, owner_pubkey=self.pub,
                               relays=["wss://invalid.example"])
        crossed = _event(self.sk, self.pub,
                         body={"slug": OTHER, "value": "tenant beta secret"},
                         tag_slug=SLUG)
        client._query_all = lambda since=None: [crossed]
        self.assertIsNone(client.get(SLUG))

        # The same event is addressable at its own d-tag only, never at SLUG.
        self.assertIsNone(client.get(OTHER))


if __name__ == "__main__":
    unittest.main()
