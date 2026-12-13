"""One-agent proof for the shared namespace (Round 3).

helix-agent (messaging) and agent-voice (phone/video) are two surfaces of
the same agent. This suite proves, offline, the exact contract both use:

1. a memory written by one surface's client in ``mem/oneagent/*`` reads
   back, byte-for-byte, through the other surface's client — over BOTH the
   store path (ScopedClient over a shared set/get/list store, the shape
   NipaeClient has in production) and the wire path (signed kind:30174
   event built by one client, ingested by the other via select_heads /
   decode_body, i.e. minipae's own relay read path);
2. a different namespace stays isolated: the scoped client denies reads
   and writes outside ``mem/oneagent/*`` before touching the store, its
   listing never surfaces another namespace's entries, and wire reads
   drop other-namespace events even when they decrypt;
3. a different identity cannot read the shared memory at all (different
   agent/owner keypair -> d-tag miss + NIP-44 decrypt failure), which is
   what makes "same agent everywhere" a cryptographic fact rather than
   a naming convention.

No network, no relay, no real keys: throwaway in-test keypairs only.
"""
from __future__ import annotations

import os
import secrets
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import minipae as m
import shared_namespace as sn
from decisions import InMemoryStore


class _OneAgent(unittest.TestCase):
    """One agent = one keypair + same owner, seen from two surfaces."""

    def setUp(self):
        self.sk = secrets.token_bytes(32)
        self.pk = m.pubkey_from_secret(int.from_bytes(self.sk, "big"))
        self.kc = m.conversation_key(self.sk, self.pk)
        # The shared store stands in for the shared relay-backed NipaeClient
        # both surfaces construct with the same NIPAE_NSEC/NIPAE_OWNER.
        self.store = InMemoryStore()
        self.helix = sn.ScopedClient(self.store)   # messaging surface
        self.voice = sn.ScopedClient(self.store)   # voice-surface client

    # -- 1a. cross-client read-back, store path ------------------------------
    def test_written_by_one_surface_reads_back_through_the_other(self):
        self.assertTrue(self.helix.set_key("callers/ada/preferences", "prefers morning calls"))
        self.assertEqual(
            self.voice.get_key("callers/ada/preferences"), "prefers morning calls"
        )

    def test_reverse_direction_and_agreed_addressing(self):
        self.assertTrue(self.voice.set_key("promises/call-2026-12-13/status", "callback booked"))
        self.assertEqual(
            self.helix.get_key("promises/call-2026-12-13/status"), "callback booked"
        )
        # both surfaces derive the same slug for the same key
        self.assertEqual(self.helix.slug("callers", "ada"), "mem/oneagent/callers/ada")
        self.assertEqual(sn.shared_slug("callers", "ada"), "mem/oneagent/callers/ada")
        self.assertEqual(
            self.voice.list(),
            {
                "mem/oneagent/promises/call-2026-12-13/status": "callback booked",
            },
        )

    def test_full_slug_inside_namespace_is_accepted(self):
        self.assertTrue(self.helix.set_slug("mem/oneagent/profile/display-name", "Ada"))
        self.assertEqual(self.voice.get_slug("mem/oneagent/profile/display-name"), "Ada")
        self.assertEqual(self.voice.get_key("mem/oneagent/profile/display-name"), "Ada")

    # -- 1b. cross-client read-back, wire path -------------------------------
    def test_signed_event_from_one_surface_verifies_and_reads_on_the_other(self):
        ev = sn.build_shared_event(
            "callers/ada/preferences", "prefers morning calls",
            self.sk, self.pk, client_label="helix-agent",
        )
        self.assertEqual(ev["kind"], m.KIND_AGENT_ENGRAM)  # kind 30174
        self.assertEqual(ev["pubkey"], self.pk.hex())
        self.assertEqual(m.event_id(ev), ev["id"])  # id recomputes
        self.assertTrue(m.schnorr_verify(
            bytes.fromhex(ev["id"]), bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["sig"])
        ))
        # the "other client": separate key derivation, same agent identity
        voice_kc = m.conversation_key(self.sk, self.pk)
        self.assertEqual(
            sn.read_key([ev], voice_kc, "callers/ada/preferences"),
            "prefers morning calls",
        )
        self.assertEqual(
            sn.read_events([ev], voice_kc),
            {"mem/oneagent/callers/ada/preferences": "prefers morning calls"},
        )

    # -- 2. isolation: another namespace is denied / invisible ----------------
    def test_scoped_client_denies_writes_outside_the_namespace(self):
        for slug in ("mem/genteam/computer/x/state", "mem/card/ada/notes", "core"):
            with self.assertRaises(sn.NamespaceDenied, msg=slug):
                self.helix.set_slug(slug, "must not land")
        # escaping via a fully-qualified key is denied the same way
        with self.assertRaises(sn.NamespaceDenied):
            self.helix.set_key("mem/hermes/profile/default/memory/x", "must not land")
        self.assertEqual(self.store.list(), {})  # nothing reached the store

    def test_scoped_client_denies_reads_outside_the_namespace(self):
        self.store.set("mem/genteam/computer/x/state", "daemon-private")
        with self.assertRaises(sn.NamespaceDenied):
            self.voice.get_slug("mem/genteam/computer/x/state")
        with self.assertRaises(sn.NamespaceDenied):
            self.voice.get_key("mem/genteam/computer/x/state")
        with self.assertRaises(sn.NamespaceDenied):
            self.voice.get_slug("core")

    def test_other_namespace_entries_never_surface_in_the_shared_view(self):
        self.helix.set_key("profile/display-name", "Ada")
        # another adapter's own (unscoped) write into the same store
        self.store.set("mem/genteam/computer/x/state", "daemon-private")
        self.assertEqual(
            self.voice.list(), {"mem/oneagent/profile/display-name": "Ada"}
        )

    def test_wire_reads_drop_other_namespaces_even_when_they_decrypt(self):
        mine = sn.build_shared_event("profile/display-name", "Ada", self.sk, self.pk)
        foreign = m.build_event(
            "mem/genteam/computer/x/state",
            {"slug": "mem/genteam/computer/x/state", "value": "daemon-private"},
            self.sk, self.pk,
        )
        self.assertEqual(
            sn.read_events([mine, foreign], self.kc),
            {"mem/oneagent/profile/display-name": "Ada"},
        )
        self.assertIsNone(sn.read_key([foreign], self.kc, "mem/genteam/computer/x/state"))

    # -- 3. a different identity reads nothing --------------------------------
    def test_different_agent_identity_cannot_read_shared_memory(self):
        ev = sn.build_shared_event("profile/display-name", "Ada", self.sk, self.pk)
        stranger_sk = secrets.token_bytes(32)
        stranger_pk = m.pubkey_from_secret(int.from_bytes(stranger_sk, "big"))
        stranger_kc = m.conversation_key(stranger_sk, stranger_pk)
        self.assertIsNone(sn.read_key([ev], stranger_kc, "profile/display-name"))
        self.assertEqual(sn.read_events([ev], stranger_kc), {})

    # -- addressing hygiene ----------------------------------------------------
    def test_keys_are_normalised_and_empty_keys_refused(self):
        self.assertEqual(
            sn.shared_slug("Callers", "Ada Lovelace"), "mem/oneagent/callers/ada-lovelace"
        )
        with self.assertRaises(ValueError):
            self.helix.set_key("", "x")
        with self.assertRaises(ValueError):
            self.helix.set_key("///", "x")

    def test_tombstone_reads_as_absent_on_both_paths(self):
        ev = sn.build_shared_event("profile/display-name", None, self.sk, self.pk)
        self.assertIsNone(sn.read_key([ev], self.kc, "profile/display-name"))
        self.assertEqual(sn.read_events([ev], self.kc), {})


class TestSharedNamespaceRegistered(unittest.TestCase):
    def test_namespaces_md_registers_oneagent(self):
        path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "NAMESPACES.md"
        )
        with open(path) as f:
            text = f.read()
        self.assertIn("mem/oneagent/*", text)
        self.assertIn(sn.SLUG_PREFIX, text)


if __name__ == "__main__":
    unittest.main()
