"""relay_log — a relay-backed event log for memory_ops, with honest deletion
reporting.

``memory_ops.EngramRepo`` only needs ``put``/``query``, so a relay (or a
fake relay in tests) drops in without touching the repository. What this
adapter adds is the part a local store cannot answer:

* per-relay publish/query results, so a failure is visible per relay
  instead of hidden behind "at least one relay accepted";
* ``verify_deletion`` — after a tombstone and a NIP-09 kind-5 request are
  published, every relay is asked again, and each relay is classified:
  it honours the deletion (its newest head for the slug is the tombstone,
  or it holds nothing), it ignored it (its newest head is still a live
  engram), or it could not be reached. Any ignoring relay is reported as
  ``relay-ignored-deletion`` with its URL and the offending event id, and
  an unreachable relay is reported as such: neither is ever counted as
  proof that the value is gone.

Known limit, stated rather than papered over: a relay that keeps the old
events but accepts the tombstone is fine (head selection picks the
tombstone), so "honoured" means "cannot be read as live through this
adapter"; it does not mean the relay deleted its stored ciphertext.
Relays that ignore NIP-09 may keep both the ciphertext and, worse, still
serve the old event when they drop the tombstone — that is exactly the
case this module names.

Transport is injectable: production uses ``minipae.publish`` /
``minipae.query``; tests use an in-process fake relay. Live runs are
opt-in via ``NIPAE_RELAY_LIVE=1``.
"""
from __future__ import annotations

import asyncio
import os
import time
from typing import Any, Callable, Optional

import minipae as m

LIVE_ENV = "NIPAE_RELAY_LIVE"


def live_enabled() -> bool:
    return os.environ.get(LIVE_ENV, "").strip().lower() in {"1", "true", "yes"}


class RelayError(RuntimeError):
    """A relay exchange failed in a way the caller must see."""


def _default_publish(relay: str, event: dict) -> dict:
    return asyncio.run(m.publish(relay, event))


def _default_query(relay: str, authors: list[str]) -> list[dict]:
    return asyncio.run(m.query(relay, authors))


class RelayEventLog:
    """Event log over one or more relays, with per-relay deletion checks."""

    def __init__(
        self,
        relays: list[str],
        *,
        pubkey_hex: str,
        publish_fn: Optional[Callable[[str, dict], dict]] = None,
        query_fn: Optional[Callable[[str, list[str]], list[dict]]] = None,
        clock: Callable[[], float] = time.time,
        name: Optional[str] = None,
    ) -> None:
        if not relays:
            raise ValueError("RelayEventLog needs at least one relay")
        self.relays = list(relays)
        self.pubkey_hex = pubkey_hex
        self._publish = publish_fn or _default_publish
        self._query = query_fn or _default_query
        self._clock = clock
        self.name = name or f"relay:{','.join(self.relays)}"
        self.last_publish: dict[str, list[dict]] = {}
        self.last_query: dict[str, dict] = {}

    # ---- EventLog protocol ------------------------------------------------
    def put(self, ev: dict) -> bool:
        results = []
        for relay in self.relays:
            entry: dict[str, Any] = {"relay": relay, "ok": False, "message": None}
            try:
                response = self._publish(relay, ev) or {}
                entry["ok"] = bool(response.get("ok"))
                entry["message"] = response.get("message")
            except Exception as exc:
                entry["message"] = f"{type(exc).__name__}: {exc}"
            results.append(entry)
        self.last_publish[ev.get("id", "")] = results
        return any(entry["ok"] for entry in results)

    def query(self, pubkey_hex: Optional[str] = None) -> list[dict]:
        author = pubkey_hex or self.pubkey_hex
        merged: dict[str, dict] = {}
        failures: list[dict] = []
        for relay in self.relays:
            try:
                events = self._query(relay, [author]) or []
                self.last_query[relay] = {"ok": True, "events": len(events)}
            except Exception as exc:
                events = []
                failures.append({"relay": relay, "error": f"{type(exc).__name__}: {exc}"})
                self.last_query[relay] = {"ok": False,
                                          "error": f"{type(exc).__name__}: {exc}"}
            for ev in events:
                merged[ev["id"]] = ev
        self.last_query_failures = failures
        return list(merged.values())

    # ---- deletion verification -------------------------------------------
    def verify_deletion(self, *, kc: bytes, d_tag: str, tombstone_id: str,
                        slug: str) -> dict:
        """Ask each relay whether the slug still reads as live there."""
        checks = []
        ignored: list[dict] = []
        unreachable: list[dict] = []
        honoured: list[str] = []
        for relay in self.relays:
            entry: dict[str, Any] = {
                "relay": relay,
                "status": None,
                "head_event_id": None,
                "head_created_at": None,
                "value_present": None,
            }
            try:
                events = self._query(relay, [self.pubkey_hex]) or []
            except Exception as exc:
                entry["status"] = "relay-unreachable"
                entry["error"] = f"{type(exc).__name__}: {exc}"
                unreachable.append(dict(entry))
                checks.append(entry)
                continue
            heads = m.select_heads(events, kc)
            head = heads.get(d_tag)
            if head is None:
                entry["status"] = "no-data"
                honoured.append(relay)
            else:
                entry["head_event_id"] = head["id"]
                entry["head_created_at"] = head.get("created_at")
                if head["id"] == tombstone_id:
                    entry["status"] = "tombstone-head"
                    honoured.append(relay)
                else:
                    try:
                        body = m.decode_body(head, kc)
                        entry["value_present"] = body.get("value") is not None
                    except Exception:
                        entry["value_present"] = True
                    entry["status"] = "relay-ignored-deletion"
                    ignored.append(dict(entry))
            checks.append(entry)
        return {
            "schema": "relay_deletion_check/1",
            "slug": slug,
            "tombstone_id": tombstone_id,
            "checked_at": int(self._clock()),
            "relays": checks,
            "honoured": honoured,
            "ignored": ignored,
            "unreachable": unreachable,
            "relay_ignored_deletion": bool(ignored),
            "relay_unverified": bool(ignored or unreachable),
            "caveat": ("honoured means the slug cannot be read as live through this "
                       "adapter, not that the relay erased its stored ciphertext; "
                       "ignored relays are named with their event ids and "
                       "unreachable relays cannot be confirmed either way"),
        }
