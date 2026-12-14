"""memory_ops — retention, provable deletion, portable export/restore,
provenance retrieval and tenant isolation over NIP-AE engrams.

Checklist §9 (memory and knowledge), minipae side. Everything here works on
signed kind-30174 engrams through a small event-log surface (``EventLog``),
so the same code runs against a relay-backed store and against an in-memory
one in tests. Nothing here needs a live relay.

What each part honestly claims:

* retention — an explicit, per-namespace policy (age + count). Applying it
  emits tombstones, so expired entries leave the head index. minipae's
  built-in ``DEFAULT_RETENTION`` is exactly that: a default, not a product
  decision (90 days / 500 live entries per namespace). Nothing expires
  until a caller runs ``apply_retention``.
* deletion — a tombstone head plus a signed NIP-09 kind-5 deletion request
  listing every event id for the slug. Proof: the value is gone from every
  read path (get/list/index/retrieve) and cannot be re-derived from the
  index. Caveat stated, never hidden: relays that ignore NIP-09 may still
  hold historical ciphertext, so deletion is proven for the minipae read
  path, not for every relay's storage.
* export/restore — a self-describing envelope carrying the namespace,
  a signed memory anchor over the entries, an integrity digest, and an
  encrypted (NIP-44 v2, PBKDF2-SHA256 key) payload. Restoring into a fresh
  store reproduces the entries and an anchor that is byte-identical to the
  exported one (BIP-340 aux pinned to zero for reproducible signature), so
  the restore is provable, not merely plausible.
* retrieval — lexical, deterministic search with provenance: event id,
  namespace, created_at, source (store name, signer pubkey, d-tag) and the
  value. No embeddings here: semantic retrieval is iranti's layer, and this
  module does not pretend otherwise. The eval fixture reports exact
  precision/recall fractions, including the cases where they are below 1.
* isolation — a ``Tenant`` pins one namespace: every slug is checked before
  the store is touched (``NamespaceDenied``), listing is prefix-filtered and
  re-checked, and retrieval only ever scores that namespace's entries.

HARD RULE kept: none of this writes a SID certificate claim; the anchor is
minipae's own, and the export carries no keys or plaintext when encrypted.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional, Protocol

import memory_anchor
import minipae as m
from merged_view import namespace_of
from shared_namespace import NamespaceDenied

EXPORT_SCHEMA = "minipae_namespace_export/1"
TOMBSTONE_SCHEMA = "nip-ae-provenance/v1"
PBKDF2_ITERATIONS = 210_000
MIN_PASSPHRASE = 8
DETERMINISTIC_AUX = b"\x00" * 32

# minipae's built-in default is defined after RetentionPolicy below: 90 days
# and 500 live entries per namespace. It is a DEFAULT, not a user decision.

_TOKEN_RE = re.compile(r"[a-z0-9]+")


# --------------------------------------------------------------------------
# event log surface
# --------------------------------------------------------------------------

class EventLog(Protocol):  # pragma: no cover - typing only
    """Append-only event surface a relay or an in-memory store provides."""

    name: str

    def put(self, ev: dict) -> bool: ...
    def query(self, pubkey_hex: Optional[str] = None) -> list[dict]: ...


class MemoryEventLog:
    """In-memory relay stand-in: immutable append, query returns everything."""

    def __init__(self, name: str = "memory") -> None:
        self.name = name
        self._events: list[dict] = []

    def put(self, ev: dict) -> bool:
        self._events.append(dict(ev))
        return True

    def query(self, pubkey_hex: Optional[str] = None) -> list[dict]:
        if pubkey_hex is None:
            return [dict(ev) for ev in self._events]
        return [dict(ev) for ev in self._events if ev.get("pubkey") == pubkey_hex]


# --------------------------------------------------------------------------
# retention policy
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class RetentionPolicy:
    """Per-namespace retention. Both limits optional; None means "no limit"."""

    max_age_seconds: Optional[int] = None
    max_entries: Optional[int] = None

    def __post_init__(self) -> None:
        if self.max_age_seconds is None and self.max_entries is None:
            raise ValueError("retention policy needs an age limit, a count limit, or both")
        if self.max_age_seconds is not None and self.max_age_seconds <= 0:
            raise ValueError("max_age_seconds must be positive")
        if self.max_entries is not None and self.max_entries < 0:
            raise ValueError("max_entries must be zero or positive")


#: The documented default: 90 days, 500 live entries. A default, not a ruling.
DEFAULT_POLICY = RetentionPolicy(max_age_seconds=90 * 86400, max_entries=500)



# --------------------------------------------------------------------------
# repository
# --------------------------------------------------------------------------

def _tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _engram_event(slug: str, body: dict, seckey: bytes, owner: bytes,
                  *, created_at: int) -> dict:
    """A signed kind-30174 engram with an explicit created_at (testable clock)."""
    kc = m.conversation_key(seckey, owner)
    content = m.nip44_encrypt(json.dumps(body, separators=(",", ":"), ensure_ascii=False), kc)
    ev = {
        "kind": m.KIND_AGENT_ENGRAM,
        "pubkey": m.pubkey_from_secret(int.from_bytes(seckey, "big")).hex(),
        "created_at": int(created_at),
        "tags": [["d", m.d_tag(slug, kc)], ["p", owner.hex()]],
        "content": content,
    }
    ev["id"] = m.event_id(ev)
    ev["sig"] = m.schnorr_sign(bytes.fromhex(ev["id"]),
                              int.from_bytes(seckey, "big"),
                              secrets.token_bytes(32)).hex()
    return ev


class EngramRepo:
    """Engram operations over one agent identity for any set of namespaces.

    Retention uses ``DEFAULT_POLICY`` (90 days / 500 entries) only as a
    documented default; callers pass their own policy or a per-namespace
    override. Nothing expires, and nothing is deleted, until asked.
    """

    def __init__(
        self,
        store: EventLog,
        seckey: bytes,
        owner_pubkey: Optional[bytes] = None,
        *,
        clock: Callable[[], float] = time.time,
        default_policy: RetentionPolicy = DEFAULT_POLICY,
        policies: Optional[dict[str, RetentionPolicy]] = None,
    ) -> None:
        self.store = store
        self._sk = seckey
        self._pub = m.pubkey_from_secret(int.from_bytes(seckey, "big"))
        self._owner = owner_pubkey or self._pub
        self._kc = m.conversation_key(self._sk, self._owner)
        self._clock = clock
        self._default_policy = default_policy
        self._policies = dict(policies or {})

    # ---- reads ------------------------------------------------------------
    @property
    def agent_pubkey(self) -> str:
        return self._pub.hex()

    @property
    def owner_pubkey(self) -> str:
        return self._owner.hex()

    def _events(self) -> list[dict]:
        return self.store.query(self._pub.hex())

    def _engram_events(self) -> list[dict]:
        """Only kind-30174 engrams: a NIP-09 kind-5 request carries a d-tag
        too, and must never be mistaken for an engram head."""
        return [ev for ev in self._events() if ev.get("kind") == m.KIND_AGENT_ENGRAM]

    def heads(self) -> dict[str, dict]:
        return m.select_heads(self._engram_events(), self._kc)

    def head(self, slug: str) -> Optional[dict]:
        m.validate_slug(slug)
        return self.heads().get(m.d_tag(slug, self._kc))

    def get(self, slug: str) -> Optional[str]:
        """Live value, or None when absent or tombstoned."""
        ev = self.head(slug)
        if ev is None:
            return None
        try:
            return m.decode_engram(ev, self._kc, expected_slug=slug).get("value")
        except Exception:
            return None

    def index(self, namespace: Optional[str] = None) -> dict[str, dict]:
        """Live {slug: {event_id, created_at, d_tag, provenance}} — no values.

        Tombstoned slugs never appear, which is what makes them unreachable
        from the index after deletion.
        """
        out: dict[str, dict] = {}
        for dtag, ev in self.heads().items():
            try:
                body = m.decode_engram(ev, self._kc)
            except Exception:
                continue
            slug = body.get("slug")
            if not slug or body.get("value") is None:
                continue
            if not m.validate_slug(slug):
                continue
            if namespace is not None and namespace_of(slug) != namespace:
                continue
            out[slug] = {
                "event_id": ev["id"],
                "created_at": ev["created_at"],
                "d_tag": dtag,
                "provenance": body.get("provenance", {}),
            }
        return out

    def list_namespace(self, namespace: str) -> dict[str, str]:
        prefix = f"mem/{namespace}/"
        out: dict[str, str] = {}
        for slug, ev in self.heads().items():
            try:
                body = m.decode_engram(ev, self._kc)
            except Exception:
                continue
            name = body.get("slug")
            val = body.get("value")
            if not name or val is None or not str(name).startswith(prefix):
                continue
            if namespace_of(str(name)) == namespace:
                out[str(name)] = val
        return out

    # ---- writes -----------------------------------------------------------
    def put(self, slug: str, value: str, *, created_at: Optional[int] = None,
            provenance: Optional[dict] = None) -> dict:
        if not m.validate_slug(slug):
            raise ValueError(f"invalid slug: {slug!r}")
        if value is None:
            raise ValueError("use delete() to remove an engram")
        at = int(created_at if created_at is not None else self._clock())
        body = {
            "slug": slug,
            "value": value,
            "provenance": {
                "schema": TOMBSTONE_SCHEMA,
                "created_by": self._pub.hex(),
                "created_at": at,
                **(provenance or {}),
            },
        }
        ev = _engram_event(slug, body, self._sk, self._owner, created_at=at)
        if not self.store.put(ev):
            raise RuntimeError(f"store refused engram {slug}")
        return ev

    # ---- deletion ---------------------------------------------------------
    def delete(self, slug: str, *, reason: str = "manual", created_at: Optional[int] = None) -> dict:
        """Tombstone a slug and request NIP-09 deletion of all its events.

        With a relay-backed store (``relay_log.RelayEventLog``) the report
        also carries a per-relay ``relay_deletion`` check, so a relay that
        keeps serving the old event is named rather than assumed away.
        """
        if not m.validate_slug(slug):
            raise ValueError(f"invalid slug: {slug!r}")
        dtag = m.d_tag(slug, self._kc)
        history = [ev["id"] for ev in self._engram_events()
                   if any(t[0] == "d" and t[1] == dtag for t in ev.get("tags", []))]
        at = int(created_at if created_at is not None else self._clock())
        body = {
            "slug": slug,
            "value": None,
            "provenance": {
                "schema": TOMBSTONE_SCHEMA,
                "created_by": self._pub.hex(),
                "created_at": at,
                "deleted": True,
                "reason": str(reason),
            },
        }
        tombstone = _engram_event(slug, body, self._sk, self._owner, created_at=at)
        if not self.store.put(tombstone):
            raise RuntimeError(f"store refused tombstone for {slug}")
        request = m.sign_event(
            kind=5,
            content=f"deleted {slug}: {reason}",
            tags=[["e", eid] for eid in history] + [["k", str(m.KIND_AGENT_ENGRAM)],
                                                    ["d", dtag]],
            seckey=self._sk,
        )
        self.store.put(request)
        report = {
            "slug": slug,
            "tombstone_id": tombstone["id"],
            "deletion_event_id": request["id"],
            "referenced_event_ids": history,
            "referenced_count": len(history),
        }
        relay_check = getattr(self.store, "verify_deletion", None)
        if callable(relay_check):
            report["relay_deletion"] = relay_check(
                kc=self._kc, d_tag=dtag, tombstone_id=tombstone["id"], slug=slug)
        return report

    def verify_deleted(self, slug: str) -> dict:
        """Prove the slug is gone from every minipae read path.

        Checks: a tombstone head exists, that head's value is None, the index
        has no entry, and a kind-5 request references the slug's d-tag. The
        relay-storage caveat is part of the report, not a footnote.
        """
        if not m.validate_slug(slug):
            raise ValueError(f"invalid slug: {slug!r}")
        dtag = m.d_tag(slug, self._kc)
        heads = self.heads()
        head = heads.get(dtag)
        tombstoned = False
        if head is not None:
            try:
                tombstoned = m.decode_engram(head, self._kc, expected_slug=slug).get("value") is None
            except Exception:
                tombstoned = False
        deletion_events = [
            ev for ev in self._events()
            if ev.get("kind") == 5
            and any(t[0] == "d" and t[1] == dtag for t in ev.get("tags", []))
        ]
        historical = sum(
            1 for ev in self._engram_events()
            if any(t[0] == "d" and t[1] == dtag for t in ev.get("tags", []))
        )
        local_deleted = bool(tombstoned and slug not in self.index())
        tombstone_ids = []
        for ev in self._engram_events():
            if not any(t[0] == "d" and t[1] == dtag for t in ev.get("tags", [])):
                continue
            try:
                if m.decode_engram(ev, self._kc, expected_slug=slug).get("value") is None:
                    tombstone_ids.append((ev.get("created_at", 0), ev["id"]))
            except Exception:
                continue
        tombstone_id = max(tombstone_ids)[1] if tombstone_ids else None
        report = {
            "slug": slug,
            "deleted": local_deleted,
            "local_read_path_deleted": local_deleted,
            "tombstone_id": tombstone_id,
            "in_index": slug in self.index(),
            "readable_value": self.get(slug),
            "nip09_request_ids": [ev["id"] for ev in deletion_events],
            "historical_events_still_held": historical,
            "caveat": ("deletion is proven for the minipae read path; relays that "
                       "ignore NIP-09 may still store historical ciphertext"),
        }
        relay_check = getattr(self.store, "verify_deletion", None)
        if callable(relay_check):
            relay_report = relay_check(kc=self._kc, d_tag=dtag,
                                       tombstone_id=tombstone_id or "", slug=slug)
            report["relay_deletion"] = relay_report
            report["deleted"] = bool(local_deleted
                                     and not relay_report.get("relay_unverified"))
            if relay_report.get("relay_ignored_deletion"):
                report["caveat"] = (
                    "a relay still serves a live head for this slug: the value is "
                    "not gone everywhere, and the ignoring relays are named in "
                    "relay_deletion.ignored")
            elif relay_report.get("relay_unverified"):
                report["caveat"] = (
                    "some relays could not be checked (see "
                    "relay_deletion.unreachable), so deletion cannot be claimed "
                    "for them")
        return report

    # ---- retention --------------------------------------------------------
    def policy_for(self, namespace: str) -> RetentionPolicy:
        return self._policies.get(namespace, self._default_policy)

    def apply_retention(self, namespace: str, *, policy: Optional[RetentionPolicy] = None,
                        now: Optional[int] = None) -> dict:
        """Tombstone entries past the age limit, then beyond the count limit."""
        policy = policy or self.policy_for(namespace)
        now = int(now if now is not None else self._clock())
        live = self.index(namespace)
        expired: list[str] = []
        if policy.max_age_seconds is not None:
            cutoff = now - int(policy.max_age_seconds)
            expired = sorted(slug for slug, meta in live.items()
                             if meta["created_at"] < cutoff)
        survivors = {slug: meta for slug, meta in live.items() if slug not in set(expired)}
        overflow: list[str] = []
        if policy.max_entries is not None and len(survivors) > policy.max_entries:
            ordered = sorted(survivors.items(),
                             key=lambda kv: (kv[1]["created_at"], kv[0]))
            overflow = [slug for slug, _ in ordered[: len(survivors) - policy.max_entries]]
        reports = []
        for slug in expired:
            reports.append(dict(self.delete(slug, reason="retention:age", created_at=now),
                                trigger="age"))
        for slug in overflow:
            reports.append(dict(self.delete(slug, reason="retention:count", created_at=now),
                                trigger="count"))
        return {
            "namespace": namespace,
            "policy": {"max_age_seconds": policy.max_age_seconds,
                       "max_entries": policy.max_entries},
            "now": now,
            "expired_by_age": expired,
            "expired_by_count": overflow,
            "deleted": reports,
            "remaining": sorted(self.index(namespace)),
        }

    # ---- retrieval --------------------------------------------------------
    def retrieve(self, query: str, *, namespace: str, limit: int = 10) -> list[dict]:
        """Deterministic lexical retrieval with provenance, namespace-scoped.

        Precision is honest by construction: a document matches only inside the
        requested namespace, scores by the share of query tokens it contains,
        and ties break deterministically (newest first, then slug). Partial
        matches are returned on purpose — hiding them would inflate precision,
        and the eval fixture reports the resulting fractions as they are.
        """
        if not isinstance(namespace, str) or not namespace:
            raise ValueError("retrieval requires an explicit namespace")
        if limit < 1:
            raise ValueError("limit must be at least 1")
        query_tokens = _tokens(query)
        if not query_tokens:
            return []
        scored: list[tuple[float, dict]] = []
        for dtag, ev in self.heads().items():
            try:
                body = m.decode_engram(ev, self._kc)
            except Exception:
                continue
            slug = body.get("slug")
            value = body.get("value")
            if not slug or value is None or not m.validate_slug(slug):
                continue
            if namespace_of(slug) != namespace:
                continue
            hay = _tokens(slug + " " + str(value))
            matched = query_tokens & hay
            if not matched:
                continue
            score = len(matched) / len(query_tokens)
            scored.append((score, {
                "event_id": ev["id"],
                "slug": slug,
                "namespace": namespace,
                "created_at": ev["created_at"],
                "source": {
                    "store": getattr(self.store, "name", "unknown"),
                    "signer_pubkey": self.agent_pubkey,
                    "d_tag": dtag,
                    "kind": ev["kind"],
                },
                "value": value,
                "score": score,
            }))
        scored.sort(key=lambda pair: (-pair[0], -pair[1]["created_at"], pair[1]["slug"]))
        return [entry for _, entry in scored[:limit]]

    def evaluate(self, fixture: "EvalFixture", *, limit: int = 10) -> dict:
        """Score retrieval against known query→expected-document ids.

        Report shapes use exact fractions (``hits``/``retrieved``) so nothing
        is rounded up: a query that returns a decoy reports e.g. 2/3.
        """
        per_query = []
        total_hits = total_retrieved = total_expected = 0
        for case in fixture.queries:
            ns = case["namespace"]
            expected_slugs = list(case["expected"])
            index = self.index(ns)
            expected_ids = {index[s]["event_id"] for s in expected_slugs if s in index}
            missing = [s for s in expected_slugs if s not in index]
            results = self.retrieve(case["query"], namespace=ns, limit=limit)
            got_ids = {r["event_id"] for r in results}
            hits = expected_ids & got_ids
            retrieved = len(results)
            total_hits += len(hits)
            total_retrieved += retrieved
            total_expected += len(expected_ids)
            per_query.append({
                "query": case["query"],
                "namespace": ns,
                "expected_slugs": expected_slugs,
                "expected_ids": sorted(expected_ids),
                "got_ids": sorted(got_ids),
                "hits": len(hits),
                "retrieved": retrieved,
                "expected": len(expected_ids),
                "precision": f"{len(hits)}/{retrieved}" if retrieved else "0/0",
                "recall": f"{len(hits)}/{len(expected_ids)}" if expected_ids else "0/0",
                "precision_value": (len(hits) / retrieved) if retrieved else 0.0,
                "recall_value": (len(hits) / len(expected_ids)) if expected_ids else 0.0,
                "missing_from_index": missing,
            })
        return {
            "queries": per_query,
            "micro_precision": (f"{total_hits}/{total_retrieved}"
                                if total_retrieved else "0/0"),
            "micro_recall": f"{total_hits}/{total_expected}" if total_expected else "0/0",
            "micro_precision_value": (total_hits / total_retrieved) if total_retrieved else 0.0,
            "micro_recall_value": (total_hits / total_expected) if total_expected else 0.0,
        }

    # ---- export / restore -------------------------------------------------
    def export_namespace(self, namespace: str, *, passphrase: Optional[str] = None,
                         allow_plaintext: bool = False,
                         created_at: Optional[int] = None) -> dict:
        """Portable, self-describing, encrypted export with a signed anchor."""
        if not namespace:
            raise ValueError("export needs a namespace")
        if passphrase is None and not allow_plaintext:
            raise ValueError("export is encrypted by default: pass a passphrase "
                             "(or allow_plaintext=True for dev-only use)")
        if passphrase is not None and len(passphrase) < MIN_PASSPHRASE:
            raise ValueError(f"passphrase must be at least {MIN_PASSPHRASE} characters")
        at = int(created_at if created_at is not None else self._clock())
        live = self.list_namespace(namespace)
        entries = []
        for slug in sorted(live):
            meta = self.index(namespace)[slug]
            entries.append({
                "slug": slug,
                "value": live[slug],
                "created_at": meta["created_at"],
                "event_id": meta["event_id"],
                "provenance": meta["provenance"],
            })
        anchor = memory_anchor.create_anchor(
            {e["slug"]: e["value"] for e in entries}, self._sk,
            created_at=at, aux=DETERMINISTIC_AUX,
        )
        plaintext = _canonical(entries)
        envelope: dict[str, Any] = {
            "schema": EXPORT_SCHEMA,
            "namespace": namespace,
            "agent_pubkey": self.agent_pubkey,
            "owner_pubkey": self.owner_pubkey,
            "exported_at": at,
            "count": len(entries),
            "payload_sha256": hashlib.sha256(plaintext).hexdigest(),
            "anchor": anchor,
            "cipher": None,
        }
        if passphrase is None:
            envelope["payload"] = plaintext.decode("utf-8")
        else:
            salt = secrets.token_bytes(16)
            key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt,
                                      PBKDF2_ITERATIONS, dklen=32)
            envelope["cipher"] = {
                "alg": "nip44-v2",
                "kdf": "pbkdf2-sha256",
                "iterations": PBKDF2_ITERATIONS,
                "salt": salt.hex(),
            }
            envelope["payload"] = m.nip44_encrypt(plaintext.decode("utf-8"), key)
        return envelope

    def restore_export(self, envelope: dict, *, passphrase: Optional[str] = None,
                       store: Optional[EventLog] = None,
                       expect_namespace: Optional[str] = None) -> dict:
        """Restore an export into a (normally fresh) store; anchors must match."""
        if not isinstance(envelope, dict) or envelope.get("schema") != EXPORT_SCHEMA:
            raise ValueError("not a minipae namespace export")
        namespace = envelope.get("namespace")
        if expect_namespace is not None and namespace != expect_namespace:
            raise ValueError(f"export is for namespace {namespace!r}, "
                             f"not {expect_namespace!r}")
        if envelope.get("agent_pubkey") != self.agent_pubkey:
            raise ValueError("export was produced by a different agent key")
        if envelope.get("owner_pubkey") != self.owner_pubkey:
            raise ValueError("export was produced for a different owner")
        cipher = envelope.get("cipher")
        payload = envelope.get("payload")
        if cipher is None:
            plaintext = str(payload).encode("utf-8")
        else:
            if not isinstance(cipher, dict) or cipher.get("alg") != "nip44-v2":
                raise ValueError("unsupported payload cipher")
            if passphrase is None:
                raise ValueError("this export is encrypted: pass the passphrase")
            key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"),
                                      bytes.fromhex(cipher["salt"]),
                                      int(cipher["iterations"]), dklen=32)
            plaintext = m.nip44_decrypt(str(payload), key).encode("utf-8")
        if hashlib.sha256(plaintext).hexdigest() != envelope.get("payload_sha256"):
            raise ValueError("export payload integrity check failed")
        entries = json.loads(plaintext)
        if not isinstance(entries, list) or len(entries) != envelope.get("count"):
            raise ValueError("export count does not match its entries")
        target = store or self.store
        restored_ids = []
        values: dict[str, str] = {}
        for entry in entries:
            slug, value = entry.get("slug"), entry.get("value")
            if not m.validate_slug(slug) or namespace_of(slug) != namespace:
                raise ValueError(f"export entry outside its namespace: {slug!r}")
            if value is None:
                raise ValueError("an export must not contain tombstones")
            ev = _engram_event(slug, {
                "slug": slug,
                "value": value,
                "provenance": entry.get("provenance") or {
                    "schema": TOMBSTONE_SCHEMA,
                    "created_by": self._pub.hex(),
                    "created_at": entry.get("created_at"),
                    "restored": True,
                },
            }, self._sk, self._owner, created_at=int(entry.get("created_at")))
            if not target.put(ev):
                raise RuntimeError(f"restore failed for {slug}")
            restored_ids.append(ev["id"])
            values[slug] = value
        rebuilt = memory_anchor.create_anchor(
            values, self._sk, created_at=int(envelope.get("exported_at")),
            aux=DETERMINISTIC_AUX,
        )
        exported_anchor = envelope.get("anchor")
        return {
            "namespace": namespace,
            "restored": len(values),
            "store": getattr(target, "name", "unknown"),
            "event_ids": restored_ids,
            "anchor_match": _canonical(rebuilt) == _canonical(exported_anchor),
            "anchor_verified": memory_anchor.verify_anchor(exported_anchor),
            "anchor": rebuilt,
        }


# --------------------------------------------------------------------------
# tenant isolation
# --------------------------------------------------------------------------

class Tenant:
    """One namespace, enforced before any store access."""

    def __init__(self, repo: EngramRepo, namespace: str) -> None:
        ns = m.normalize_slug_segment(namespace)
        if ns in {"core", "mem", "sys"}:
            raise ValueError(f"{namespace!r} cannot be a tenant namespace")
        self.repo = repo
        self.namespace = ns
        self.prefix = f"mem/{ns}/"

    def _check(self, slug: str) -> str:
        if not m.validate_slug(slug):
            raise ValueError(f"invalid slug: {slug!r}")
        if namespace_of(slug) != self.namespace:
            raise NamespaceDenied(
                f"slug {slug!r} is outside mem/{self.namespace}/* "
                f"(namespace: {namespace_of(slug)!r})"
            )
        return slug

    def slug(self, *segments: str) -> str:
        return m.build_slug(self.namespace, *segments)

    def _resolve(self, key: str) -> str:
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"key must be a non-empty string: {key!r}")
        if key == "core" or key.startswith(("mem/", "sys/")):
            return self._check(key)
        return self._check(self.slug(*key.split("/")))

    def put(self, key: str, value: str, **kwargs: Any) -> dict:
        return self.repo.put(self._resolve(key), value, **kwargs)

    def get(self, key: str) -> Optional[str]:
        return self.repo.get(self._resolve(key))

    def delete(self, key: str, **kwargs: Any) -> dict:
        return self.repo.delete(self._resolve(key), **kwargs)

    def list(self) -> dict[str, str]:
        return self.repo.list_namespace(self.namespace)

    def index(self) -> dict[str, dict]:
        return self.repo.index(self.namespace)

    def retrieve(self, query: str, *, limit: int = 10) -> list[dict]:
        return self.repo.retrieve(query, namespace=self.namespace, limit=limit)

    def export(self, **kwargs: Any) -> dict:
        return self.repo.export_namespace(self.namespace, **kwargs)

    def restore(self, envelope: dict, **kwargs: Any) -> dict:
        kwargs.setdefault("expect_namespace", self.namespace)
        return self.repo.restore_export(envelope, **kwargs)


# --------------------------------------------------------------------------
# retrieval eval fixture
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class EvalFixture:
    """A known corpus and known query→expected-document slugs."""

    documents: tuple[tuple[str, str, str, int], ...]  # (namespace, slug, value, order)
    queries: tuple[dict, ...]

    def seed(self, repo: EngramRepo, *, base_time: int = 1_700_000_000) -> None:
        for order, (_, slug, value, _) in enumerate(self.documents):
            repo.put(slug, value, created_at=base_time + order)


#: Two tenants, one deliberate decoy. Expected ids are resolved from the
#: live index at evaluation time (event ids are randomised by NIP-44 nonces),
#: which is why the fixture names expected documents by slug.
EVAL_FIXTURE = EvalFixture(
    documents=(
        ("acme", "mem/acme/support/invoice-dispute",
         "Customer disputed invoice 4471 over a double charge", 0),
        ("acme", "mem/acme/support/refund-policy",
         "Refund policy: refunds within 30 days on invoice errors", 1),
        ("acme", "mem/acme/support/delivery-delay",
         "Delivery delay on pallet 22 to the Krakow warehouse", 2),
        ("acme", "mem/acme/sales/lead-acme-poland",
         "Lead: invoice software buyer, wants a refund clause", 3),
        ("globex", "mem/globex/support/invoice-dispute",
         "Globex customer disputed invoice 9002, refused a double charge", 4),
        ("globex", "mem/globex/support/refund-policy",
         "Globex refund policy: 14 days, credit note only", 5),
        ("acme", "mem/acme/hr/onboarding",
         "Onboarding checklist for new warehouse staff", 6),
        ("acme", "mem/acme/hr/holiday-calendar",
         "Holiday calendar 2027 published for all staff", 7),
    ),
    queries=(
        {"query": "invoice dispute refund", "namespace": "acme",
         "expected": ("mem/acme/support/invoice-dispute",
                      "mem/acme/sales/lead-acme-poland")},
        {"query": "refund policy days", "namespace": "acme",
         "expected": ("mem/acme/support/refund-policy",)},
        {"query": "warehouse delivery", "namespace": "acme",
         "expected": ("mem/acme/support/delivery-delay",)},
        {"query": "holiday calendar", "namespace": "acme",
         "expected": ("mem/acme/hr/holiday-calendar",)},
        {"query": "refund policy", "namespace": "globex",
         "expected": ("mem/globex/support/refund-policy",)},
    ),
)
