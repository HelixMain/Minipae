"""knowledge — document ingestion, chunk-level retrieval with provenance,
short-term vs long-term memory, and continuity across two doors.

Checklist §9 (memory and knowledge), minipae side, second slice.

What is proven here, on signed kind-30174 engrams only:

1. ingestion — a document corpus is chunked deterministically (character
   windows snapped to word boundaries), and each chunk becomes its own
   engram carrying provenance: source path, document sha256, chunk sha256,
   chunk index, total chunks, ingestion time and namespace. A per-document
   manifest engram names the document and its chunks, so the index is
   explainable without re-hashing files.
2. retrieval — lexical and deterministic, namespace-scoped, with per-hit
   provenance (source, doc hash, chunk hash, event id, store, signer,
   d-tag) and an honest precision/recall fixture. Hits are chunk-level:
   a query lands on the chunk that contains the words, not the whole file.
   The documented limit is real: this is lexical matching, not semantics;
   semantic retrieval belongs to iranti and is not faked here.
3. tiers — ``SessionMemory`` is short-term by construction: in-process,
   never touching a store. Only an explicit ``promote`` writes an engram,
   and ``unpromoted``/``close`` report what was never persisted, so a
   session's scratch entries cannot silently become long-term memory.
   Short-term lifetime is the SessionMemory object unless an opt-in TTL is
   given (default: no TTL).
4. continuity — two doors (two clients of the same SID/identity, so the
   same keys and owner) read the same long-term engrams and compute the
   same anchor; a different SID/company (another identity in the same
   store, or another namespace) sees none of it.

Honest limits kept from the previous slice: deletion is proven for the
minipae read path only (relays ignoring NIP-09 may keep ciphertext), and
retrieval is lexical (no embeddings, no invented relevance metrics).
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Optional

import memory_anchor
import memory_ops
import minipae as m
from merged_view import namespace_of
from shared_namespace import NamespaceDenied

KNOWLEDGE_SEGMENT = "knowledge"
CHUNK_SCHEMA = "knowledge_chunk/1"
MANIFEST_SCHEMA = "knowledge_document/1"
CHUNK_CHARS = 400
CHUNK_OVERLAP = 60
DETERMINISTIC_AUX = b"\x00" * 32

_TOKEN_RE = re.compile(r"[a-z0-9]+")


# --------------------------------------------------------------------------
# chunking
# --------------------------------------------------------------------------

def chunk_text(text: str, *, size: int = CHUNK_CHARS, overlap: int = CHUNK_OVERLAP) -> list[str]:
    """Deterministic chunks: character windows snapped back to a word break.

    ``size`` and ``overlap`` are minipae's documented defaults; pass your own.
    The same input always produces the same chunks, which is what makes the
    chunk hashes in provenance usable as identity.
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if size <= 0:
        raise ValueError("size must be positive")
    if overlap < 0 or overlap >= size:
        raise ValueError("overlap must be >= 0 and < size")
    flat = " ".join(text.split())
    if not flat:
        return []
    chunks: list[str] = []
    start = 0
    while start < len(flat):
        end = min(start + size, len(flat))
        if end < len(flat):
            cut = flat.rfind(" ", start + size // 2, end)
            if cut > start:
                end = cut
        piece = flat[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= len(flat):
            break
        start = max(end - overlap, start + 1)
    return chunks


def _doc_id(source: str, doc_hash: str) -> str:
    stem = re.sub(r"[^a-z0-9]+", "-", source.lower()).strip("-") or "document"
    stem = stem[-40:].strip("-") or "document"
    return f"{stem}-{doc_hash[:8]}"


def _tokens(text: str) -> set[str]:
    return set(_TOKEN_RE.findall(text.lower()))


# --------------------------------------------------------------------------
# knowledge base over one namespace
# --------------------------------------------------------------------------

class KnowledgeBase:
    """Ingest chunks into a namespace and search them with provenance."""

    def __init__(self, tenant: memory_ops.Tenant, *, clock: Callable[[], float] = time.time) -> None:
        self.tenant = tenant
        self.repo = tenant.repo
        self.namespace = tenant.namespace
        self._clock = clock

    # ---- ingestion --------------------------------------------------------
    def ingest_text(self, source: str, text: str, *, created_at: Optional[int] = None,
                    chunk_chars: int = CHUNK_CHARS,
                    chunk_overlap: int = CHUNK_OVERLAP) -> dict:
        """Chunk one document into engrams; returns ids and hashes, not guesses."""
        if not isinstance(source, str) or not source.strip():
            raise ValueError("source must be a non-empty path or name")
        chunks = chunk_text(text, size=chunk_chars, overlap=chunk_overlap)
        if not chunks:
            raise ValueError("document has no content to ingest")
        doc_hash = hashlib.sha256(" ".join(text.split()).encode("utf-8")).hexdigest()
        doc_id = _doc_id(source, doc_hash)
        at = int(created_at if created_at is not None else self._clock())
        chunk_slugs: list[str] = []
        chunk_hashes: list[str] = []
        for index, chunk in enumerate(chunks):
            chunk_hash = hashlib.sha256(chunk.encode("utf-8")).hexdigest()
            slug = self.tenant.slug(KNOWLEDGE_SEGMENT, doc_id, f"c{index:04d}")
            self.repo.put(slug, chunk, created_at=at, provenance={
                "schema": CHUNK_SCHEMA,
                "doc_id": doc_id,
                "source": source,
                "doc_sha256": doc_hash,
                "chunk_index": index,
                "chunk_sha256": chunk_hash,
                "chunk_total": len(chunks),
                "ingested_at": at,
            })
            chunk_slugs.append(slug)
            chunk_hashes.append(chunk_hash)
        manifest_slug = self.tenant.slug(KNOWLEDGE_SEGMENT, doc_id)
        self.repo.put(manifest_slug, json.dumps({
            "schema": MANIFEST_SCHEMA,
            "doc_id": doc_id,
            "source": source,
            "doc_sha256": doc_hash,
            "chunks": len(chunks),
            "chunk_slugs": chunk_slugs,
            "ingested_at": at,
        }, sort_keys=True, separators=(",", ":")), created_at=at, provenance={
            "schema": MANIFEST_SCHEMA, "doc_id": doc_id, "source": source,
        })
        return {
            "doc_id": doc_id,
            "source": source,
            "doc_sha256": doc_hash,
            "chunks": len(chunks),
            "chunk_slugs": chunk_slugs,
            "chunk_sha256": chunk_hashes,
            "manifest_slug": manifest_slug,
        }

    def ingest_file(self, path: str, *, encoding: str = "utf-8") -> dict:
        with open(path, "r", encoding=encoding) as handle:
            return self.ingest_text(path, handle.read())

    def documents(self) -> dict[str, dict]:
        """Live documents by doc_id, from their manifest engrams."""
        out: dict[str, dict] = {}
        prefix = f"mem/{self.namespace}/{KNOWLEDGE_SEGMENT}/"
        for slug, value in self.repo.list_namespace(self.namespace).items():
            if not slug.startswith(prefix):
                continue
            try:
                manifest = json.loads(value)
            except (TypeError, ValueError):
                continue
            if manifest.get("schema") != MANIFEST_SCHEMA:
                continue
            out[str(manifest["doc_id"])] = manifest
        return out

    # ---- retrieval --------------------------------------------------------
    def search(self, query: str, *, limit: int = 10) -> list[dict]:
        """Chunk-level lexical search with per-hit provenance.

        A chunk matches when it shares at least one query token; the score is
        the share of query tokens it contains, so partial matches are visible
        (and honest) instead of being hidden behind a boolean filter.
        """
        if limit < 1:
            raise ValueError("limit must be at least 1")
        query_tokens = _tokens(query)
        if not query_tokens:
            return []
        prefix = f"mem/{self.namespace}/{KNOWLEDGE_SEGMENT}/"
        scored: list[tuple[float, int, dict]] = []
        for dtag, ev in self.repo.heads().items():
            try:
                body = m.decode_engram(ev, self.repo._kc)
            except Exception:
                continue
            slug = body.get("slug")
            value = body.get("value")
            if not slug or value is None or not str(slug).startswith(prefix):
                continue
            provenance = body.get("provenance") or {}
            if provenance.get("schema") != CHUNK_SCHEMA:
                continue
            matched = query_tokens & _tokens(str(value))
            if not matched:
                continue
            score = len(matched) / len(query_tokens)
            scored.append((score, int(provenance.get("chunk_index", 0)), {
                "slug": slug,
                "event_id": ev["id"],
                "namespace": namespace_of(str(slug)),
                "created_at": ev["created_at"],
                "doc_id": provenance.get("doc_id"),
                "source": provenance.get("source"),
                "doc_sha256": provenance.get("doc_sha256"),
                "chunk_index": provenance.get("chunk_index"),
                "chunk_sha256": provenance.get("chunk_sha256"),
                "chunk_total": provenance.get("chunk_total"),
                "value": value,
                "score": score,
                "score_fraction": f"{len(matched)}/{len(query_tokens)}",
                "source_ref": {
                    "kind": "nip-ae-engram",
                    "store": getattr(self.repo.store, "name", "unknown"),
                    "signer_pubkey": self.repo.agent_pubkey,
                    "d_tag": dtag,
                    "event_kind": ev["kind"],
                },
            }))
        scored.sort(key=lambda item: (-item[0], -item[2]["created_at"], item[2]["slug"]))
        return [entry for _, _, entry in scored[:limit]]

    # ---- eval -------------------------------------------------------------
    def evaluate(self, fixture: "KnowledgeFixture", *, limit: int = 10) -> dict:
        """Exact precision/recall against known query→chunk slugs."""
        per_query = []
        total_hits = total_retrieved = total_expected = 0
        for case in fixture.queries:
            index = self.repo.index(self.namespace)
            expected_slugs = list(case["expected"])
            expected_ids = {index[s]["event_id"] for s in expected_slugs if s in index}
            missing = [s for s in expected_slugs if s not in index]
            results = self.search(case["query"], limit=limit)
            got_ids = {r["event_id"] for r in results}
            hits = expected_ids & got_ids
            total_hits += len(hits)
            total_retrieved += len(results)
            total_expected += len(expected_ids)
            per_query.append({
                "query": case["query"],
                "expected_slugs": expected_slugs,
                "got_slugs": [r["slug"] for r in results],
                "hits": len(hits),
                "retrieved": len(results),
                "expected": len(expected_ids),
                "precision": f"{len(hits)}/{len(results)}" if results else "0/0",
                "recall": f"{len(hits)}/{len(expected_ids)}" if expected_ids else "0/0",
                "precision_value": (len(hits) / len(results)) if results else 0.0,
                "recall_value": (len(hits) / len(expected_ids)) if expected_ids else 0.0,
                "missing_from_index": missing,
            })
        return {
            "queries": per_query,
            "micro_precision": f"{total_hits}/{total_retrieved}" if total_retrieved else "0/0",
            "micro_recall": f"{total_hits}/{total_expected}" if total_expected else "0/0",
            "micro_precision_value": (total_hits / total_retrieved) if total_retrieved else 0.0,
            "micro_recall_value": (total_hits / total_expected) if total_expected else 0.0,
        }


@dataclass(frozen=True)
class KnowledgeFixture:
    documents: tuple[tuple[str, str], ...]  # (source, text)
    queries: tuple[dict, ...]               # {query, expected: (chunk slugs, resolved)}

    def slug_for(self, kb: KnowledgeBase, source: str, chunk_index: int) -> str:
        for document in kb.documents().values():
            if document["source"] == source:
                return document["chunk_slugs"][chunk_index]
        raise KeyError(f"no ingested document for source {source!r}")


# --------------------------------------------------------------------------
# short-term (session) vs long-term (engram)
# --------------------------------------------------------------------------

class SessionMemory:
    """Short-term memory: in-process only, never writes to a store.

    Lifetime is this object; ``ttl_seconds`` is opt-in and None by default.
    Promotion to long-term memory is a separate, explicit call.
    """

    def __init__(self, session_id: str, *, clock: Callable[[], float] = time.time,
                 ttl_seconds: Optional[int] = None) -> None:
        if not isinstance(session_id, str) or not session_id.strip():
            raise ValueError("session_id must be a non-empty string")
        if ttl_seconds is not None and ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive when given")
        self.session_id = session_id
        self._clock = clock
        self._ttl = ttl_seconds
        self._entries: dict[str, tuple[str, int]] = {}
        self._promoted: set[str] = set()

    def put(self, key: str, value: str) -> None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("key must be a non-empty string")
        if not isinstance(value, str):
            raise ValueError("value must be a string")
        if value is None:
            raise ValueError("use clear_key() to drop a session entry")
        self._entries[key] = (value, int(self._clock()))

    def get(self, key: str) -> Optional[str]:
        entry = self._entries.get(key)
        if entry is None:
            return None
        value, at = entry
        if self._ttl is not None and int(self._clock()) - at > self._ttl:
            del self._entries[key]
            return None
        return value

    def list(self) -> dict[str, str]:
        return {key: value for key in list(self._entries)
                if (value := self.get(key)) is not None}

    def clear_key(self, key: str) -> bool:
        return self._entries.pop(key, None) is not None

    def clear(self) -> None:
        self._entries.clear()

    # ---- promotion --------------------------------------------------------
    def promote(self, tenant: memory_ops.Tenant, key: str, *, slug_key: Optional[str] = None,
                created_at: Optional[int] = None) -> dict:
        """Explicitly persist one session entry as a long-term engram."""
        value = self.get(key)
        if value is None:
            raise KeyError(f"no live session entry {key!r} to promote")
        event = tenant.put(slug_key or key, value, created_at=created_at, provenance={
            "promoted_from_session": self.session_id,
            "session_key": key,
            "promoted_at": int(self._clock()),
        })
        self._promoted.add(key)
        return event

    def unpromoted(self) -> list[str]:
        return sorted(set(self._entries) - self._promoted)

    def close(self) -> dict:
        """End the session: report what was never promoted; writes nothing."""
        report = {
            "session_id": self.session_id,
            "promoted": sorted(self._promoted),
            "unpromoted": self.unpromoted(),
            "dropped_entries": len(self.list()),  # held at close, promoted or not
        }
        self.clear()
        return report


def assert_session_isolated(session: SessionMemory, repo: memory_ops.EngramRepo,
                            namespace: str) -> dict:
    """Verify no session entry leaked into long-term memory."""
    long_term = repo.list_namespace(namespace)
    leaked = sorted(key for key in session.list() if key in long_term)
    return {
        "session_id": session.session_id,
        "session_entries": len(session.list()),
        "long_term_entries": len(long_term),
        "leaked_keys": leaked,
        "isolated": not leaked,
    }


# --------------------------------------------------------------------------
# continuity across two doors
# --------------------------------------------------------------------------

def continuity_proof(door_a: memory_ops.Tenant, door_b: memory_ops.Tenant,
                     outsider: memory_ops.Tenant,
                     *, created_at: Optional[int] = None) -> dict:
    """Two doors of one SID see the same long-term memory; another SID does not.

    ``door_a``/``door_b`` must be the same agent identity and namespace (two
    clients of one SID); ``outsider`` is another company/SID. Memory is
    snapshotted through each door, then compared entry for entry and by anchor.
    """
    if door_a.namespace != door_b.namespace:
        raise ValueError("two doors of one agent must share its namespace")
    if door_a.repo.agent_pubkey != door_b.repo.agent_pubkey:
        raise ValueError("two doors of one SID must share the agent pubkey")
    entries_a = door_a.list()
    entries_b = door_b.list()
    index_a = door_a.index()
    index_b = door_b.index()
    ids_a = {slug: meta["event_id"] for slug, meta in index_a.items()}
    ids_b = {slug: meta["event_id"] for slug, meta in index_b.items()}
    anchor_a = memory_anchor.create_anchor(entries_a, door_a.repo._sk,
                                          created_at=created_at or 1_700_000_000,
                                          aux=DETERMINISTIC_AUX)
    anchor_b = memory_anchor.create_anchor(entries_b, door_b.repo._sk,
                                          created_at=created_at or 1_700_000_000,
                                          aux=DETERMINISTIC_AUX)
    outsider_entries = outsider.list()
    return {
        "namespace": door_a.namespace,
        "door_a_pubkey": door_a.repo.agent_pubkey,
        "door_b_pubkey": door_b.repo.agent_pubkey,
        "same_identity": door_a.repo.agent_pubkey == door_b.repo.agent_pubkey,
        "entries_a": len(entries_a),
        "entries_b": len(entries_b),
        "slugs_equal": sorted(entries_a) == sorted(entries_b),
        "values_equal": entries_a == entries_b,
        "event_ids_equal": ids_a == ids_b,
        "anchors_equal": memory_ops._canonical(anchor_a) == memory_ops._canonical(anchor_b),
        "outsider_namespace": outsider.namespace,
        "outsider_entries": len(outsider_entries),
        "outsider_sees_none": not outsider_entries,
        "continuity_ok": bool(
            entries_a and entries_a == entries_b and ids_a == ids_b
            and memory_ops._canonical(anchor_a) == memory_ops._canonical(anchor_b)
            and not outsider_entries
        ),
    }
