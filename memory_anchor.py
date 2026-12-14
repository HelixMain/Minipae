"""memory_anchor — anchor a memory root, then PROVE recovery from it.

Round 4 (SID spec §26-28, locked order 12), minipae side only. The SID-side
interface is routed through Bino and deliberately not guessed here; what
minipae owns is the memory-side guarantee:

    issuance:   entries ──► memory root ──► signed anchor ──► calendar proof
    recovery:   recovered entries/events ──► recomputed root ──► must match
                the anchor (signature, root, per-slug leaves) and the
                calendar attestation ──► recovered / missing / mismatched /
                extra, explicitly. "Mostly recovered" is a failing report,
                never a silent partial success.

Definitions (all canonical JSON/sha256, same conventions as signed_records):

    leaf(slug, value) = sha256(b"memory-root/v1\\x00leaf\\x00" || slug || 0x00
                               || canonical(value))
    root              = sha256(b"memory-root/v1\\x00root\\x00" || count
                               || leaf_1 || ... || leaf_n)   (slug-sorted)

Tombstones (value None) are absent memory: they never enter a root, on
either the issuance or the recovery side, so both sides agree by
construction rather than by convention.

The anchor is the agent's BIP-340 signature over {root, manifest hash,
entry count, signer pubkey, created_at} — swapping any of them breaks
verification. The calendar proof is the OpenTimestamps-shaped step in
minipae's own format: a detached attestation, signed by a calendar key,
over the anchor digest and an attested time. It carries the same
information as an OTS calendar stamp (this root digest existed by this
time, per this calendar) without claiming OTS wire interop: real
OpenTimestamps calendar interop lives in ``ots_calendar.py`` (an
env-gated live wire probe over the anchor digest), kept deliberately
separate so this module's proof format never masquerades as an OTS
stamp.

Recovery inputs may be a plain recovered-entry dict (an exported bundle,
a fresh ScopedClient.list(), …) or raw relay events: the events path runs
minipae's own read path (select_heads signature check → decode_body),
refuses heads signed by anyone other than the anchored agent, and feeds
the decoded live entries into the same recovery check.

External-root mode (option A, routed via Bino): SID computes a
``namespace_root`` — a Merkle root over sha256(d_tag:content_hash) of its
sealed blobs — and exports exactly ``{namespace_root: 64-hex,
ns_id: 16-hex, count: int, entries: {slug: {d_tag, content_hash}}}``
(slug-sorted, live engrams only; see create_external_anchor). That
root and the internal plaintext
root above differ BY CONSTRUCTION and must never be compared byte-equal.
In external mode the anchor instead signs SID's supplied root digest +
index manifest (slug -> {d_tag, content_hash}); verification checks the
signature binds exactly those inputs (minipae does not recompute SID's
Merkle fold), and recovery checks a recovered index against the signed
manifest. SID's published export shape (sid-memory-adapters 1a673f6) is exactly
{namespace_root: 64-hex, ns_id: 16-hex, count: int,
 entries: {slug: {d_tag, content_hash}}} slug-sorted, live engrams
only; content_hash = sha256(sealed stored blob) as recorded on the
put path (never plaintext), and an empty namespace exports
namespace_root = sha256("sidmem/empty-root"), entries {}, count 0.
On the events path an index entry is derived as (SID adjudication,
probe-proven via Bino): d_tag uses the same HMAC formula/domain on
both sides but a DIFFERENT key by construction — SID derives
namespace_key = HMAC(root_secret, "sidmem-kdf/v1|nskey|owner|agent|ns_id"),
while minipae events decode with conversation_key(seckey, owner)
(ECDH, NIP-44). So external_index_from_events / recover_from_events
take a separate ``dtag_key`` (defaulting to the decode key ``kc``)
for d_tag; minipae never derives SID's namespace_key itself — the
caller (SID side) supplies it. And content_hash = sha256(str(decoded
body["value"]) utf-8) — SID hashes its AES-256-GCM sealed blob, which
is the stored VALUE inside the engram, never the NIP-44 event
envelope (random nonce + JSON + provenance) in ev["content"].

HARD RULE: a minipae calendar proof must never be copied into a SID
certificate ``time.ots_proof`` / ``anchored=true`` claim, and an
``ots_calendar`` calendar response (a pending attestation) is not an
"anchored in Bitcoin" claim either; both only ever attest minipae's own
anchor digest, in minipae's own format.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from typing import Any, Optional

import minipae as m

ANCHOR_SCHEMA = "memory_root_anchor/1"
EXTERNAL_ANCHOR_SCHEMA = "memory_root_anchor_external/1"
EXTERNAL_MODE = "external"
PROOF_SCHEMA = "memory_anchor_calendar_proof/1"

_ROOT_DOMAIN = b"memory-root/v1\x00"
_ANCHOR_DOMAIN = b"memory_root_anchor/1\n"
_CALENDAR_DOMAIN = b"memory_anchor_calendar/1\n"


def canonical(obj: Any) -> bytes:
    import json
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _leaf(slug: str, value: Any) -> str:
    return hashlib.sha256(
        _ROOT_DOMAIN + b"leaf\x00" + slug.encode("utf-8") + b"\x00" + canonical(value)
    ).hexdigest()


def _live_entries(entries: dict) -> dict:
    """Validated, tombstone-free view of an entry dict."""
    out = {}
    for slug, value in entries.items():
        if value is None:
            continue
        if not m.validate_slug(str(slug)):
            raise ValueError(f"invalid slug: {slug!r}")
        out[str(slug)] = value
    return out


def memory_root(entries: dict) -> str:
    """The memory root of a live-entry dict (order-independent)."""
    live = _live_entries(entries)
    leaves = b"".join(bytes.fromhex(_leaf(s, live[s])) for s in sorted(live))
    return hashlib.sha256(
        _ROOT_DOMAIN + b"root\x00" + len(live).to_bytes(8, "big") + leaves
    ).hexdigest()


def root_manifest(entries: dict) -> dict[str, str]:
    """Per-slug leaf hashes — the recovery checklist an anchor commits to."""
    live = _live_entries(entries)
    return {slug: _leaf(slug, live[slug]) for slug in sorted(live)}


# --------------------------------------------------------------------------
# external root/index (SID-exported namespace_root mode)
# --------------------------------------------------------------------------

def _hex64(value: Any, field: str) -> str:
    """A 64-hex digest, normalised to lowercase; anything else is malformed."""
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError(f"{field} must be 64 hex chars, got {value!r}")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise ValueError(f"{field} must be 64 hex chars, got {value!r}") from None
    if len(raw) != 32:
        raise ValueError(f"{field} must be 64 hex chars, got {value!r}")
    return value.lower()


def _hex16(value: Any, field: str) -> str:
    """A 16-hex namespace id, normalised to lowercase; else malformed."""
    if not isinstance(value, str) or len(value) != 16:
        raise ValueError(f"{field} must be 16 hex chars, got {value!r}")
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        raise ValueError(f"{field} must be 16 hex chars, got {value!r}") from None
    if len(raw) != 8:
        raise ValueError(f"{field} must be 16 hex chars, got {value!r}")
    return value.lower()


def normalize_external_index(
    source: Any, namespace_root: Optional[str] = None
) -> tuple[Optional[str], dict[str, dict[str, str]]]:
    """Validate/normalise an externally supplied root + index. Fail closed.

    Accepted shapes (SID's published export shape and its twins):
      {"namespace_root": <64-hex>, "ns_id": <16-hex>, "count": <int>,
       "entries": {slug: {"d_tag": <64-hex>, "content_hash": <64-hex>}}}
      {"namespace_root": <64-hex>, "entries": {slug: {...}, ...}}
      [{slug, d_tag, content_hash}, ...]
      {slug: {"d_tag": <64-hex>, "content_hash": <64-hex>}, ...}
    Returns (root_or_None, {slug: {d_tag, content_hash}} slug-sorted).
    Raises ValueError on any malformed, duplicate, or unstamped input:
    unknown keys, non-64-hex digests, bad ns_id, a count that disagrees
    with the entry count, invalid/duplicate slugs, or a payload root
    that disagrees with an explicitly supplied root.
    """
    root: Optional[str] = (
        _hex64(namespace_root, "namespace_root") if namespace_root is not None else None
    )
    entries: Any = source
    payload_count: Optional[int] = None
    if isinstance(source, dict) and (
        "entries" in source or "namespace_root" in source
        or "ns_id" in source or "count" in source
    ):
        unknown = set(source) - {"namespace_root", "entries", "ns_id", "count"}
        if unknown:
            raise ValueError(f"external payload has unknown keys: {sorted(unknown)}")
        if "entries" not in source:
            raise ValueError("external payload is missing 'entries'")
        if "namespace_root" in source:
            payload_root = _hex64(source["namespace_root"], "namespace_root")
            if root is not None and payload_root != root:
                raise ValueError("namespace_root disagrees with supplied root")
            root = payload_root
        if "ns_id" in source:
            _hex16(source["ns_id"], "ns_id")
        if "count" in source:
            c = source["count"]
            if not isinstance(c, int) or isinstance(c, bool) or c < 0:
                raise ValueError(f"count must be a non-negative int, got {c!r}")
            payload_count = c
        entries = source["entries"]
    index: dict[str, dict[str, str]] = {}
    if isinstance(entries, dict):
        items = [(slug, entry) for slug, entry in entries.items()]
    elif isinstance(entries, (list, tuple)):
        items = []
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {"slug", "d_tag", "content_hash"}:
                raise ValueError(f"malformed external entry: {entry!r}")
            items.append((entry["slug"], entry))
    else:
        raise ValueError(f"external index must be a list or dict, got {type(entries)!r}")
    for slug, entry in items:
        if not isinstance(slug, str) or not m.validate_slug(slug):
            raise ValueError(f"invalid slug in external index: {slug!r}")
        if slug in index:
            raise ValueError(f"duplicate slug in external index: {slug!r}")
        if not isinstance(entry, dict) or set(entry) - {"slug", "d_tag", "content_hash"}:
            raise ValueError(f"malformed external entry for {slug!r}: {entry!r}")
        if "d_tag" not in entry or "content_hash" not in entry:
            raise ValueError(f"external entry for {slug!r} needs d_tag and content_hash")
        index[slug] = {
            "content_hash": _hex64(entry["content_hash"], "content_hash"),
            "d_tag": _hex64(entry["d_tag"], "d_tag"),
        }
    if payload_count is not None and payload_count != len(index):
        raise ValueError(
            f"count {payload_count} disagrees with {len(index)} entries")
    return root, {slug: index[slug] for slug in sorted(index)}


def sealed_content_hash(content: str) -> str:
    """content_hash: sha256 of the sealed stored blob (SID semantics).

    The input is the sealed VALUE (the decoded engram body["value"],
    SID's AES-256-GCM seal() output as stored) — NOT the NIP-44 event
    envelope in ev["content"], whose random nonce makes its hash
    differ from SID's on every build."""
    return hashlib.sha256(str(content).encode("utf-8")).hexdigest()


def _dtag_key(kc: bytes, dtag_key: Optional[bytes]) -> bytes:
    """Key for d_tag derivation: the supplied dtag_key, else kc.

    SID's namespace_key differs from minipae's NIP-44 conversation key
    by construction (see module docstring), so production SID-aligned
    callers pass it explicitly. Fail closed on a non-bytes/empty key
    rather than silently deriving d_tags under a wrong key."""
    if dtag_key is None:
        return kc
    if not isinstance(dtag_key, (bytes, bytearray)) or len(dtag_key) == 0:
        raise ValueError("dtag_key must be non-empty bytes")
    return bytes(dtag_key)


def external_index_from_events(
    events: list[dict], kc: bytes, *,
    expected_pubkey: Optional[str] = None,
    dtag_key: Optional[bytes] = None,
) -> dict[str, dict[str, str]]:
    """Index entries {slug: {d_tag, content_hash}} from raw events.

    Signature-valid heads only (select_heads), tombstones omitted,
    undecryptable heads skipped; with ``expected_pubkey``, heads signed
    by anyone else are skipped before decoding. Decoding uses ``kc``
    (minipae conversation_key); d_tag uses ``dtag_key`` when given —
    SID's namespace_key in production — and ``kc`` by default.
    content_hash is sha256(str(decoded body["value"])) — SID's sealed
    stored value, never the ev["content"] NIP-44 envelope."""
    dk = _dtag_key(kc, dtag_key)
    out: dict[str, dict[str, str]] = {}
    for ev in m.select_heads(events, kc, dtag_key=dk,
                             require_dtag_binding=False).values():
        if expected_pubkey is not None and ev.get("pubkey", "").lower() != expected_pubkey.lower():
            continue
        try:
            body = m.decode_body(ev, kc)
        except Exception:
            continue
        slug, value = body.get("slug"), body.get("value")
        if slug and value is not None:
            out[str(slug)] = {
                "content_hash": sealed_content_hash(value),
                "d_tag": m.d_tag(str(slug), dk),
            }
    return {slug: out[slug] for slug in sorted(out)}


# --------------------------------------------------------------------------
# anchor (issuance)
# --------------------------------------------------------------------------

def _anchor_header(anchor: dict) -> dict:
    if anchor.get("schema") == EXTERNAL_ANCHOR_SCHEMA:
        header = {k: anchor[k] for k in
                  ("schema", "mode", "pubkey", "created_at", "root",
                   "namespace_root", "entry_count", "index_sha256")}
        # SID export fields are bound when present (anchors minted
        # before the published shape lacked them and still verify)
        for k in ("ns_id", "count"):
            if k in anchor:
                header[k] = anchor[k]
        return header
    return {k: anchor[k] for k in
            ("schema", "pubkey", "created_at", "root", "entry_count", "manifest_sha256")}


def _anchor_digest(anchor: dict) -> bytes:
    return hashlib.sha256(_ANCHOR_DOMAIN + canonical(_anchor_header(anchor))).digest()


def create_anchor(
    entries: Optional[dict] = None,
    seckey: bytes = b"",
    *,
    created_at: Optional[int] = None,
    external_root: Optional[str] = None,
    external_index: Any = None,
    ns_id: Optional[str] = None,
    aux: Optional[bytes] = None,
) -> dict:
    """Anchor memory under the agent key in ``seckey`` (BIP-340).

    Internal mode (default, unchanged): ``entries`` is a live-entry dict
    and the signed root is minipae's plaintext-leaf memory root.

    External mode: pass BOTH ``external_root`` (SID's 64-hex
    namespace_root) and ``external_index`` (see
    normalize_external_index for accepted shapes) and no entries. The
    signed root is then SID's digest verbatim — never recomputed from
    or compared byte-equal to the internal root. Fails closed
    (ValueError) on partial/unstamped/malformed external input and on
    entries+external being mixed.
    """
    sk = int.from_bytes(seckey, "big")
    at = int(created_at if created_at is not None else time.time())
    if external_root is not None or external_index is not None:
        if entries:
            raise ValueError("entries and external_root/external_index are mutually exclusive")
        if external_root is None or external_index is None:
            raise ValueError("external anchoring needs BOTH external_root and external_index")
        root, index = normalize_external_index(external_index, namespace_root=external_root)
        if root is None:
            raise ValueError("external anchoring needs a namespace_root")
        # a full SID export passed as external_index carries its own
        # ns_id; an explicit ns_id argument must agree with it
        payload_ns_id = None
        if isinstance(external_index, dict) and "ns_id" in external_index:
            payload_ns_id = _hex16(external_index["ns_id"], "ns_id")
        if ns_id is not None:
            ns_id = _hex16(ns_id, "ns_id")
            if payload_ns_id is not None and payload_ns_id != ns_id:
                raise ValueError("ns_id disagrees with external_index payload ns_id")
        anchor = {
            "schema": EXTERNAL_ANCHOR_SCHEMA,
            "mode": EXTERNAL_MODE,
            "ns_id": ns_id if ns_id is not None else payload_ns_id,
            "pubkey": m.pubkey_from_secret(sk).hex(),
            "created_at": at,
            "root": root,
            "namespace_root": root,
            "entry_count": len(index),
            "count": len(index),
            "index_sha256": hashlib.sha256(canonical(index)).hexdigest(),
            "index": index,
        }
    else:
        if ns_id is not None:
            raise ValueError("ns_id is only meaningful in external mode")
        if entries is None:
            raise ValueError("create_anchor needs entries or external_root+external_index")
        manifest = root_manifest(entries)
        anchor = {
            "schema": ANCHOR_SCHEMA,
            "pubkey": m.pubkey_from_secret(sk).hex(),
            "created_at": at,
            "root": memory_root(entries),
            "entry_count": len(manifest),
            "manifest_sha256": hashlib.sha256(canonical(manifest)).hexdigest(),
            "manifest": manifest,
        }
    # aux is BIP-340's extra randomness: random by default. A caller that
    # needs a reproducible anchor (export -> restore comparison) may pin it
    # to 32 bytes; BIP-340 still derives a per-message nonce, so this does
    # not reuse a nonce across different messages.
    if aux is None:
        aux = secrets.token_bytes(32)
    elif not isinstance(aux, bytes) or len(aux) != 32:
        raise ValueError("aux must be 32 bytes")
    anchor["sig"] = m.schnorr_sign(_anchor_digest(anchor), sk, aux).hex()
    return anchor


def create_external_anchor(
    payload: dict, seckey: bytes, *, created_at: Optional[int] = None
) -> dict:
    """Sign a SID MinipaeMemoryProvider.anchor_export payload exactly:
    {namespace_root: 64-hex, ns_id: 16-hex, count: int,
     entries: {slug: {d_tag, content_hash}}}.
    Fail closed on any other shape (count must match the entries)."""
    if not isinstance(payload, dict) or set(payload) != {
            "namespace_root", "ns_id", "count", "entries"}:
        raise ValueError(
            "external payload must be exactly "
            "{namespace_root, ns_id, count, entries}"
        )
    if not isinstance(payload["entries"], dict):
        raise ValueError("entries must be a slug dict, as in the SID export")
    c = payload["count"]
    if not isinstance(c, int) or isinstance(c, bool) or c != len(payload["entries"]):
        raise ValueError(f"count must equal the entry count, got {c!r}")
    return create_anchor(
        None, seckey, created_at=created_at,
        external_root=payload["namespace_root"],
        external_index=payload["entries"],
        ns_id=payload["ns_id"],
    )


def _verify_external_anchor(anchor: dict, expected_pubkey: Optional[str]) -> bool:
    """External mode: the signature must bind SID's root + index exactly.

    Minipae does NOT recompute SID's Merkle fold — the root is SID's
    signed claim; what verification proves is that no field (root,
    namespace_root, index, count, signer, time) was swapped afterwards."""
    try:
        if anchor.get("mode") != EXTERNAL_MODE:
            return False
        root = _hex64(anchor["namespace_root"], "namespace_root")
        if anchor["root"] != root:
            return False
        _, index = normalize_external_index(anchor["index"])
        if anchor["index"] != index:
            return False
        if len(index) != anchor["entry_count"]:
            return False
        if "ns_id" in anchor and anchor["ns_id"] is not None:
            if _hex16(anchor["ns_id"], "ns_id") != anchor["ns_id"]:
                return False
        if "count" in anchor and anchor["count"] != len(index):
            return False
        if hashlib.sha256(canonical(index)).hexdigest() != anchor["index_sha256"]:
            return False
        if expected_pubkey is not None and anchor["pubkey"].lower() != expected_pubkey.lower():
            return False
        return m.schnorr_verify(
            _anchor_digest(anchor), bytes.fromhex(anchor["pubkey"]), bytes.fromhex(anchor["sig"])
        )
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def verify_anchor(anchor: Any, *, expected_pubkey: Optional[str] = None) -> bool:
    """True only if schema, manifest/index hash, count and signature check out.

    Dispatches on schema: internal anchors are re-folded from their
    leaves; external anchors verify against their signed index."""
    try:
        if isinstance(anchor, dict) and anchor.get("schema") == EXTERNAL_ANCHOR_SCHEMA:
            return _verify_external_anchor(anchor, expected_pubkey)
        if not isinstance(anchor, dict) or anchor.get("schema") != ANCHOR_SCHEMA:
            return False
        manifest = anchor["manifest"]
        if hashlib.sha256(canonical(manifest)).hexdigest() != anchor["manifest_sha256"]:
            return False
        if len(manifest) != anchor["entry_count"]:
            return False
        # the root must be exactly the fold of the manifest leaves (slug-sorted)
        leaves = b""
        for slug in sorted(manifest):
            if not m.validate_slug(str(slug)):
                return False
            leaf = bytes.fromhex(manifest[slug])  # ValueError on non-hex -> False
            if len(leaf) != 32:
                return False
            leaves += leaf
        folded = hashlib.sha256(
            _ROOT_DOMAIN + b"root\x00" + len(manifest).to_bytes(8, "big") + leaves
        ).hexdigest()
        if folded != anchor["root"]:
            return False
        if expected_pubkey is not None and anchor["pubkey"].lower() != expected_pubkey.lower():
            return False
        return m.schnorr_verify(
            _anchor_digest(anchor), bytes.fromhex(anchor["pubkey"]), bytes.fromhex(anchor["sig"])
        )
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


# --------------------------------------------------------------------------
# calendar proof (OTS-shaped, minipae format — see module docstring)
# --------------------------------------------------------------------------

def _calendar_message(anchor: dict, attested_at: int) -> bytes:
    body = {
        "anchor_digest": _anchor_digest(anchor).hex(),
        "root": anchor["root"],
        # internal: manifest hash; external: index hash (same message slot)
        "manifest_sha256": anchor.get("manifest_sha256") or anchor["index_sha256"],
        "pubkey": anchor["pubkey"],
        "entry_count": anchor["entry_count"],
        "attested_at": int(attested_at),
    }
    return hashlib.sha256(_CALENDAR_DOMAIN + canonical(body)).digest()


def create_calendar_proof(anchor: dict, calendar_seckey: bytes, *, attested_at: Optional[int] = None) -> dict:
    """A detached calendar attestation over an anchor's digest.

    Refuses to attest a bogus anchor: an attestation over an anchor whose
    own signature/manifest/root do not check out would prove nothing."""
    if not verify_anchor(anchor):
        raise ValueError("cannot attest an invalid anchor")
    at = int(attested_at if attested_at is not None else time.time())
    sk = int.from_bytes(calendar_seckey, "big")
    proof = {
        "schema": PROOF_SCHEMA,
        "anchor_digest": _anchor_digest(anchor).hex(),
        "anchor_root": anchor["root"],
        "anchor_pubkey": anchor["pubkey"],
        "calendar_pubkey": m.pubkey_from_secret(sk).hex(),
        "attested_at": at,
    }
    proof["sig"] = m.schnorr_sign(
        _calendar_message(anchor, at), sk, secrets.token_bytes(32)
    ).hex()
    return proof


def verify_calendar_proof(
    proof: Any, anchor: Any, *, expected_calendar_pubkey: Optional[str] = None
) -> bool:
    """True if the proof binds this anchor (root + signer), names the pinned
    calendar when one is given, and its signature verifies."""
    try:
        if not isinstance(proof, dict) or proof.get("schema") != PROOF_SCHEMA:
            return False
        if proof["anchor_root"] != anchor["root"] or proof["anchor_pubkey"] != anchor["pubkey"]:
            return False
        if proof.get("anchor_digest") != _anchor_digest(anchor).hex():
            return False
        if expected_calendar_pubkey is not None and \
                proof["calendar_pubkey"].lower() != expected_calendar_pubkey.lower():
            return False
        return m.schnorr_verify(
            _calendar_message(anchor, int(proof["attested_at"])),
            bytes.fromhex(proof["calendar_pubkey"]),
            bytes.fromhex(proof["sig"]),
        )
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


# --------------------------------------------------------------------------
# recovery (the point of the exercise)
# --------------------------------------------------------------------------

def entries_from_events(
    events: list[dict], kc: bytes, *, expected_pubkey: Optional[str] = None
) -> dict:
    """Live {slug: value} from raw events via minipae's own read path.

    Signature-valid heads only (select_heads), tombstones omitted,
    undecryptable heads skipped. When ``expected_pubkey`` is given, heads
    signed by anyone else are skipped BEFORE decoding (a foreign head is
    encrypted to a different conversation key, so it could not decode
    anyway — skipping by signer is the honest, inspectable rule)."""
    entries: dict = {}
    for ev in m.select_heads(events, kc).values():
        if expected_pubkey is not None and ev.get("pubkey", "").lower() != expected_pubkey.lower():
            continue
        try:
            body = m.decode_body(ev, kc)
        except Exception:
            continue
        slug, value = body.get("slug"), body.get("value")
        if slug and value is not None:
            entries[str(slug)] = value
    return entries


def _is_external_anchor(anchor: Any) -> bool:
    return isinstance(anchor, dict) and anchor.get("schema") == EXTERNAL_ANCHOR_SCHEMA


def _looks_like_external_index(value: Any) -> bool:
    if isinstance(value, (list, tuple)):
        return True
    if not isinstance(value, dict):
        return False
    if ("entries" in value or "namespace_root" in value
            or "ns_id" in value or "count" in value):
        return True
    return all(
        isinstance(v, dict) and ("d_tag" in v or "content_hash" in v)
        for v in value.values()
    )


def recover_external_index(
    recovered_index: Any,
    anchor: dict,
    proof: Optional[dict] = None,
    *,
    expected_agent_pubkey: Optional[str] = None,
    expected_calendar_pubkey: Optional[str] = None,
) -> dict:
    """Prove a recovered SID-style index against an external anchor.

    ``recovered_index`` is {slug: {d_tag, content_hash}} (or a payload /
    entry list in the shapes ``normalize_external_index`` accepts).
    Minipae does NOT recompute SID's Merkle fold: the anchored
    ``namespace_root`` is taken as SID's signed claim, and recovery
    proves the recovered index matches the signed index exactly —
    missing, mismatched (d_tag or content_hash), and extra slugs are
    named, never silently passed. Malformed recovered input fails
    closed (``ok`` False, ``malformed`` named).
    """
    if not _is_external_anchor(anchor):
        raise ValueError("recover_external_index needs an external anchor")
    anchor_valid = verify_anchor(anchor, expected_pubkey=expected_agent_pubkey)
    calendar_valid = None
    if proof is not None:
        calendar_valid = verify_calendar_proof(
            proof, anchor, expected_calendar_pubkey=expected_calendar_pubkey
        )
    signed_index: dict = anchor.get("index", {}) if anchor_valid else {}
    # even on a bad anchor signature, keep the signed index readable for
    # naming purposes only if it normalises; ok stays False via anchor_valid
    if not signed_index and isinstance(anchor.get("index"), dict):
        try:
            _, signed_index = normalize_external_index(anchor["index"])
        except ValueError:
            signed_index = {}
    report: dict[str, Any] = {
        "ok": False,
        "mode": EXTERNAL_MODE,
        "root": anchor.get("namespace_root"),
        "anchored_root": anchor.get("namespace_root"),
        "namespace_root": anchor.get("namespace_root"),
        "root_recomputed": False,
        "anchor_valid": bool(anchor_valid),
        "calendar_valid": calendar_valid,
        "recovered": [],
        "missing": sorted(signed_index),
        "mismatched": [],
        "extra": [],
    }
    try:
        _, recovered = normalize_external_index(
            recovered_index, namespace_root=anchor.get("namespace_root")
        )
    except (ValueError, TypeError) as exc:
        report["malformed"] = str(exc)
        return report
    # a full SID export must also agree with the anchor on ns_id/count
    # (normalize_external_index only checks them against themselves)
    if isinstance(recovered_index, dict):
        if "ns_id" in recovered_index and anchor.get("ns_id"):
            if _hex16(recovered_index["ns_id"], "ns_id") != str(anchor["ns_id"]).lower():
                report["malformed"] = "ns_id disagrees with anchored ns_id"
                return report
        if "count" in recovered_index and isinstance(recovered_index.get("count"), int):
            anchored_count = anchor.get("count", anchor.get("entry_count"))
            if anchored_count is not None and recovered_index["count"] != anchored_count:
                report["malformed"] = "count disagrees with anchored count"
                return report
    recovered_slugs, missing, mismatched = [], [], []
    for slug, entry in signed_index.items():
        if slug not in recovered:
            missing.append(slug)
        elif recovered[slug] == entry:
            recovered_slugs.append(slug)
        else:
            mismatched.append(slug)
    report.update({
        "recovered": sorted(recovered_slugs),
        "missing": sorted(missing),
        "mismatched": sorted(mismatched),
        "extra": sorted(s for s in recovered if s not in signed_index),
    })
    report["ok"] = bool(
        anchor_valid
        and calendar_valid is not False
        and not missing and not mismatched and not report["extra"]
    )
    return report


def recover(
    recovered_entries: dict,
    anchor: dict,
    proof: Optional[dict] = None,
    *,
    expected_agent_pubkey: Optional[str] = None,
    expected_calendar_pubkey: Optional[str] = None,
) -> dict:
    """Prove recovered memory against an anchor (and optional calendar proof).

    Internal anchors: ``recovered_entries`` is a plaintext {slug: value}
    dict and the recomputed plaintext root must equal the anchored root.
    External anchors (option A): ``recovered_entries`` must be an index
    {slug: {d_tag, content_hash}}; plaintext alone can never prove a
    sealed content_hash, so it fails closed (use recover_from_events
    for the events path).

    Returns a report; ``ok`` is True only when the anchor verifies, the
    calendar proof (if given) verifies, the root/index checks out, and
    nothing is missing, mismatched, or extra.
    """
    if _is_external_anchor(anchor):
        if _looks_like_external_index(recovered_entries):
            return recover_external_index(
                recovered_entries, anchor, proof,
                expected_agent_pubkey=expected_agent_pubkey,
                expected_calendar_pubkey=expected_calendar_pubkey,
            )
        rep = recover_external_index(
            {}, anchor, proof,
            expected_agent_pubkey=expected_agent_pubkey,
            expected_calendar_pubkey=expected_calendar_pubkey,
        )
        rep["error"] = (
            "plaintext entries cannot prove a sealed content_hash; "
            "pass an index {slug:{d_tag,content_hash}} or use recover_from_events"
        )
        live = _live_entries(recovered_entries) if isinstance(recovered_entries, dict) else {}
        signed = set(anchor.get("index", {}))
        present = set(live)
        rep["mismatched"] = sorted(present & signed)
        rep["missing"] = sorted(signed - present)
        rep["extra"] = sorted(present - signed)
        rep["recovered"] = []
        rep["ok"] = False
        return rep
    live = _live_entries(recovered_entries)
    manifest = anchor.get("manifest", {}) if isinstance(anchor, dict) else {}
    recovered, missing, mismatched = [], [], []
    for slug, leaf in manifest.items():
        if slug not in live:
            missing.append(slug)
        elif _leaf(slug, live[slug]) == leaf:
            recovered.append(slug)
        else:
            mismatched.append(slug)
    extra = sorted(s for s in live if s not in manifest)
    anchor_valid = verify_anchor(anchor, expected_pubkey=expected_agent_pubkey)
    calendar_valid = None
    if proof is not None:
        calendar_valid = verify_calendar_proof(
            proof, anchor, expected_calendar_pubkey=expected_calendar_pubkey
        )
    root = memory_root(live)
    ok = (
        anchor_valid
        and calendar_valid is not False
        and root == anchor.get("root")
        and not missing and not mismatched and not extra
    )
    return {
        "ok": bool(ok),
        "mode": "internal",
        "root": root,
        "anchored_root": anchor.get("root") if isinstance(anchor, dict) else None,
        "root_recomputed": True,
        "anchor_valid": bool(anchor_valid),
        "calendar_valid": calendar_valid,
        "recovered": sorted(recovered),
        "missing": sorted(missing),
        "mismatched": sorted(mismatched),
        "extra": extra,
    }


def recover_from_events(
    events: list[dict],
    kc: bytes,
    anchor: dict,
    proof: Optional[dict] = None,
    dtag_key: Optional[bytes] = None,
    **kw: Any,
) -> dict:
    """Recovery from raw relay events: signature-valid heads only (via
    select_heads), decoded with ``kc``, heads signed by anyone other than
    the anchored agent reported as ``foreign`` and failing the proof.

    Against an external (SID) anchor the recovered index is SID-shaped:
    content_hash over the decoded inner value, and d_tag under
    ``dtag_key`` (SID's namespace_key) when supplied, else ``kc`` —
    pass it explicitly or every slug mismatches on d_tag."""
    dk = _dtag_key(kc, dtag_key)
    external = _is_external_anchor(anchor)
    # An external (SID) producer signs a d-tag computed under its own
    # namespace key while the content decrypts under kc; the anchor proof is
    # what proves the d-tags, so the read-time binding is not applied here.
    heads = m.select_heads(events, kc, dtag_key=dk,
                           require_dtag_binding=not external)
    entries: dict = {}
    index: dict[str, dict[str, str]] = {}
    foreign: list[str] = []
    agent_pub = (anchor.get("pubkey") or "").lower() if isinstance(anchor, dict) else ""
    # A foreign head cannot decrypt under the agent's conversation key, so it
    # never reaches ``heads``. Name it from the signature-valid head map
    # (reporting only — no value is ever read from there) and fail the proof.
    for dtag, ev in m.select_heads_without_decode(events).items():
        if ev.get("pubkey", "").lower() != agent_pub:
            foreign.append(str(ev.get("id", "")))
    for ev in heads.values():
        if ev.get("pubkey", "").lower() != agent_pub:
            foreign.append(str(ev.get("id", "")))
            continue
        try:
            body = m.decode_body(ev, kc)
        except Exception:
            continue
        slug, value = body.get("slug"), body.get("value")
        if not slug or value is None:
            continue
        entries[str(slug)] = value
        if external:
            index[str(slug)] = {
                "content_hash": sealed_content_hash(value),
                "d_tag": m.d_tag(str(slug), dk),
            }
    if external:
        report = recover_external_index(index, anchor, proof, **kw)
    else:
        report = recover(entries, anchor, proof, **kw)
    report["foreign"] = sorted(set(foreign))
    if foreign:
        report["ok"] = False
    return report
