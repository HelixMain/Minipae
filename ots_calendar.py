"""ots_calendar — a minimal OpenTimestamps *wire* client for anchor digests.

What this is: real OTS calendar interop, dependency-free. Given a 32-byte
digest (for minipae: memory_anchor._anchor_digest(anchor)) it POSTs the
digest to a public calendar's ``/digest`` endpoint, parses the returned
serialized Timestamp (varuint LEB128 framing; Op tags append 0xf0, prepend
0xf1, reverse 0xf2, hexlify 0xf3, sha1 0x02, ripemd160 0x03, sha256 0x08,
keccak256 0x67; attestation tags pending 83dfe30d2ef90c8e, bitcoin
0588960d73d71901, litecoin 06869a0d73d71b45), and proves the proof
round-trips: every op is applied to the submitted digest as it is read
(so a proof that does not hang off that digest fails closed), the whole
buffer must be consumed (no trailing garbage), and re-serialization must
reproduce the exact response bytes.

What this is NOT: it does not download block headers, check Bitcoin
confirmations, or merge/poll calendar responses. A ``/digest`` response is
normally a *pending* attestation — the calendar promised to aggregate the
commitment into a Bitcoin transaction later. The only honest claim after a
green probe is: "this calendar accepted the digest and returned a
well-formed, digest-rooted OTS proof that round-trips". It is not an
"anchored in Bitcoin" claim.

Confirmation is a separate, verified step (below): a pending attestation is
polled at its calendar's ``/timestamp/<commitment>`` endpoint until it
upgrades to a Bitcoin block-header attestation, and then the proof's final
message is checked against the *real* block: the header must hash to the
block hash, its merkle field must equal the merkle root recomputed from the
block's txids, and the proof message must equal that root. Only then may a
caller call it confirmed; a pending proof is never confirmed, and the
calendar's own word is never taken for it.

HARD RULE (unchanged): a proof produced here must never be copied into a
SID certificate ``time.ots_proof`` / ``anchored=true`` claim. SID
certification is SID's call; this module only ever attests minipae's own
anchor digest, and the local ``memory_anchor.create_calendar_proof``
format stays the minipae-internal layer.

Live network use is explicit, never implicit: the tests that hit a real
calendar are skipped unless ``NIPAE_OTS_LIVE=1``. The offline parser tests
run always.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Optional

BLOCK_API = "https://blockstream.info/api"
CALENDARS = (
    "https://a.pool.opentimestamps.org/digest",
    "https://b.pool.opentimestamps.org/digest",
    "https://alice.btc.calendar.opentimestamps.org/digest",
    "https://bob.btc.calendar.opentimestamps.org/digest",
)

LIVE_ENV = "NIPAE_OTS_LIVE"

MAX_BLOCK_TXIDS = 200_000
MAX_MSG_LENGTH = 4096
MAX_RESULT_LENGTH = 4096
MAX_PAYLOAD_SIZE = 8192
MAX_URI_LENGTH = 1000
MAX_RECURSION = 256

TAG_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
TAG_BITCOIN = bytes.fromhex("0588960d73d71901")
TAG_LITECOIN = bytes.fromhex("06869a0d73d71b45")

_UNARY_TAGS = {b"\xf2": "reverse", b"\xf3": "hexlify",
               b"\x02": "sha1", b"\x03": "ripemd160",
               b"\x08": "sha256", b"\x67": "keccak256"}
_BINARY_TAGS = {b"\xf0": "append", b"\xf1": "prepend"}

_ALLOWED_URI_CHARS = set(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._/:"
)


class CalendarError(Exception):
    """Malformed proof, unsupported op, or a failed wire exchange."""


def live_enabled() -> bool:
    """True when NIPAE_OTS_LIVE=1 — the only way to hit a real calendar."""
    return os.environ.get(LIVE_ENV, "").strip().lower() in {"1", "true", "yes"}


# --------------------------------------------------------------------------
# framing
# --------------------------------------------------------------------------

def encode_varuint(value: int) -> bytes:
    """Unsigned LEB128, as OTS serializes lengths (not Bitcoin varint)."""
    if value < 0:
        raise CalendarError("varuint must be non-negative")
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def encode_varbytes(value: bytes) -> bytes:
    return encode_varuint(len(value)) + value


class _Reader:
    __slots__ = ("data", "pos")

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise CalendarError(
                f"truncated proof: wanted {n} bytes at offset {self.pos}, "
                f"only {len(self.data) - self.pos} left"
            )
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def varuint(self) -> int:
        value = 0
        shift = 0
        for _ in range(9):
            b = self.read(1)[0]
            value |= (b & 0x7F) << shift
            if not b & 0x80:
                return value
            shift += 7
        raise CalendarError("varuint exceeds 9 bytes")

    def varbytes(self, max_len: int, min_len: int = 0) -> bytes:
        length = self.varuint()
        if length > max_len:
            raise CalendarError(f"varbytes too long: {length} > {max_len}")
        if length < min_len:
            raise CalendarError(f"varbytes too short: {length} < {min_len}")
        return self.read(length)


# --------------------------------------------------------------------------
# ops
# --------------------------------------------------------------------------

def _apply_op(name: str, arg: Optional[bytes], msg: bytes) -> bytes:
    if len(msg) > MAX_MSG_LENGTH:
        raise CalendarError("message too long for an op")
    if name == "append":
        result = msg + arg
    elif name == "prepend":
        result = arg + msg
    elif name == "reverse":
        result = msg[::-1]
    elif name == "hexlify":
        result = msg.hex().encode()
    elif name in {"sha1", "ripemd160", "sha256"}:
        try:
            result = hashlib.new(name, msg).digest()
        except ValueError as exc:
            raise CalendarError(f"{name} unavailable on this host") from exc
    elif name == "keccak256":
        raise CalendarError("keccak256 op is not supported (no keccak backend here)")
    else:
        raise CalendarError(f"unknown op {name!r}")
    if len(result) > MAX_RESULT_LENGTH:
        raise CalendarError("op result exceeds OTS length limit")
    return result


def _parse_op(reader: _Reader, tag: bytes) -> tuple[str, Optional[bytes]]:
    if tag in _UNARY_TAGS:
        return _UNARY_TAGS[tag], None
    if tag in _BINARY_TAGS:
        return _BINARY_TAGS[tag], reader.varbytes(MAX_RESULT_LENGTH, min_len=1)
    raise CalendarError(f"unknown op tag 0x{tag.hex()}")


# --------------------------------------------------------------------------
# attestations
# --------------------------------------------------------------------------

def _decode_attestation(tag: bytes, payload: bytes) -> dict:
    entry: dict[str, Any] = {"tag": tag.hex(), "payload": payload.hex()}
    if tag == TAG_PENDING:
        sub = _Reader(payload)
        uri_bytes = sub.varbytes(MAX_URI_LENGTH)
        if sub.pos != len(payload):
            raise CalendarError("pending attestation has trailing payload bytes")
        if not uri_bytes:
            raise CalendarError("pending attestation has an empty URI")
        for byte in uri_bytes:
            if byte not in _ALLOWED_URI_CHARS:
                raise CalendarError("pending attestation URI has an invalid character")
        try:
            uri = uri_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise CalendarError("pending attestation URI is not ASCII") from exc
        entry.update(kind="pending", uri=uri)
    elif tag in {TAG_BITCOIN, TAG_LITECOIN}:
        sub = _Reader(payload)
        height = sub.varuint()
        if sub.pos != len(payload):
            raise CalendarError("block header attestation has trailing payload bytes")
        if height >= 2 ** 32:
            raise CalendarError("block height too large")
        entry.update(kind="bitcoin" if tag == TAG_BITCOIN else "litecoin",
                     height=height)
    else:
        entry.update(kind="unknown")
    return entry


def _parse_attestation(reader: _Reader) -> dict:
    tag = reader.read(8)
    payload = reader.varbytes(MAX_PAYLOAD_SIZE)
    return _decode_attestation(tag, payload)


# --------------------------------------------------------------------------
# timestamp tree
# --------------------------------------------------------------------------

def parse_timestamp(data: bytes, initial_msg: bytes) -> dict:
    """Deserialize a bare OTS ``Timestamp`` rooted at ``initial_msg``.

    Every op is applied as it is read, so a proof that does not hang off the
    given digest fails with CalendarError. The whole buffer must be consumed.
    """
    if not isinstance(initial_msg, bytes) or not initial_msg:
        raise CalendarError("initial_msg must be non-empty bytes")
    reader = _Reader(bytes(data))
    node = _parse_node(reader, initial_msg, 0)
    if reader.pos != len(reader.data):
        raise CalendarError(
            f"trailing garbage after proof: {len(reader.data) - reader.pos} bytes"
        )
    return node


def _parse_node(reader: _Reader, msg: bytes, depth: int) -> dict:
    if depth > MAX_RECURSION:
        raise CalendarError("timestamp nesting exceeds the recursion limit")
    node: dict[str, Any] = {
        "msg": msg.hex(),
        "attestations": [],
        "ops": [],
    }
    seen: set[tuple[str, Optional[bytes]]] = set()
    tag = reader.read(1)
    while tag == b"\xff":
        _parse_tag(reader, reader.read(1), node, msg, depth, seen)
        tag = reader.read(1)
    _parse_tag(reader, tag, node, msg, depth, seen)
    if not node["attestations"] and not node["ops"]:
        raise CalendarError("empty timestamp node")
    return node


def _parse_tag(reader: _Reader, tag: bytes, node: dict, msg: bytes,
               depth: int, seen: set) -> None:
    if tag == b"\x00":
        node["attestations"].append(_parse_attestation(reader))
        return
    name, arg = _parse_op(reader, tag)
    key = (name, arg)
    if key in seen:
        raise CalendarError(f"op {name!r} repeated in one node")
    seen.add(key)
    child_msg = _apply_op(name, arg, msg)
    child = _parse_node(reader, child_msg, depth + 1)
    node["ops"].append({
        "op": name,
        "tag": tag.hex(),
        "arg": None if arg is None else arg.hex(),
        "node": child,
    })


def serialize_timestamp(node: dict) -> bytes:
    """Canonical re-serialization (same ordering rules as python-opentimestamps)."""
    attestations = sorted(node["attestations"], key=lambda a: (bytes.fromhex(a["tag"]),
                                                             bytes.fromhex(a["payload"])))
    ops = sorted(node["ops"], key=lambda o: (bytes.fromhex(o["tag"]),
                                            bytes.fromhex(o["arg"]) if o["arg"] else b""))
    out = bytearray()
    if len(attestations) > 1:
        for att in attestations[:-1]:
            out += b"\xff\x00"
            out += _serialize_attestation(att)
    if not ops:
        out += b"\x00"
        out += _serialize_attestation(attestations[-1])
        return bytes(out)
    if attestations:
        out += b"\xff\x00"
        out += _serialize_attestation(attestations[-1])
    for op in ops[:-1]:
        out += b"\xff"
        out += _serialize_op(op)
        out += serialize_timestamp(op["node"])
    out += _serialize_op(ops[-1])
    out += serialize_timestamp(ops[-1]["node"])
    return bytes(out)


def _serialize_op(op: dict) -> bytes:
    tag = bytes.fromhex(op["tag"])
    if op["arg"] is None:
        return tag
    return tag + encode_varbytes(bytes.fromhex(op["arg"]))


def _serialize_attestation(att: dict) -> bytes:
    return bytes.fromhex(att["tag"]) + encode_varbytes(bytes.fromhex(att["payload"]))


def all_attestations(node: dict) -> list[dict]:
    """Every attestation with the message it commits to (depth-first)."""
    found = [dict(a, msg=node["msg"]) for a in node["attestations"]]
    for op in node["ops"]:
        found.extend(all_attestations(op["node"]))
    return found


# --------------------------------------------------------------------------
# Bitcoin confirmation: header + merkle path verification
# --------------------------------------------------------------------------

def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def merkle_root(txids_display: list[str]) -> bytes:
    """Bitcoin merkle root (internal byte order) from display-order txids."""
    if not txids_display:
        raise CalendarError("a block needs at least one txid")
    if len(txids_display) > MAX_BLOCK_TXIDS:
        raise CalendarError("block has an implausible number of txids")
    level = [bytes.fromhex(t)[::-1] for t in txids_display]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def fetch_block_data(height: int, *, api: str = BLOCK_API,
                     timeout: float = 45.0) -> dict:
    """Fetch a block's hash, 80-byte header and txids from a public API."""
    if not isinstance(height, int) or height <= 0:
        raise CalendarError("height must be a positive integer")
    try:
        with urllib.request.urlopen(f"{api}/block-height/{height}", timeout=timeout) as r:
            block_hash = r.read().decode("ascii").strip()
        with urllib.request.urlopen(f"{api}/block/{block_hash}/header", timeout=timeout) as r:
            header_hex = r.read().decode("ascii").strip()
        with urllib.request.urlopen(f"{api}/block/{block_hash}/txids", timeout=timeout) as r:
            txids = json.loads(r.read().decode("utf-8"))
    except Exception as exc:
        raise CalendarError(f"block fetch failed: {type(exc).__name__}: {exc}") from exc
    if len(bytes.fromhex(header_hex)) != 80:
        raise CalendarError("fetched header is not 80 bytes")
    return {"height": height, "block_hash": block_hash,
            "header": header_hex, "txids": txids}


def verify_bitcoin_attestation(msg_hex: str, height: int, *,
                               fetch_block: Optional[Callable[[int], dict]] = None,
                               api: str = BLOCK_API,
                               timeout: float = 45.0) -> dict:
    """Verify a Bitcoin block-header attestation against the real block.

    Checks, in order, and records each one: the header hashes to the block
    hash, the header's merkle field equals the root recomputed from the
    block's txids, and the attestation's message equals that root. Anything
    short of all three is ``verified: False`` with the failing checks named.
    """
    fetch = fetch_block or (lambda h: fetch_block_data(h, api=api, timeout=timeout))
    report: dict[str, Any] = {
        "verified": False,
        "height": height,
        "msg": msg_hex,
        "block_hash": None,
        "header_hash_ok": False,
        "merkle_ok": False,
        "msg_matches_root": False,
        "merkle_root": None,
        "reasons": [],
    }
    try:
        block = fetch(int(height))
    except Exception as exc:
        report["reasons"].append(f"block fetch failed: {type(exc).__name__}: {exc}")
        return report
    try:
        header = bytes.fromhex(block["header"])
        if len(header) != 80:
            raise CalendarError("header is not 80 bytes")
        header_hash = sha256d(header)[::-1].hex()
        report["block_hash"] = block.get("block_hash")
        report["header_hash_ok"] = header_hash == str(block.get("block_hash", "")).lower()
        if not report["header_hash_ok"]:
            report["reasons"].append(
                f"header hashes to {header_hash}, block hash is {block.get('block_hash')}")
        root = merkle_root(list(block["txids"]))
        report["merkle_root"] = root[::-1].hex()
        report["merkle_ok"] = header[36:68] == root
        if not report["merkle_ok"]:
            report["reasons"].append("header merkle field does not match recomputed tx merkle root")
        try:
            msg = bytes.fromhex(msg_hex)
        except ValueError as exc:
            raise CalendarError("attestation message is not hex") from exc
        report["msg_matches_root"] = msg == root
        if not report["msg_matches_root"]:
            report["reasons"].append("attestation message is not the block merkle root")
    except (KeyError, ValueError, TypeError, CalendarError) as exc:
        report["reasons"].append(f"verification error: {exc}")
        return report
    report["verified"] = bool(report["header_hash_ok"] and report["merkle_ok"]
                              and report["msg_matches_root"])
    return report


def fetch_upgrade(calendar_uri: str, msg_hex: str, *, timeout: float = 30.0) -> dict:
    """GET a calendar's /timestamp/<commitment> upgrade for one attestation.

    A 404 with a "pending" body is the normal not-yet-confirmed answer and is
    reported as such, never as a failure of the wire exchange.
    """
    result: dict[str, Any] = {"calendar": calendar_uri, "msg": msg_hex, "ok": False,
                              "http_status": None, "pending": False, "body": b"",
                              "error": None}
    url = f"{calendar_uri.rstrip('/')}/timestamp/{msg_hex}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            result["http_status"] = response.status
            result["body"] = response.read()
            result["ok"] = True
    except urllib.error.HTTPError as exc:
        result["http_status"] = exc.code
        body = b""
        try:
            body = exc.read()
        except Exception:
            pass
        result["body"] = body
        if exc.code == 404:
            result["pending"] = True
            result["ok"] = True
        else:
            result["error"] = f"HTTP {exc.code} {exc.reason}"
    except Exception as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    return result


def parse_confirmation(proof_bytes: bytes, msg_hex: str, *,
                       fetch_block: Optional[Callable[[int], dict]] = None,
                       api: str = BLOCK_API, timeout: float = 45.0) -> dict:
    """Find and verify a Bitcoin attestation inside a (possibly upgraded) proof."""
    msg = bytes.fromhex(msg_hex)
    tree = parse_timestamp(proof_bytes, msg)
    attestations = all_attestations(tree)
    bitcoin = [a for a in attestations if a.get("kind") == "bitcoin"]
    report: dict[str, Any] = {
        "attestations": [{k: v for k, v in a.items() if k in {"kind", "uri", "height", "msg"}}
                         for a in attestations],
        "has_bitcoin_attestation": bool(bitcoin),
        "verified": False,
        "pending": any(a.get("kind") == "pending" for a in attestations),
    }
    if not bitcoin:
        report["state"] = "unconfirmed"
        return report
    verification = verify_bitcoin_attestation(
        bitcoin[0]["msg"], int(bitcoin[0]["height"]), fetch_block=fetch_block,
        api=api, timeout=timeout)
    report["verification"] = verification
    report["height"] = verification["height"]
    report["verified"] = verification["verified"]
    report["state"] = "confirmed" if verification["verified"] else "unconfirmed"
    return report


def poll_confirmation(msg_hex: str, calendar_uri: str, *,
                      attempts: int = 1, interval: float = 0.0,
                      fetch_block: Optional[Callable[[int], dict]] = None,
                      fetch_upgrade_fn: Optional[Callable[..., dict]] = None,
                      api: str = BLOCK_API, timeout: float = 30.0) -> dict:
    """Poll one calendar for an upgrade; confirm only with verified block data.

    States: ``pending`` (calendar has no upgrade yet), ``confirmed`` (header
    and merkle path verified), ``unconfirmed`` (upgrade exists but is not a
    verified Bitcoin attestation), ``error`` (wire failure). A pending proof
    is never reported as anchored.
    """
    if attempts < 1:
        raise ValueError("attempts must be at least 1")
    last: dict[str, Any] = {"state": "error", "attempts": 0}
    fetcher = fetch_upgrade_fn or fetch_upgrade
    for attempt in range(1, attempts + 1):
        fetched = fetcher(calendar_uri, msg_hex, timeout=timeout)
        last = {"state": "error", "attempts": attempt, "calendar": calendar_uri,
                "msg": msg_hex, "http_status": fetched["http_status"],
                "error": fetched["error"]}
        if fetched["pending"]:
            last["state"] = "pending"
            last["pending"] = True
        elif fetched["ok"]:
            confirmed = parse_confirmation(fetched["body"], msg_hex,
                                           fetch_block=fetch_block, api=api,
                                           timeout=timeout)
            last.update(confirmed)
            last["calendar"] = calendar_uri
            last["msg"] = msg_hex
            last["http_status"] = fetched["http_status"]
            last["proof_bytes"] = len(fetched["body"])
        if last["state"] != "pending" or attempt == attempts:
            break
        if interval:
            time.sleep(interval)
    last["anchored"] = last.get("state") == "confirmed"
    return last


# --------------------------------------------------------------------------
# wire
# --------------------------------------------------------------------------

def _normalize_digest(digest: Any) -> bytes:
    if isinstance(digest, str):
        try:
            raw = bytes.fromhex(digest.strip())
        except ValueError as exc:
            raise CalendarError("digest must be hex") from exc
    elif isinstance(digest, (bytes, bytearray)):
        raw = bytes(digest)
    else:
        raise CalendarError("digest must be 32 bytes or 64 hex chars")
    if len(raw) != 32:
        raise CalendarError(f"digest must be 32 bytes, got {len(raw)}")
    return raw


def submit_digest(digest: Any, calendar_url: str, *, timeout: float = 30.0) -> dict:
    """POST a digest to one calendar and verify the response round-trips.

    Never raises for a network/wire failure: the failure is reported in the
    returned dict, so a caller can record the exact endpoint error.
    """
    raw = _normalize_digest(digest)
    result: dict[str, Any] = {
        "calendar": calendar_url,
        "digest": raw.hex(),
        "ok": False,
        "http_status": None,
        "content_type": None,
        "bytes": 0,
        "roundtrip": False,
        "attestations": [],
        "pending_uri": None,
        "error": None,
    }
    request = urllib.request.Request(
        calendar_url,
        data=raw,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/vnd.opentimestamps.v1",
            "User-Agent": "minipae-ots-probe/1",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read()
            result["http_status"] = response.status
            result["content_type"] = response.headers.get("Content-Type")
    except urllib.error.HTTPError as exc:
        result["http_status"] = exc.code
        result["error"] = f"HTTP {exc.code} {exc.reason}"
        return result
    except Exception as exc:  # network, TLS, DNS, timeout
        result["error"] = f"{type(exc).__name__}: {exc}"
        return result

    result["bytes"] = len(body)
    result["proof"] = body.hex()
    if not body:
        result["error"] = "empty response body"
        return result
    try:
        tree = parse_timestamp(body, raw)
    except CalendarError as exc:
        result["error"] = f"parse failed: {exc}"
        return result
    result["roundtrip"] = serialize_timestamp(tree) == body
    if not result["roundtrip"]:
        result["error"] = "re-serialization did not reproduce the response bytes"
        return result
    attestations = all_attestations(tree)
    result["attestations"] = [
        {k: v for k, v in att.items() if k not in {"payload", "msg"}}
        for att in attestations
    ]
    pending = next((a for a in attestations if a.get("kind") == "pending"), None)
    if pending is not None:
        result["pending_uri"] = pending["uri"]
    result["ok"] = True
    return result


def probe_calendars(digest: Any, calendars=CALENDARS, *,
                    timeout: float = 30.0) -> list[dict]:
    """Try each calendar in order; one dict per calendar, failures included."""
    return [submit_digest(digest, url, timeout=timeout) for url in calendars]


def stamp_anchor(anchor: Any, calendar_url: Optional[str] = None, *,
                 timeout: float = 30.0) -> dict:
    """Submit a *valid* memory_anchor anchor digest to a real calendar.

    Refuses to stamp an anchor that does not verify: a calendar commitment to
    garbage proves nothing. This returns the probe result only; it never
    writes the proof into the anchor or into any SID certificate claim.
    """
    import memory_anchor

    if not memory_anchor.verify_anchor(anchor):
        raise ValueError("cannot submit an invalid anchor to a calendar")
    digest = memory_anchor._anchor_digest(anchor).hex()
    return submit_digest(digest, calendar_url or CALENDARS[0], timeout=timeout)


def stamp_anchor_calendars(anchor: Any, calendars=CALENDARS, *,
                           timeout: float = 30.0) -> list[dict]:
    import memory_anchor

    if not memory_anchor.verify_anchor(anchor):
        raise ValueError("cannot submit an invalid anchor to a calendar")
    digest = memory_anchor._anchor_digest(anchor).hex()
    return probe_calendars(digest, calendars, timeout=timeout)
