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
import os
import urllib.error
import urllib.request
from typing import Any, Optional

CALENDARS = (
    "https://a.pool.opentimestamps.org/digest",
    "https://b.pool.opentimestamps.org/digest",
    "https://alice.btc.calendar.opentimestamps.org/digest",
    "https://bob.btc.calendar.opentimestamps.org/digest",
)

LIVE_ENV = "NIPAE_OTS_LIVE"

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
