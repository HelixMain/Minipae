"""shared_namespace — the one shared namespace two surfaces of one agent use.

Round 3 / one-agent proof: helix-agent (messaging) and agent-voice (phone /
video front desk) are two surfaces of the SAME agent — same verified keypair,
same owner, same memory. Each surface keeps its own producer namespace for
surface-private state (helix-agent's own adapter state, agent-voice's
``mem/card/*``), but the facts the agent must remember identically everywhere
— who it is talking to, what was promised on a call, the caller's profile —
live in ONE shared namespace both surfaces read and write:

    mem/oneagent/*        (SHARED_NAMESPACE = "oneagent", NAMESPACES.md)

Both stewards use this module rather than each inventing a slug convention,
so the two clients cannot silently address different engrams:

    # relay-backed (production): NipaeClient satisfies the store surface
    from minipae import NipaeClient
    import shared_namespace as sn

    helix = sn.ScopedClient(NipaeClient())          # messaging surface
    voice = sn.ScopedClient(NipaeClient())          # voice surface, same keys/relays

    helix.set_key("callers/ada/preferences", "prefers morning calls")
    voice.get_key("callers/ada/preferences")        # -> "prefers morning calls"

    # offline / tests / embedded: any set/get/list store works, e.g.
    # decisions.InMemoryStore. Wire-level callers that already hold raw
    # events use build_shared_event / read_events below instead.

Isolation is enforced here, not just documented: a ScopedClient refuses every
slug outside its namespace (``NamespaceDenied``) before touching the store,
its ``list()`` returns only its own prefix, and ``read_events`` drops events
from other namespaces and events it cannot decrypt. Surface-private
namespaces stay reachable through their own unscoped clients, never through
the shared one. See NAMESPACES.md ("Shared one-agent namespace") and
tests/test_shared_namespace.py for the exact cross-client proof.
"""
from __future__ import annotations

import time
from typing import Any, Optional, Protocol

import minipae as m
from merged_view import namespace_of

SHARED_NAMESPACE = "oneagent"
SLUG_PREFIX = f"mem/{SHARED_NAMESPACE}/"


class NamespaceDenied(PermissionError):
    """Raised when a scoped client is asked for a slug outside its namespace."""


class SharedStore(Protocol):  # pragma: no cover - typing only
    """The set/get/list surface NipaeClient and decisions.InMemoryStore share."""

    def set(self, slug: str, value: str) -> bool: ...
    def get(self, slug: str) -> Optional[str]: ...
    def list(self, prefix: Optional[str] = None) -> dict: ...


def shared_slug(*segments: str, namespace: str = SHARED_NAMESPACE) -> str:
    """Build a validated slug under ``mem/<namespace>/`` (normalised segments)."""
    return m.build_slug(namespace, *segments)


def assert_namespace(slug: str, namespace: str = SHARED_NAMESPACE) -> str:
    """Return ``slug`` if it is a valid slug inside ``namespace``, else raise.

    ``NamespaceDenied`` for a valid slug in another namespace (including the
    reserved ``core`` and un-namespaced ``sys/*``); ``ValueError`` for a slug
    that is not valid at all. Denial happens before any store access.
    """
    if not m.validate_slug(slug):
        raise ValueError(f"invalid slug: {slug!r}")
    if namespace_of(slug) != namespace:
        raise NamespaceDenied(
            f"slug {slug!r} is outside mem/{namespace}/* (namespace: {namespace_of(slug)!r})"
        )
    return slug


class ScopedClient:
    """A set/get/list store restricted to one namespace (default: the shared one).

    Keys are relative to the namespace: ``"callers/ada/preferences"`` addresses
    ``mem/oneagent/callers/ada/preferences``. A key that already looks like a
    full slug (starts with ``mem/``, or is ``core``) is taken as a slug and
    denied if it lands outside the namespace — so a caller cannot escape the
    scope by passing a fully-qualified address.
    """

    def __init__(self, store: SharedStore, namespace: str = SHARED_NAMESPACE) -> None:
        ns = m.normalize_slug_segment(namespace)
        if ns in ("core", "mem", "sys"):
            raise ValueError(f"{namespace!r} cannot be a scoped namespace")
        self._store = store
        self.namespace = ns
        self.prefix = f"mem/{ns}/"

    # ---- addressing -------------------------------------------------------
    def slug(self, *segments: str) -> str:
        return m.build_slug(self.namespace, *segments)

    def _resolve_key(self, key: str) -> str:
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"key must be a non-empty string: {key!r}")
        if key == "core" or key.startswith(("mem/", "sys/")):
            return assert_namespace(key, self.namespace)
        return m.build_slug(self.namespace, *key.split("/"))

    # ---- scoped API -------------------------------------------------------
    def set_key(self, key: str, value: str) -> bool:
        return self._store.set(self._resolve_key(key), value)

    def get_key(self, key: str) -> Optional[str]:
        return self._store.get(self._resolve_key(key))

    def set_slug(self, slug: str, value: str) -> bool:
        return self._store.set(assert_namespace(slug, self.namespace), value)

    def get_slug(self, slug: str) -> Optional[str]:
        return self._store.get(assert_namespace(slug, self.namespace))

    def list(self) -> dict[str, str]:
        """All live entries in this namespace — and nothing else, even if the
        underlying store ignored the prefix filter."""
        out: dict[str, str] = {}
        for slug, value in self._store.list(self.prefix).items():
            if namespace_of(slug) == self.namespace and value is not None:
                out[slug] = value
        return out


# --------------------------------------------------------------------------
# Wire-level helpers (relay-backed callers holding raw events)
# --------------------------------------------------------------------------

def build_shared_event(
    key: str,
    value: Any,
    seckey: bytes,
    owner_pubkey: bytes,
    *,
    namespace: str = SHARED_NAMESPACE,
    client_label: str = "",
) -> dict:
    """Build the signed kind:30174 engram one surface publishes for ``key``.

    Same body shape NipaeClient.set writes (slug/value/provenance), with the
    provenance naming the shared namespace and — if given — which surface
    (e.g. ``"helix-agent"`` / ``"agent-voice"``) wrote it, for audit. The
    other surface reads it back with :func:`read_events`/:func:`read_key`;
    nothing here is surface-specific on the wire.
    """
    # Resolve (and namespace-check) without needing a store instance.
    full = key if (key == "core" or key.startswith(("mem/", "sys/"))) \
        else m.build_slug(namespace, *key.split("/"))
    assert_namespace(full, namespace)
    provenance: dict[str, Any] = {
        "schema": "nip-ae-provenance/v1",
        "shared_namespace": namespace,
        "created_by": m.pubkey_from_secret(int.from_bytes(seckey, "big")).hex(),
        "created_at": int(time.time()),
    }
    if client_label:
        provenance["client"] = client_label
    body = {"slug": full, "value": value, "provenance": provenance}
    return m.build_event(full, body, seckey, owner_pubkey)


def read_events(
    events: list[dict],
    kc: bytes,
    *,
    namespace: str = SHARED_NAMESPACE,
) -> dict[str, Any]:
    """Heads from ``events`` that decrypt under ``kc`` AND sit in ``namespace``.

    Uses minipae's own read path (``select_heads`` → ``decode_engram``):
    signature-invalid events are dropped by head selection, undecryptable
    ones (a different agent/owner key) are dropped here, tombstones are
    omitted, and every other namespace is omitted even when it decrypts.
    Returns ``{slug: value}``.
    """
    out: dict[str, Any] = {}
    for ev in m.select_heads(events, kc).values():
        try:
            body = m.decode_engram(ev, kc)
        except Exception:
            continue
        slug = body.get("slug", "")
        if body.get("value") is None or namespace_of(str(slug)) != namespace:
            continue
        out[str(slug)] = body.get("value")
    return out


def read_key(
    events: list[dict],
    kc: bytes,
    key: str,
    *,
    namespace: str = SHARED_NAMESPACE,
) -> Optional[Any]:
    """One shared-namespace value from raw ``events``, or None if absent,
    tombstoned, in another namespace, or not decryptable by ``kc``."""
    return read_events(events, kc, namespace=namespace).get(
        _resolve(key, namespace)
    )


def _resolve(key: str, namespace: str) -> str:
    if key == "core" or key.startswith(("mem/", "sys/")):
        return key
    return m.build_slug(namespace, *key.split("/"))
