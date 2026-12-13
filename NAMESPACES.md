# NAMESPACES — engram slug conventions for minipae (NIP-AE)

Every adapter that writes engrams MUST use its own namespace under `mem/`
so adapters never collide on slugs. This file is the source of truth; it
MUST be updated when a new adapter lands (before its first engram write,
per the locked plan).

## Rules

1. A namespace is the FIRST path segment after `mem/`.
2. An adapter owns everything under its namespace.
3. Cross-namespace reads are allowed (merged read view — see 3.3);
   cross-namespace writes are not (without a plan amendment).
4. The `core` engram is reserved for agent identity (never namespaced).

## Namespaces (registered)

| Namespace       | Adapter / producer                        | Status   |
|-----------------|-------------------------------------------|----------|
| `mem/genteam/*` | GenTeam daemon session/turn state adapter | active   |
| `mem/hermes/*`  | Hermes memory tool bridge                 | active   |
| `mem/vantage/*` | Vantage agents via buzz_bridge            | planned  |
| `mem/buzz/*`    | Buzz/Crucible native memory               | planned  |
| `mem/ga/*`      | OpenAgents workspace state                | planned  |
| `mem/commonly/*`| Commonly CAP pod state                    | planned  |
| `mem/openclaw/*`| OpenClaw agent state/skills (Phase 3.1 G1) | planned  |
| `mem/skills/*`  | Shared skill catalog (de_deliver receipts)| active   |
| `mem/ifa/*`     | IfáScript ritual casts and agent state    | active   |
| `mem/zangbeto/*`| Zàngbétò enforcement receipts             | active   |
| `mem/koodu/*`   | Kóòdù gate decisions (unsigned events)    | active   |
| `mem/osovm/*`   | Ọ̀ṢỌ́VM job execution results               | active   |
| `mem/organism/*`| organism-core bridge/breath state          | active   |
| `mem/mycelium/*`| Mycelium stigmergic traces and findings    | active   |
| `mem/waggle/*`  | Waggle field signals (Agentic)             | planned  |
| `mem/omokoda/*` | Omo-Koda2 GlyphIndex bridge (omokoda_adapter.py) | active |
| `mem/iranti/*`  | Ìrántí native memory mesh (bridge.rs)      | active   |
| `mem/loom/*`    | Loom agent-collaboration pool              | planned  |
| `mem/triune/*`  | Triune-Memory orchestrator phase state     | planned  |
| `mem/phone/*`   | agent-phone identity binding, voicemail    | planned  |
| `mem/card/*`    | Per-card agent memory (agent-voice CardMemory; `mem/card/<card-id>/<key>`) | active |
| `mem/oneagent/*`| Shared one-agent namespace: helix-agent (messaging) + agent-voice (phone/video), same keypair/owner (`shared_namespace.py`) | active |
| `mem/decision/*` | Trading decisions + input/outcome refs (`decisions.py`, `decision_record/1`; flag MINIPAE_DECISIONS_ENABLED) | active (flag off) |

## Shared one-agent namespace (`mem/oneagent/*`)

One agent, several surfaces (messaging, phone, video): the surfaces are
clients of the same agent identity, so facts that must be identical
everywhere live in one shared namespace both surfaces read and write,
while surface-private state stays in the producing surface's own
namespace above (e.g. `mem/card/*` for agent-voice).

- **Config (identical on both surfaces):** the same `NIPAE_NSEC`,
  `NIPAE_OWNER` (omit = self-owned) and relay list (`NIPAE_RELAY` /
  `NIPAE_RELAYS`). Same agent keypair + owner = same conversation key =
  same memory; a second keypair for "the same" agent is a second agent
  on the wire (see "no" rows below).
- **API (both surfaces, from `shared_namespace.py`):**
  `ScopedClient(NipaeClient())` with relative keys —
  `set_key("callers/ada/preferences", ...)` / `get_key(...)` /
  `list()` — or, for raw-event paths, `build_shared_event(...)` /
  `read_key(events, kc, ...)` / `read_events(events, kc)`. Slugs are
  built only via `shared_slug(...)` / `build_slug("oneagent", ...)`.
- **Isolation:** the scoped client denies (``NamespaceDenied``) every
  slug outside `mem/oneagent/*` before touching the store, its
  `list()` surfaces only its own prefix, and wire reads drop other
  namespaces and undecryptable events. Proven by
  `tests/test_shared_namespace.py` (cross-client store + wire
  read-back, cross-namespace denial, different-identity refusal).

## Which implementation to use

Do not write a fourth implementation of the wire contract. There is one
per language, and each is pinned against the same cross-language event-id
vector:

| Language   | Module                                    | Signs? |
|------------|-------------------------------------------|--------|
| Python     | `minipae.py` (this repo)                  | yes    |
| Rust       | `ifascript::nostr`, `zangbeto_enforcement::nostr_bridge` | yes |
| TypeScript | `organism-core/bridge/nostr-wire.ts`      | no     |
| Julia      | `OSOVM/src/nostr_bridge.jl`               | no     |
| JavaScript | `Koodu/nostr-adapter.js`                  | no     |

The "no" rows build canonical unsigned events for a key holder to sign —
those components hold no agent keys and should not, since a second key for
one agent is indistinguishable on the wire from a second agent.

The TypeScript module is namespace-parameterised, so a TS organ passes its
own prefix rather than forking it.

## Slug grammar is stricter than the namespace rule

`validate_slug` accepts only `[a-z0-9_-]` within each `/`-separated segment,
each at most 64 bytes, the whole slug at most 255. **Capitals and diacritics
are rejected.**

That is easy to miss for adapters in this ecosystem, whose vocabulary is
Yorùbá: `mem/koodu/gate/Friday/ọjọ́-ògún-forge` looks reasonable and is
refused, producing an engram no minipae client can address. Every adapter
above normalises its segments (strip combining marks, fold case, map the rest
to `-`) before building a slug, and validates the result.

Normalising is safe because a slug is HMAC'd into the `d` tag before it
reaches the wire — it is an addressing key, never display text. The Yorùbá
name belongs in the engram *content*, where it round-trips intact.

## Example slugs

- `mem/genteam/computer/92dcbf5747d1/last-turn`
- `mem/genteam/computer/92dcbf5747d1/session/<session-id>`
- `mem/hermes/profile/default/memory/<key>`
- `mem/vantage/agent/<agent-id>/state`
- `mem/openclaw/agent/<id>/state`
- `mem/openclaw/agent/<id>/skills/<skill-id>`

## Reserved

- `core` — agent identity engram (un-namespaced, one per agent-owner pair)

## Merged read view (planned, Phase 3.3)

For a given agent identity, a merged view across namespaces is assembled by
reading all engrams under the agent's `mem/*` and projecting them into a
single logical store, namespaced keys preserved. This prevents per-framework
silos inside the bus (the anti-goal of the vision).
