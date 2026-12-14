# §13 security + governance sweep — minipae (2026-12-14)

Scope: `business/repos/minipae` only. Audit plus narrow, tested fixes; no
behaviour change to the wire format, no SID-side work, no GitHub push.

## 1. Secret scan

Command (tracked + untracked, ignored dirs excluded by `.gitignore`):

```sh
git -C business/repos/minipae ls-files --cached --others --exclude-standard \
  | xargs -d '\n' grep -IcE '<nsec1|npub1|key-assignment|AKIA|gh[pousr]_|xox[baprs]-|BEGIN PRIVATE KEY|Bearer|sk-|[0-9a-f]{64}>'
```

Files scanned: **74**. Files with hits: 7, 106 matching lines. Every hit is
classified below; there is no allow-list entry without a reason.

| File | Hits | Classification | Why it is cleared / why it is not |
|---|---|---|---|
| `tests/nip44_vectors.json` | 80 | deliberate test fixture | Official NIP-44 v2 test vectors (sec1/sec2/conversation_key/nonce, plus invalid-key vectors). Published upstream, not an identity. |
| `tests/run_tests.py:50` | 1 | deliberate test fixture | The same published NIP-44 conversation-key vector, asserted in code. |
| `tests/test_minipae.py:252,261,399,402` | 4 | deliberate test fixture | Event-id / sha256 serialization constants used to pin canonical JSON; no key material. |
| `tests/test_ots_calendar.py:40-49` | 5 | deliberate test fixture | Frozen OpenTimestamps calendar response bytes (proof timestamps), no secrets. |
| `tests/test_ots_confirm.py:29-45` | 12 | deliberate test fixture | Real Bitcoin block hashes, txids and a serialized OTS proof; public chain data. |
| `minipae.py:499-500` | 2 | documentation constant | sha256 of a JSON serialization example in a comment about `ensure_ascii`; not a credential. |
| `runtime_registry.json:77,103` | 2 | public identifiers | Nostr **public** keys, event ids and a machine-id hash recorded in a live round-trip note. Publishing a pubkey is not a leak. |
| `commonly/webhook_agent.py:19` + `commonly/README.md:212` | 2 | **real credential-shaped literal (fixed)** | A shared HMAC `webhookSecret` baked into code and copied in the setup guide. Anyone with the repo could sign CAP events for that pod. Fixed in commit below: the value now comes from `CAP_WEBHOOK_SECRET` and loading fails closed. |

History scan (`git log --all -p` over nsec / private-key / cloud-key
signatures): **0 hits**. `gen-key` prints a fresh nsec to the terminal and
stderr — that is the command's purpose, not a stored secret; the key never
touches disk.

A second, wider pass for words like `password`/`token`/`api-key` in docs,
scripts and JSON (not credentials by shape, so not counted above) finds only:
`commonly/README.md` quoting Commonly's own local-development default
(`password123`, explicitly described there as local-only and since rotated),
`docker/run_genteam.sh` passing driver API keys through from the environment,
and placeholder env-var names. No live value is stored.

## 2. Dependency audit (prod vs dev)

`pyproject.toml` declares **0 runtime dependencies** on purpose (wire crypto is
stdlib-only). Actual imports split:

| Side | Package | Installed here | Declared | OSV |
|---|---|---|---|---|
| Prod (relay transport) | `websockets` | 17.3 | no | 0 advisories for 17.3 |
| Dev / tests | `coincurve` (independent BIP-340 cross-check) | not installed | no | 0 advisories (all versions) |
| Dev / skill tooling | `PyYAML` (`safe_load` only) | not installed | no | 8 advisories, all for releases < 6.0.1 |
| Adapter, not imported by core | `openagents` (private SDK, `ga_bridge.py`) | not installed | no | 0 advisories, package unknown to PyPI |

Advisory source: OSV API, queried `2026-12-14T10:06:18Z`
(`POST https://api.osv.dev/v1/query`). OSV answered every query; nothing here
is NOT VERIFIED.

Drift in both directions: nothing declared that is not imported (good), four
imports undeclared as *optional extras* (fixed non-breakingly — core install
still pulls nothing). PyYAML advisories are all fixed in ≥ 6.0.1, so the extra
pins `PyYAML>=6.0.1`; the skill code already uses `yaml.safe_load`, so the
unsafe-deserialisation class was never reachable here.

Not audited, stated rather than guessed: `docker/Dockerfile` installs npm
packages (`@genspark/genteam-daemon`, `@openai/codex`,
`@anthropic-ai/claude-code`) with no lockfile in the repo — no pinned versions
to query, so no advisory claim is made about them.

## 3. Authorization map (file:line)

Deny-by-default is what the code does, not only what the docs say.

| Entry point | Who can call it | Checked before use | Refused / missing |
|---|---|---|---|
| `minipae.py:1214` `NipaeClient.__init__` | anything holding the process env | `NIPAE_NSEC` required, secret key range validated, owner hex/npub decoded | no nsec → `ValueError`; no key-file permission model (env only) |
| `minipae.py:1269` `NipaeClient.set` | same | `validate_slug` grammar, kind-30174, BIP-340 sign | invalid slug; anything outside `mem/*`, `sys/*`, `core` |
| `minipae.py:1287` `NipaeClient.get` | same | `select_heads` admission (kind + sig + decrypt + d-tag↔slug), then `decode_engram(expected_slug)` | foreign/undecryptable/mismatched heads, tombstones |
| `minipae.py:1303` `NipaeClient.list` | same | same admission + prefix filter on the decrypted slug | other namespaces, undecryptable heads |
| `minipae.py:1151` `select_heads` | every read path | kind 30174, BIP-340 sig, NIP-44 decrypt, d-tag binding, optional author pin | everything else is not a head (fixed this sweep) |
| `minipae.py:609` `Nip46Client` | whoever holds the bunker URI + client key | response must be kind 24133 from the bunker pubkey and decrypt under the channel key | other sessions' traffic silently ignored |
| `shared_namespace.py:83` `ScopedClient` | embedded clients | namespace normalised, `core/mem/sys` rejected, slug resolved and re-checked before the store is touched | keys that resolve outside the namespace → `NamespaceDenied` |
| `shared_namespace.py:172` `read_events` | wire-level callers | head admission + decrypt + `namespace_of(slug) == namespace` | undecryptable, foreign namespace, tombstones dropped |
| `memory_ops.py:667` `Tenant` | embedded clients | every slug checked before store access, list/retrieve re-filtered | `NamespaceDenied`, `core/mem/sys` rejected as a tenant |
| `memory_ops.py:157` `EngramRepo` | embedded clients | queries only this agent's pubkey, kind-30174 only, admission on every head | other authors' events, kind-5 requests as heads |
| `relay_log.py:59` `RelayEventLog` | embedded clients | per-relay publish/query results, deletion classified per relay | an ignoring relay is named `relay-ignored-deletion`, never counted as proof |
| `ots_calendar.py:557` `submit_digest` | local tooling | outbound only; sends a 32-byte digest, no key material | unreachable calendar reported, never invented as success |
| `memory_anchor.py:264/319/460` | local tooling | anchor digest/signature verified against the expected pubkey | tampered index/anchor refused |
| `cap_bridge.py:27` `derive_cap_webhook_secret` | local tooling | 32-byte key, non-empty pod id, domain-separated HKDF | — (pure function, no I/O) |
| `commonly/webhook_agent.py:30` HTTP `POST /` | anyone who can reach `:8420` | HMAC-SHA256 signature from `CAP_WEBHOOK_SECRET` (constant-time compare) | bad/missing signature → 401; no secret set → process refuses to start |
| `daemon_adapter.py:133`, `hermes_adapter.py:180`, `omokoda_adapter.py:347`, `ga_bridge.py:125`, `cross_relay_read.py:60`, `merged_view.py:77`, `minipae.py:1493` CLI | local operator | require `NIPAE_NSEC`, validate slugs, read only the agent's own events | local file reads (`--log`, `--mem-dir`, knowledge `ingest_file`) are the caller's own filesystem, same user |
| `decisions.py:221` `DecisionMemory` | embedded clients | every entry point raises unless `MINIPAE_DECISIONS_ENABLED` is truthy | disabled by default |

Row count: 18.

Known residual risks, not fixed (stated, not hidden):

- `commonly/webhook_agent.py:48` logs the whole event payload to stdout. Fine
  for a self-hosted proof; a production deployment should log ids only.
- a relay that ignores NIP-09 can keep historical ciphertext; minipae proves
  deletion on its read path, not on the relay's disk.
- retrieval is lexical; semantic retrieval stays iranti's layer.

## 4. Fixes

1. **Head admission (real, reachable):** any stranger could reuse a public
   d-tag in a newer event and become the head, hiding a live engram from every
   read path. Fixed in `minipae.py` (`head_body` + `select_heads`): only kind
   30174, valid signature, decryptable content and a d-tag that binds to the
   decrypted slug can be a head; callers that know the author pin it.
   Tests: `tests/test_head_admission.py`.
2. **Strict decode:** read paths trusted the decrypted body shape. Added
   `decode_engram` (kind, signature, binding, exact slug, `value` is `str` or
   `null`) and used it on the read paths. Tests: `tests/test_decode_binding.py`.
3. **Hard-coded webhook secret:** moved to `CAP_WEBHOOK_SECRET`, fails closed
   when unset, and `vault:`/`env:`/`file:`/`op://` references are refused, not
   resolved. Tests: `tests/test_secret_policy.py`.

## 5. Verification (interpreter: system `python3` 3.12.3)

| Command | Result |
|---|---|
| `python3 tests/run_tests.py` | 71 passed, 0 failed |
| `python3 -m unittest discover -s tests -v` | 296 ran, 286 passed, 9 skipped, 1 error |
| `python3 -m unittest -v tests.test_secret_policy tests.test_head_admission tests.test_decode_binding tests.test_minipae tests.test_knowledge tests.test_relay_log tests.test_ots_confirm tests.test_runtime_registry` | 160 ran, 157 passed, 3 skipped, 0 failed |
| `python3 -m unittest tests.test_memory_anchor` | 29 passed |

The single discovery error is the known environment gap, not this sweep:
`test_skill_catalog` imports `verify_skill`, which imports `yaml`, and PyYAML
is not installed here (`ModuleNotFoundError: No module named 'yaml'`). It is
pre-existing and fixed by `pip install -e '.[skills]'`.

Skips, named: 4 GENOFFICE fixture (external dependency not vendored), 1
coincurve not installed, 3 live-network gates (OTS/relay, `NIPAE_OTS_LIVE=1`
or `NIPAE_RELAY_LIVE=1`), 1 live calendar probe.
