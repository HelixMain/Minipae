"""secrets_policy — where a runtime secret may come from, and nowhere else.

§13 sweep rule, enforced in code rather than asked for in a review:

* a secret is read from the process environment; there is **no** built-in
  fallback, so a credential-shaped literal can never be baked into the repo and
  silently used when the variable is missing — loading fails closed instead;
* a ``vault:`` / ``env:`` / ``file:`` / ``op://`` / ``sops:`` style reference is
  **refused, not resolved**. Those schemes belong to 1Password, the OpenBot
  Vault, systemd, sops and friends; minipae holds no client for them, and
  quietly treating the reference string as the secret would be worse than
  failing. The value must already be in the environment when this runs;
* too-short values are refused so an empty or placeholder variable cannot be
  mistaken for a working secret.

Nothing here writes a secret to disk, a log line, or an error string: errors
name the variable, never the value.
"""
from __future__ import annotations

import os
from typing import Mapping, Optional

#: Schemes other tools use to *point at* a secret. minipae does not resolve them.
REFERENCE_PREFIXES = (
    "vault:",
    "env:",
    "file:",
    "op://",
    "sops:",
    "aws-ssm:",
    "secret:",
)

DEFAULT_MIN_LENGTH = 16


class SecretError(RuntimeError):
    """Base class for secret-loading refusals."""


class SecretUnavailable(SecretError):
    """The environment variable is absent or blank; there is no fallback."""


class SecretReferenceRefused(SecretError):
    """The value is a reference to another system's secret store, not a secret."""


class SecretTooShort(SecretError):
    """The value is too short to be a real secret (empty/placeholder)."""


def validate_secret(value: str, *, name: str = "secret",
                    min_length: int = DEFAULT_MIN_LENGTH) -> str:
    """Return *value* if it is a usable secret literal, else raise.

    Never echoes the value; only the variable name and the reason appear in the
    error.
    """
    if not isinstance(value, str):
        raise SecretError(f"{name} must be a string")
    candidate = value.strip()
    lowered = candidate.lower()
    for prefix in REFERENCE_PREFIXES:
        if lowered.startswith(prefix):
            raise SecretReferenceRefused(
                f"{name} is a reference ({prefix}...) to another secret store; "
                "minipae does not resolve references — export the secret value "
                "into the environment instead"
            )
    if len(candidate.encode("utf-8")) < min_length:
        raise SecretTooShort(
            f"{name} is shorter than {min_length} bytes; refusing to treat a "
            "placeholder as a secret"
        )
    return candidate


def secret_from_env(name: str, *, env: Optional[Mapping[str, str]] = None,
                    min_length: int = DEFAULT_MIN_LENGTH) -> str:
    """Read *name* from the environment (or *env*) and validate it.

    Fails closed: a missing variable is an error, never a built-in default.
    """
    source = os.environ if env is None else env
    raw = source.get(name)
    if raw is None or not str(raw).strip():
        raise SecretUnavailable(
            f"{name} is not set; minipae never falls back to a built-in secret"
        )
    return validate_secret(str(raw), name=name, min_length=min_length)
