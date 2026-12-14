"""Webhook secrets come from the environment, never from a baked-in literal.

§13 sweep finding: ``commonly/webhook_agent.py`` shipped a hard-coded HMAC
``webhookSecret``. Anyone with the repository could sign CAP events for that
pod. The sweep's rule, pinned here:

* a credential-shaped literal must not be baked into the code (loading fails
  closed when the environment variable is absent — there is no default);
* a ``vault:`` / ``env:`` / ``file:`` style reference is **never resolved** by
  minipae: those belong to other systems, so passing one raises instead of
  being followed or used verbatim;
* a real secret supplied through the environment is accepted and is the only
  thing ``verify_signature`` ever checks.
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import inspect
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import secrets_policy as sp  # noqa: E402

WEBHOOK_PATH = os.path.join(ROOT, "commonly", "webhook_agent.py")
ENV_NAME = "CAP_WEBHOOK_SECRET"

GOOD = "d1c7a9f0b2e4c6835a0f7d21b9e6c4a8"


def _load_webhook_module():
    spec = importlib.util.spec_from_file_location("cap_webhook_agent", WEBHOOK_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SecretPolicyTests(unittest.TestCase):
    def test_env_var_required_no_baked_in_default(self) -> None:
        with self.assertRaises(sp.SecretUnavailable):
            sp.secret_from_env(ENV_NAME, env={})
        with self.assertRaises(sp.SecretUnavailable):
            sp.secret_from_env(ENV_NAME, env={ENV_NAME: "   "})

    def test_reference_style_values_are_never_resolved(self) -> None:
        for reference in (
            "vault:kv/cap/webhook",
            "env:CAP_WEBHOOK_SECRET",
            "file:/etc/minipae/cap.secret",
            "op://Private/cap/webhook",
        ):
            with self.assertRaises(sp.SecretReferenceRefused):
                sp.secret_from_env(ENV_NAME, env={ENV_NAME: reference})

    def test_short_values_refused(self) -> None:
        with self.assertRaises(sp.SecretTooShort):
            sp.secret_from_env(ENV_NAME, env={ENV_NAME: "short"})

    def test_env_value_accepted(self) -> None:
        self.assertEqual(sp.secret_from_env(ENV_NAME, env={ENV_NAME: GOOD}), GOOD)

    def test_source_has_no_hardcoded_webhook_secret(self) -> None:
        source = inspect.getsource(_load_webhook_module())
        # no module-level assignment of a literal secret; the only source is env
        self.assertNotRegex(source, r"(?i)(secret|key)\s*[:=]\s*[\"'][^\"']{8,}")
        self.assertIn("secret_from_env", source)


class WebhookVerifyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = _load_webhook_module()
        self.secret = GOOD
        body = b'{"type":"heartbeat"}'
        self.body = body
        self.good_sig = "sha256=" + hmac.new(
            self.secret.encode(), body, hashlib.sha256
        ).hexdigest()

    def test_valid_signature_accepted(self) -> None:
        self.assertTrue(self.module.verify_signature(self.secret, self.body, self.good_sig))

    def test_bad_signature_rejected(self) -> None:
        self.assertFalse(self.module.verify_signature(self.secret, self.body, "sha256=00"))
        self.assertFalse(self.module.verify_signature(self.secret, self.body, ""))

    def test_any_other_secret_does_not_authenticate(self) -> None:
        other = "f" * 32
        self.assertFalse(self.module.verify_signature(self.secret, self.body,
                                                      "sha256=" + hmac.new(
                                                          other.encode(), self.body,
                                                          hashlib.sha256).hexdigest()))


if __name__ == "__main__":
    unittest.main()
