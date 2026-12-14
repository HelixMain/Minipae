"""Webhook receiver logs identifiers only, never payloads.

§13 residual risk: the verified path in ``commonly/webhook_agent.py``
printed the whole event payload, so caller message content landed in
stdout logs. Pinned here:

* ``verify_signature`` accepts only a correct ``sha256=`` HMAC over the
  exact raw body bytes; missing header, wrong prefix and a tampered body
  are all refused;
* a verified request whose payload carries a distinctive marker string
  logs the delivery id (for tracing) but never the marker;
* a rejected request likewise never echoes the body.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import importlib.util
import io
import json
import os
import sys
import threading
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

WEBHOOK_PATH = os.path.join(ROOT, "commonly", "webhook_agent.py")
SECRET = "d1c7a9f0b2e4c6835a0f7d21b9e6c4a8"
MARKER = "CAP-MARKER-DO-NOT-LOG-7f3a9c"


def _load_webhook_module():
    spec = importlib.util.spec_from_file_location("cap_webhook_agent", WEBHOOK_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


class VerifySignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.module = _load_webhook_module()
        self.body = b'{"type":"chat.mention","payload":{"content":"hello"}}'

    def test_correct_hmac_over_exact_raw_bytes_accepted(self) -> None:
        sig = _sign(SECRET, self.body)
        self.assertTrue(self.module.verify_signature(SECRET, self.body, sig))

    def test_missing_header_refused(self) -> None:
        self.assertFalse(self.module.verify_signature(SECRET, self.body, ""))
        self.assertFalse(self.module.verify_signature(SECRET, self.body, None))

    def test_wrong_prefix_refused(self) -> None:
        bare = hmac.new(SECRET.encode(), self.body, hashlib.sha256).hexdigest()
        self.assertFalse(self.module.verify_signature(SECRET, self.body, bare))
        self.assertFalse(
            self.module.verify_signature(SECRET, self.body, "sha1=" + bare))

    def test_one_byte_tampered_body_refused(self) -> None:
        sig = _sign(SECRET, self.body)
        tampered = self.body[:-2] + b"X" + self.body[-1:]
        self.assertNotEqual(tampered, self.body)
        self.assertFalse(self.module.verify_signature(SECRET, tampered, sig))


class WebhookLoggingTests(unittest.TestCase):
    """Drive the real handler over a loopback socket; capture stdout."""

    def setUp(self) -> None:
        self.module = _load_webhook_module()
        self.module.CAPWebhookHandler.webhook_secret = SECRET
        self.server = self.module.http.server.HTTPServer(
            ("127.0.0.1", 0), self.module.CAPWebhookHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def _post(self, body: bytes, sig: str, delivery: str):
        captured = io.StringIO()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        with redirect_stdout(captured):
            conn.request("POST", "/", body=body, headers={
                "X-Commonly-Signature": sig,
                "X-Commonly-Event": "chat.mention",
                "X-Commonly-Delivery": delivery,
                "Content-Type": "application/json",
            })
            response = conn.getresponse()
            response.read()
        conn.close()
        return response.status, captured.getvalue()

    def test_verified_path_logs_delivery_id_but_not_payload(self) -> None:
        body = json.dumps({
            "type": "chat.mention",
            "payload": {"content": MARKER},
        }).encode()
        status, logs = self._post(body, _sign(SECRET, body), "delivery-42")
        self.assertEqual(status, 200)
        self.assertIn("delivery-42", logs)
        self.assertNotIn(MARKER, logs)
        self.assertNotIn("payload=", logs)

    def test_rejected_path_does_not_echo_body(self) -> None:
        body = json.dumps({
            "type": "chat.mention",
            "payload": {"content": MARKER},
        }).encode()
        status, logs = self._post(body, "sha256=" + "00" * 32, "delivery-43")
        self.assertEqual(status, 401)
        self.assertIn("REJECTED", logs)
        self.assertIn("delivery-43", logs)
        self.assertNotIn(MARKER, logs)


if __name__ == "__main__":
    unittest.main()
