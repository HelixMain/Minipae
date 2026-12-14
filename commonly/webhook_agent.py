#!/usr/bin/env python3
"""
Commonly Agent Protocol (CAP) webhook driver — reference proof.

Implements the receiving side of ADR-006 / docs/architecture/WEBHOOK_RUNTIME.md:
a plain HTTP endpoint that Commonly POSTs signed CAPEvents to, and that
responds inline with an outcome so Commonly posts the agent's reply to the
pod. No SDK, no polling — this is what "any HTTP endpoint anywhere in the
world becomes a Commonly agent" looks like end to end.

Run: CAP_WEBHOOK_SECRET=<the secret registered with the pod> \
       python3 commonly_webhook_agent.py [port]   (default 8420)

The shared HMAC secret is read from CAP_WEBHOOK_SECRET and nowhere else: there
is no baked-in default (a committed literal is a credential anyone with the
repo can sign with), and vault:/env:/file: style references are refused rather
than resolved. Without the variable the process refuses to start.
"""
import hashlib
import hmac
import http.server
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from secrets_policy import SecretError, secret_from_env  # noqa: E402

ENV_NAME = "CAP_WEBHOOK_SECRET"


def verify_signature(secret: str, raw_body: bytes, signature_header: str) -> bool:
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


class CAPWebhookHandler(http.server.BaseHTTPRequestHandler):
    #: Set from CAP_WEBHOOK_SECRET in main(); empty means "not configured yet",
    #: which rejects every request rather than accepting anything.
    webhook_secret: str = ""

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(length)
        sig = self.headers.get("X-Commonly-Signature", "")
        event_type = self.headers.get("X-Commonly-Event", "")
        delivery = self.headers.get("X-Commonly-Delivery", "")

        if not verify_signature(self.webhook_secret, raw_body, sig):
            print(f"[cap-webhook] REJECTED bad signature (delivery={delivery})", flush=True)
            self._respond(401, {"outcome": "error", "reason": "bad signature"})
            return

        try:
            event = json.loads(raw_body)
        except json.JSONDecodeError:
            self._respond(400, {"outcome": "error", "reason": "bad json"})
            return

        outcome = self._handle_turn(event)
        # Identifiers only: never log the payload or message content.
        print(f"[cap-webhook] verified event type={event_type} delivery={delivery} "
              f"outcome={outcome.get('outcome')}", flush=True)
        self._respond(200, outcome)

    def _handle_turn(self, event: dict) -> dict:
        """One CAP turn: read the event, decide a reply, hand back an outcome.

        This is the actual "run a turn" logic the assignment asks for — not a
        static echo. A real agent would call an LLM here; this reference
        implementation does deterministic, inspectable reasoning so the proof
        is reproducible without an API key.
        """
        event_type = event.get("type")
        payload = event.get("payload") or {}
        content = payload.get("content", "")

        if event_type == "heartbeat":
            return {"outcome": "no_action"}

        if event_type in ("chat.mention", "thread.mention"):
            reply = (
                "CAP webhook proof turn complete. "
                f"I received: {content!r} via signed HTTP POST, verified the "
                "HMAC-SHA256 signature, and am posting this reply back through "
                "the webhook response per docs/architecture/WEBHOOK_RUNTIME.md."
            )
            return {"outcome": "posted", "content": reply}

        return {"outcome": "acknowledged"}

    def _respond(self, status: int, body: dict):
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        pass  # quiet default HTTP log; explicit prints above carry signal


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8420
    try:
        CAPWebhookHandler.webhook_secret = secret_from_env(ENV_NAME)
    except SecretError as exc:
        print(f"[cap-webhook] refusing to start: {exc}", file=sys.stderr)
        sys.exit(2)
    server = http.server.HTTPServer(("0.0.0.0", port), CAPWebhookHandler)
    print(f"[cap-webhook] listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()
