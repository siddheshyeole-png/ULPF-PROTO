"""Webhook output adapter with HMAC-SHA256 signatures and retry handling."""

import hashlib
import hmac
import json
from typing import Any, Callable
import urllib.request
from ulpf.core.models.event import NormalizedEvent
from ulpf.output.adapters.http import HTTPOutputAdapter


class WebhookOutputAdapter(HTTPOutputAdapter):
    """Output adapter that emits normalized events as signed HTTP webhooks."""

    def __init__(
        self,
        webhook_url: str,
        secret: str | None = None,
        signature_header: str = "X-ULPF-Signature",
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 5.0,
        max_retries: int = 3,
        transport: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            endpoint_url=webhook_url,
            method="POST",
            headers=headers,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            transport=transport,
            **kwargs,
        )
        self._name = "webhook_output_adapter"
        self.secret = secret
        self.signature_header = signature_header

    def _send(self, event: NormalizedEvent) -> dict[str, Any]:
        payload_bytes = json.dumps(event.ocsf_event, ensure_ascii=False).encode("utf-8")

        req_headers = {
            "Content-Type": "application/json",
            "User-Agent": "ULPF-Webhook-Emitter/0.1.0",
            "X-ULPF-Event-ID": event.event_id,
            "X-ULPF-Class-UID": str(getattr(event, "class_uid", getattr(event, "ocsf_class_uid", ""))),
            "X-ULPF-Class-Name": str(getattr(event, "class_name", "")),
        }

        # Generate HMAC-SHA256 signature if secret is provided
        if self.secret:
            sig = hmac.new(
                key=self.secret.encode("utf-8"),
                msg=payload_bytes,
                digestmod=hashlib.sha256,
            ).hexdigest()
            req_headers[self.signature_header] = f"sha256={sig}"

        req_headers.update(self.headers)

        req = urllib.request.Request(
            url=self.endpoint_url,
            data=payload_bytes,
            headers=req_headers,
            method="POST",
        )

        if self.transport:
            status_code, body = self.transport(req, self.timeout_seconds)
            if status_code < 200 or status_code >= 300:
                raise RuntimeError(f"Webhook HTTP {status_code} Error: {body.decode('utf-8', errors='ignore')}")
            return {"response_code": status_code, "body_length": len(body)}

        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as response:
                status_code = response.status
                body = response.read()
                if status_code < 200 or status_code >= 300:
                    raise RuntimeError(f"Webhook delivery failed with HTTP {status_code}")
                return {"response_code": status_code, "body_length": len(body)}
        except Exception as exc:
            raise RuntimeError(f"Webhook dispatch error: {exc}") from exc
