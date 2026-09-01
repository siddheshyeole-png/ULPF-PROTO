"""HTTP POST output adapter for normalized OCSF event streaming."""

import json
from typing import Any, Callable
import urllib.request
import urllib.error
from ulpf.core.models.event import NormalizedEvent
from ulpf.output.base import BaseOutputAdapter


class HTTPOutputAdapter(BaseOutputAdapter):
    """Output adapter that transmits normalized OCSF events to an HTTP/REST endpoint."""

    def __init__(
        self,
        endpoint_url: str,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        timeout_seconds: float = 5.0,
        max_retries: int = 3,
        transport: Callable[[urllib.request.Request, float], tuple[int, bytes]] | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            name="http_output_adapter",
            destination=endpoint_url,
            max_retries=max_retries,
            **kwargs,
        )
        self.endpoint_url = endpoint_url
        self.method = method.upper()
        self.headers = headers or {}
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    def _send(self, event: NormalizedEvent) -> dict[str, Any]:
        payload_bytes = json.dumps(event.ocsf_event, ensure_ascii=False).encode("utf-8")

        req_headers = {
            "Content-Type": "application/json",
            "User-Agent": "ULPF-Framework/0.1.0",
            "X-ULPF-Event-ID": event.event_id,
            "X-ULPF-Schema-Version": getattr(event, "schema_version", "1.1.0"),
        }
        req_headers.update(self.headers)

        req = urllib.request.Request(
            url=self.endpoint_url,
            data=payload_bytes,
            headers=req_headers,
            method=self.method,
        )

        if self.transport:
            # Custom / Mock transport for offline unit testing
            status_code, body = self.transport(req, self.timeout_seconds)
            if status_code < 200 or status_code >= 300:
                raise RuntimeError(f"HTTP {status_code} Error: {body.decode('utf-8', errors='ignore')}")
            return {"response_code": status_code, "body_length": len(body)}

        # Standard urllib network transmission
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as response:
                status_code = response.status
                body = response.read()
                if status_code < 200 or status_code >= 300:
                    raise RuntimeError(f"HTTP {status_code} Error from {self.endpoint_url}")
                return {"response_code": status_code, "body_length": len(body)}
        except urllib.error.HTTPError as http_err:
            raise RuntimeError(f"HTTP {http_err.code} Error: {http_err.reason}") from http_err
        except urllib.error.URLError as url_err:
            raise RuntimeError(f"Network Connection Error: {url_err.reason}") from url_err
