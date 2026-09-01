"""Newline-delimited JSON (NDJSON / JSONL) output adapter."""

import json
from pathlib import Path
from typing import Any, TextIO
from ulpf.core.models.event import NormalizedEvent
from ulpf.output.base import BaseOutputAdapter


class NDJSONOutputAdapter(BaseOutputAdapter):
    """Output adapter that streams/appends normalized OCSF events as newline-delimited JSON."""

    def __init__(
        self,
        file_path: str | Path | None = None,
        stream: TextIO | None = None,
        max_retries: int = 1,
        **kwargs: Any,
    ) -> None:
        dest_str = str(file_path) if file_path else ("stream" if stream else "stdout")
        super().__init__(
            name="ndjson_output_adapter",
            destination=dest_str,
            max_retries=max_retries,
            **kwargs,
        )
        self.file_path = Path(file_path) if file_path else None
        self.stream = stream
        if self.file_path:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)

    def _send(self, event: NormalizedEvent) -> dict[str, Any]:
        payload_line = json.dumps(event.ocsf_event, ensure_ascii=False) + "\n"

        if self.file_path:
            with open(self.file_path, "a", encoding="utf-8") as f:
                f.write(payload_line)
        elif self.stream:
            self.stream.write(payload_line)
            self.stream.flush()
        else:
            print(payload_line, end="")

        return {"bytes_written": len(payload_line.encode("utf-8")), "response_code": 200}
