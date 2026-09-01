"""Formatted JSON file output adapter."""

import json
from pathlib import Path
from typing import Any
from ulpf.core.models.event import NormalizedEvent
from ulpf.output.base import BaseOutputAdapter


class JSONFileOutputAdapter(BaseOutputAdapter):
    """Output adapter that exports formatted JSON to target file."""

    def __init__(
        self,
        file_path: str | Path,
        indent: int = 2,
        append_as_array: bool = False,
        max_retries: int = 1,
        **kwargs: Any,
    ) -> None:
        path_obj = Path(file_path)
        super().__init__(
            name="json_file_output_adapter",
            destination=str(path_obj),
            max_retries=max_retries,
            **kwargs,
        )
        self.file_path = path_obj
        self.indent = indent
        self.append_as_array = append_as_array
        self.file_path.parent.mkdir(parents=True, exist_ok=True)

    def _send(self, event: NormalizedEvent) -> dict[str, Any]:
        data = event.ocsf_event

        if self.append_as_array:
            current_list: list[dict[str, Any]] = []
            if self.file_path.exists() and self.file_path.stat().st_size > 0:
                try:
                    with open(self.file_path, "r", encoding="utf-8") as f:
                        loaded = json.load(f)
                        if isinstance(loaded, list):
                            current_list = loaded
                        elif isinstance(loaded, dict):
                            current_list = [loaded]
                except Exception:
                    current_list = []
            current_list.append(data)
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump(current_list, f, indent=self.indent, ensure_ascii=False)
        else:
            with open(self.file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=self.indent, ensure_ascii=False)

        return {"destination": str(self.file_path), "response_code": 200}
