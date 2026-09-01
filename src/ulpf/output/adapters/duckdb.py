"""DuckDB output adapter for persisting normalized OCSF events."""

from typing import Any
from ulpf.core.models.event import NormalizedEvent
from ulpf.output.base import BaseOutputAdapter
from ulpf.storage.duckdb.adapter import DuckDBStorage


class DuckDBOutputAdapter(BaseOutputAdapter):
    """Output adapter that writes normalized OCSF events to DuckDB storage."""

    def __init__(
        self,
        storage: DuckDBStorage | None = None,
        db_path: str = ":memory:",
        max_retries: int = 2,
        **kwargs: Any,
    ) -> None:
        super().__init__(
            name="duckdb_output_adapter",
            destination=db_path if not storage else storage.db_path,
            max_retries=max_retries,
            **kwargs,
        )
        self.storage = storage or DuckDBStorage(db_path=db_path)

    def _send(self, event: NormalizedEvent) -> dict[str, Any]:
        stored_id = self.storage.store_normalized_event(event)
        return {"stored_id": stored_id, "response_code": 200}
