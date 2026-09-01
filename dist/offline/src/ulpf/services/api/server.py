"""FastAPI Ingestion API server for receiving Fluent Bit and HTTP log streams."""

import json
from typing import Any
from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel, Field

from ulpf.core.logging import get_logger
from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.storage.duckdb.adapter import DuckDBStorage

logger = get_logger("ingest_api")


class IngestResponse(BaseModel):
    """Response returned after processing ingested log payloads."""

    status: str = Field(..., description="Overall ingestion outcome status")
    processed_count: int = Field(..., description="Total records successfully processed")
    failed_count: int = Field(default=0, description="Total records that failed processing")
    event_ids: list[str] = Field(default_factory=list, description="IDs of processed raw events")
    normalized_ids: list[str] = Field(default_factory=list, description="IDs of generated normalized events")


def extract_raw_log_items(body: Any) -> list[tuple[str, dict[str, Any]]]:
    """Parse and unpack diverse Fluent Bit and HTTP payloads into raw log strings and metadata.

    Supports:
    1. Fluent Bit standard records: `[ [timestamp, {"log": "...", ...}], ... ]`
    2. JSON array of objects: `[ {"log": "..."}, {"event": "..."}, ... ]`
    3. Single JSON object: `{"timestamp": "...", "action": "..."}`
    4. Raw newline-delimited text (NDJSON or Syslog lines).
    """
    items: list[tuple[str, dict[str, Any]]] = []

    if isinstance(body, list):
        for entry in body:
            if isinstance(entry, (list, tuple)) and len(entry) == 2 and isinstance(entry[1], dict):
                # Fluent Bit timestamped pair: [ts, record_dict]
                ts_val, rec_dict = entry[0], entry[1]
                meta = {"fluent_bit_time": ts_val}
                if "log" in rec_dict and isinstance(rec_dict["log"], str):
                    items.append((rec_dict["log"].strip(), meta))
                elif "message" in rec_dict and isinstance(rec_dict["message"], str):
                    items.append((rec_dict["message"].strip(), meta))
                else:
                    items.append((json.dumps(rec_dict, ensure_ascii=False), meta))
            elif isinstance(entry, dict):
                if "log" in entry and isinstance(entry["log"], str) and len(entry) == 1:
                    items.append((entry["log"].strip(), {}))
                elif "message" in entry and isinstance(entry["message"], str) and len(entry) == 1:
                    items.append((entry["message"].strip(), {}))
                else:
                    items.append((json.dumps(entry, ensure_ascii=False), {}))
            elif isinstance(entry, str):
                if entry.strip():
                    items.append((entry.strip(), {}))

    elif isinstance(body, dict):
        if "log" in body and isinstance(body["log"], str) and len(body) == 1:
            items.append((body["log"].strip(), {}))
        elif "message" in body and isinstance(body["message"], str) and len(body) == 1:
            items.append((body["message"].strip(), {}))
        else:
            items.append((json.dumps(body, ensure_ascii=False), {}))

    elif isinstance(body, str):
        for line in body.splitlines():
            line_str = line.strip()
            if line_str:
                items.append((line_str, {}))

    return items


def create_app(
    pipeline: ULPFPipeline | None = None,
    storage: DuckDBStorage | None = None,
) -> FastAPI:
    """Factory creating configured FastAPI ingestion application."""
    active_storage = storage or DuckDBStorage()
    active_pipeline = pipeline or ULPFPipeline(storage=active_storage)

    app = FastAPI(
        title="ULPF Ingestion API",
        description="HTTP ingestion server for Fluent Bit log collection and real-time OCSF normalization.",
        version="0.1.0",
    )

    @app.get("/health")
    def health_check() -> dict[str, Any]:
        """Health check endpoint for container and orchestrator probes."""
        return {
            "status": "healthy",
            "service": "ulpf-ingestion-api",
            "version": "0.1.0",
            "storage": active_storage.health_check() if hasattr(active_storage, "health_check") else {"status": "ok"},
        }

    @app.post("/api/v1/ingest", response_model=IngestResponse)
    @app.post("/ingest", response_model=IngestResponse)
    async def ingest_logs(
        request: Request,
        x_source_collector: str | None = Header(default="fluent-bit"),
    ) -> IngestResponse:
        """Ingest log payloads from Fluent Bit or HTTP clients and process through ULPFPipeline."""
        raw_bytes = await request.body()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Empty request payload")

        content_type = request.headers.get("content-type", "").lower()
        parsed_body: Any = None

        if "application/json" in content_type:
            try:
                parsed_body = json.loads(raw_bytes.decode("utf-8"))
            except Exception as json_err:
                # Fall back to decoding as raw string lines
                parsed_body = raw_bytes.decode("utf-8", errors="ignore")
        else:
            parsed_body = raw_bytes.decode("utf-8", errors="ignore")

        raw_items = extract_raw_log_items(parsed_body)
        if not raw_items:
            raise HTTPException(status_code=400, detail="No valid log records found in payload")

        processed_ids: list[str] = []
        normalized_ids: list[str] = []
        failed_count = 0

        for raw_text, meta in raw_items:
            meta["collector"] = x_source_collector or "fluent-bit"
            raw_event = RawEvent(
                raw_payload=raw_text,
                source_id=str(x_source_collector or "fluent-bit"),
                metadata=meta,
            )
            try:
                res = active_pipeline.process(raw_event)
                if res.status in ("success", "partial"):
                    processed_ids.append(raw_event.event_id)
                    if res.normalized_event_id:
                        normalized_ids.append(res.normalized_event_id)
                else:
                    failed_count += 1
            except Exception as exc:
                logger.error(f"Failed to process ingested event: {exc}")
                failed_count += 1

        overall_status = "success" if failed_count == 0 else ("partial" if processed_ids else "failed")

        return IngestResponse(
            status=overall_status,
            processed_count=len(processed_ids),
            failed_count=failed_count,
            event_ids=processed_ids,
            normalized_ids=normalized_ids,
        )

    @app.get("/api/v1/events/{event_id}")
    def get_event(event_id: str) -> dict[str, Any]:
        """Retrieve a normalized OCSF event by event identifier."""
        event = active_storage.get_normalized_event(event_id)
        if not event:
            events = active_storage.get_normalized_events_by_raw_id(event_id)
            if events:
                event = events[0]
        if not event:
            raise HTTPException(status_code=404, detail=f"Normalized event '{event_id}' not found")
        return event.model_dump(mode="json")

    @app.get("/api/v1/lineage/{event_id}")
    def get_lineage(event_id: str) -> dict[str, Any]:
        """Retrieve full transformation lineage for an event."""
        lineage = active_storage.get_lineage(event_id)
        if not lineage:
            raise HTTPException(status_code=404, detail=f"Lineage for '{event_id}' not found")
        return lineage.model_dump(mode="json")

    return app
