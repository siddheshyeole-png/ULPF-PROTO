"""Native JSON and JSON Lines parser plugin."""

import json
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser
from ulpf.parsing.native.utils import extract_timestamp_candidate, parse_timestamp_safe


class JSONParser(BaseParser):
    """Native parser for structured JSON objects, JSON Arrays, and JSON Lines."""

    def __init__(self, name: str = "json_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for JSON and JSON Lines log formats",
            supported_formats=["json"],
            capabilities=["kv_extraction", "multiline", "nested_objects", "jsonl"],
            priority=100,
        )

    def can_parse(
        self, sample: RawEvent | RawLogRecord | str, format_name: str | None = None
    ) -> bool:
        if format_name and format_name.lower() in self.supported_formats:
            return True
        text = (
            sample.raw_payload
            if isinstance(sample, RawEvent)
            else (sample.raw_content if isinstance(sample, RawLogRecord) else str(sample))
        ).strip()
        return (text.startswith("{") and text.endswith("}")) or (
            text.startswith("[") and text.endswith("]")
        )

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        raw_text = (
            record.raw_payload
            if isinstance(record, RawEvent)
            else (record.raw_content if isinstance(record, RawLogRecord) else str(record))
        ).strip()
        raw_id = record.event_id if isinstance(record, RawEvent) else getattr(record, "id", "")
        raw_hash = record.payload_hash if isinstance(record, RawEvent) else getattr(record, "sha256", "")

        warnings: list[str] = []
        metadata: dict[str, Any] = {"format": "json"}

        if not raw_text:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Cannot parse empty JSON payload",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        try:
            parsed_data = json.loads(raw_text)
        except Exception as exc:
            # Check if it's JSON lines
            lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
            if len(lines) > 1:
                jsonl_records: list[dict[str, Any]] = []
                for i, ln in enumerate(lines):
                    try:
                        obj = json.loads(ln)
                        if isinstance(obj, dict):
                            jsonl_records.append(obj)
                    except Exception as line_exc:
                        warnings.append(f"Line {i+1} failed JSON parsing: {line_exc}")

                if jsonl_records:
                    extracted_fields = {"jsonl_records": jsonl_records, "record_count": len(jsonl_records)}
                    metadata["json_type"] = "jsonl"
                    parsed_event = ParsedEvent(
                        raw_event_id=raw_id,
                        payload_hash=raw_hash,
                        parser_name=self.parser_name,
                        parser_version=self.version,
                        extracted_fields=extracted_fields,
                        metadata=metadata,
                    )
                    return ParseResult(
                        status=ParseStatus.SUCCESS if not warnings else ParseStatus.PARTIAL,
                        event=parsed_event,
                        parsed_id=parsed_event.parsed_id,
                        extracted_fields=extracted_fields,
                        warnings=warnings,
                        parser_name=self.parser_name,
                        parser_version=self.version,
                    )

            return ParseResult(
                status=ParseStatus.FAILED,
                error_message=f"JSON syntax error: {exc}",
                unextracted_data=raw_text,
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        # Process extracted dictionary or list
        if isinstance(parsed_data, dict):
            extracted_fields = dict(parsed_data)  # Preserve all fields losslessly
            metadata["json_type"] = "object"

            # Attempt timestamp extraction
            ts_key, ts_val = extract_timestamp_candidate(extracted_fields)
            if ts_key:
                dt, warn = parse_timestamp_safe(ts_val)
                if dt:
                    metadata["extracted_timestamp"] = dt.isoformat()
                    metadata["timestamp_field"] = ts_key
                elif warn:
                    warnings.append(f"Timestamp field '{ts_key}': {warn}")

            # Extract common vendor / product metadata if present
            for vendor_k in ("vendor", "source", "publisher", "product", "event_source"):
                if vendor_k in extracted_fields and isinstance(extracted_fields[vendor_k], str):
                    metadata[vendor_k] = extracted_fields[vendor_k]

        elif isinstance(parsed_data, list):
            extracted_fields = {"items": parsed_data, "item_count": len(parsed_data)}
            metadata["json_type"] = "array"
        else:
            extracted_fields = {"value": parsed_data}
            metadata["json_type"] = "primitive"

        parsed_event = ParsedEvent(
            raw_event_id=raw_id,
            payload_hash=raw_hash,
            parser_name=self.parser_name,
            parser_version=self.version,
            extracted_fields=extracted_fields,
            metadata=metadata,
        )

        return ParseResult(
            status=ParseStatus.SUCCESS if not warnings else ParseStatus.PARTIAL,
            event=parsed_event,
            parsed_id=parsed_event.parsed_id,
            extracted_fields=extracted_fields,
            warnings=warnings,
            metadata=metadata,
            parser_name=self.parser_name,
            parser_version=self.version,
        )
