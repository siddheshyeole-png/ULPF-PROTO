"""Native Key-Value structured log parser plugin."""

import re
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser

KV_PAIR_PATTERN = re.compile(r'([a-zA-Z_][a-zA-Z0-9_\.\-]*)=("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\S+)')


class KeyValueParser(BaseParser):
    """Native parser for Key-Value structured logs (e.g. firewall, auth tokens)."""

    def __init__(self, name: str = "key_value_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for Key-Value structured logs",
            supported_formats=["key_value", "kv"],
            capabilities=["kv_extraction"],
            priority=85,
        )

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        raw_text = (
            record.raw_payload
            if isinstance(record, RawEvent)
            else (record.raw_content if isinstance(record, RawLogRecord) else str(record))
        )
        raw_id = record.event_id if isinstance(record, RawEvent) else getattr(record, "id", "")
        raw_hash = record.payload_hash if isinstance(record, RawEvent) else getattr(record, "sha256", "")

        cleaned = raw_text.strip()
        if not cleaned:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Empty raw payload",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        matches = KV_PAIR_PATTERN.findall(cleaned)
        if not matches:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="No key-value pairs found in log line",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        extracted: dict[str, Any] = {}
        for k, v in matches:
            val = v.strip()
            if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
                val = val[1:-1]
            if val.isdigit():
                extracted[k] = int(val)
            elif val.lower() == "true":
                extracted[k] = True
            elif val.lower() == "false":
                extracted[k] = False
            else:
                extracted[k] = val

        parsed_event = ParsedEvent(
            raw_event_id=raw_id,
            payload_hash=raw_hash,
            parser_name=self.parser_name,
            parser_version=self.version,
            extracted_fields=extracted,
        )

        return ParseResult(
            status=ParseStatus.SUCCESS,
            event=parsed_event,
            parsed_id=parsed_event.parsed_id,
            extracted_fields=extracted,
            parser_name=self.parser_name,
            parser_version=self.version,
        )
