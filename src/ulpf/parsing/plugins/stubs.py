"""Basic / stub parser plugins for ULPF parser architecture testing."""

import json
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser


class StubJSONParser(BaseParser):
    """Stub parser for JSON format architecture verification."""

    def __init__(self, name: str = "json_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Stub JSON parser for architecture testing",
            supported_formats=["json"],
            capabilities=["kv_extraction", "multiline"],
            priority=100,
        )

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        raw_text = (
            record.raw_payload
            if isinstance(record, RawEvent)
            else (record.raw_content if isinstance(record, RawLogRecord) else str(record))
        )
        raw_id = record.event_id if isinstance(record, RawEvent) else getattr(record, "id", "")
        raw_hash = record.payload_hash if isinstance(record, RawEvent) else getattr(record, "sha256", "")

        try:
            fields = json.loads(raw_text) if raw_text.strip().startswith("{") else {"raw": raw_text}
            parsed_event = ParsedEvent(
                raw_event_id=raw_id,
                payload_hash=raw_hash,
                parser_name=self.parser_name,
                parser_version=self.version,
                extracted_fields=fields if isinstance(fields, dict) else {"data": fields},
            )
            return ParseResult(
                status=ParseStatus.SUCCESS,
                event=parsed_event,
                parsed_id=parsed_event.parsed_id,
                extracted_fields=parsed_event.extracted_fields,
                parser_name=self.parser_name,
                parser_version=self.version,
            )
        except Exception as exc:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message=f"JSON parsing error: {exc}",
                parser_name=self.parser_name,
                parser_version=self.version,
            )


class StubSyslogParser(BaseParser):
    """Stub parser for Syslog format architecture verification."""

    def __init__(self, name: str = "syslog_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Stub Syslog parser for architecture testing",
            supported_formats=["syslog", "syslog_rfc5424", "syslog_rfc3164"],
            capabilities=["rfc5424", "rfc3164"],
            priority=100,
        )

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        raw_text = (
            record.raw_payload
            if isinstance(record, RawEvent)
            else (record.raw_content if isinstance(record, RawLogRecord) else str(record))
        )
        raw_id = record.event_id if isinstance(record, RawEvent) else getattr(record, "id", "")
        raw_hash = record.payload_hash if isinstance(record, RawEvent) else getattr(record, "sha256", "")

        parsed_event = ParsedEvent(
            raw_event_id=raw_id,
            payload_hash=raw_hash,
            parser_name=self.parser_name,
            parser_version=self.version,
            extracted_fields={"message": raw_text},
        )
        return ParseResult(
            status=ParseStatus.SUCCESS,
            event=parsed_event,
            parsed_id=parsed_event.parsed_id,
            extracted_fields=parsed_event.extracted_fields,
            parser_name=self.parser_name,
            parser_version=self.version,
        )


class StubCEFParser(BaseParser):
    """Stub parser for ArcSight CEF format architecture verification."""

    def __init__(self, name: str = "cef_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Stub CEF parser for architecture testing",
            supported_formats=["cef"],
            capabilities=["arcsight", "kv_extension"],
            priority=100,
        )

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        raw_text = (
            record.raw_payload
            if isinstance(record, RawEvent)
            else (record.raw_content if isinstance(record, RawLogRecord) else str(record))
        )
        raw_id = record.event_id if isinstance(record, RawEvent) else getattr(record, "id", "")
        raw_hash = record.payload_hash if isinstance(record, RawEvent) else getattr(record, "sha256", "")

        parsed_event = ParsedEvent(
            raw_event_id=raw_id,
            payload_hash=raw_hash,
            parser_name=self.parser_name,
            parser_version=self.version,
            extracted_fields={"cef_raw": raw_text},
        )
        return ParseResult(
            status=ParseStatus.SUCCESS,
            event=parsed_event,
            parsed_id=parsed_event.parsed_id,
            extracted_fields=parsed_event.extracted_fields,
            parser_name=self.parser_name,
            parser_version=self.version,
        )


class StubPlainTextParser(BaseParser):
    """Stub parser for Plain Text format architecture verification."""

    def __init__(self, name: str = "plain_text_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Stub Plain Text parser for architecture testing",
            supported_formats=["plain_text", "unknown"],
            capabilities=["freeform"],
            priority=10,
        )

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        raw_text = (
            record.raw_payload
            if isinstance(record, RawEvent)
            else (record.raw_content if isinstance(record, RawLogRecord) else str(record))
        )
        raw_id = record.event_id if isinstance(record, RawEvent) else getattr(record, "id", "")
        raw_hash = record.payload_hash if isinstance(record, RawEvent) else getattr(record, "sha256", "")

        parsed_event = ParsedEvent(
            raw_event_id=raw_id,
            payload_hash=raw_hash,
            parser_name=self.parser_name,
            parser_version=self.version,
            extracted_fields={"raw_message": raw_text},
        )
        return ParseResult(
            status=ParseStatus.SUCCESS,
            event=parsed_event,
            parsed_id=parsed_event.parsed_id,
            extracted_fields=parsed_event.extracted_fields,
            parser_name=self.parser_name,
            parser_version=self.version,
        )


class FailingStubParser(BaseParser):
    """Stub parser that raises an unhandled exception to test error isolation."""

    def __init__(self, name: str = "failing_parser", version: str = "0.1.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Intentionally buggy parser for error isolation testing",
            supported_formats=["test_fail"],
            capabilities=["unstable"],
        )

    def parse(self, record: RawEvent | RawLogRecord | str) -> ParseResult:
        raise RuntimeError("Fatal unhandled crash inside vendor parser plugin")
