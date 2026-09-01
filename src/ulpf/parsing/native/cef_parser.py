"""Native ArcSight Common Event Format (CEF) log parser plugin."""

import re
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser
from ulpf.parsing.native.utils import parse_timestamp_safe

CEF_HEADER_PATTERN = re.compile(
    r"^(?:<\d+>)?\s*(?:[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+\s+[\w.-]+\s+)?CEF:\s*(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$",
    re.DOTALL,
)

# Extension key-value pattern
EXTENSION_KV_PATTERN = re.compile(r'(\w+)=((?:\\=|\\|[^=])*)(?:\s+(?=\w+=)|$)')


def _unescape_cef_value(val: str) -> str:
    """Unescape CEF escaped characters."""
    return (
        val.replace(r"\=", "=")
        .replace(r"\|", "|")
        .replace(r"\n", "\n")
        .replace(r"\r", "\r")
        .replace(r"\\", "\\")
    )


def _parse_cef_extensions(ext_str: str) -> tuple[dict[str, Any], list[str]]:
    """Parse CEF key-value extension string into dictionary."""
    if not ext_str or not ext_str.strip():
        return {}, []

    fields: dict[str, Any] = {}
    warnings: list[str] = []

    # Tokenize key=value pairs
    for match in EXTENSION_KV_PATTERN.finditer(ext_str.strip()):
        k, v = match.groups()
        unescaped_v = _unescape_cef_value(v.strip().strip('"'))

        # Check numeric
        if unescaped_v.isdigit():
            fields[k] = int(unescaped_v)
        else:
            fields[k] = unescaped_v

    return fields, warnings


class CEFParser(BaseParser):
    """Native parser for ArcSight Common Event Format (CEF)."""

    def __init__(self, name: str = "cef_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for ArcSight Common Event Format (CEF)",
            supported_formats=["cef"],
            capabilities=["arcsight", "key_value_extensions", "custom_fields"],
            priority=100,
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
        metadata: dict[str, Any] = {"format": "cef"}

        if not raw_text:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Cannot parse empty CEF content",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        match = CEF_HEADER_PATTERN.match(raw_text)
        if not match:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Payload does not match standard 7-field CEF header specification",
                unextracted_data=raw_text,
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        version, vendor, product, dev_version, event_class, name, severity, ext = match.groups()

        # Parse severity
        sev_val: int | str = int(severity) if severity.isdigit() else severity

        extracted_fields: dict[str, Any] = {
            "cef_version": int(version),
            "device_vendor": vendor,
            "device_product": product,
            "device_version": dev_version,
            "device_event_class_id": event_class,
            "name": name,
            "severity": sev_val,
        }

        metadata.update(
            {
                "vendor": vendor,
                "product": product,
                "version": dev_version,
                "event_class_id": event_class,
            }
        )

        # Parse key-value extension
        ext_fields, ext_warns = _parse_cef_extensions(ext)
        warnings.extend(ext_warns)
        extracted_fields.update(ext_fields)

        # Look for timestamp in extensions (rt = receipt time, start = start time, end = end time)
        for ts_k in ("rt", "deviceReceiptTime", "start", "end", "fileCreateTime"):
            if ts_k in ext_fields:
                dt, warn = parse_timestamp_safe(ext_fields[ts_k])
                if dt:
                    metadata["extracted_timestamp"] = dt.isoformat()
                    metadata["timestamp_field"] = ts_k
                    break
                elif warn:
                    warnings.append(f"CEF extension '{ts_k}': {warn}")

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
