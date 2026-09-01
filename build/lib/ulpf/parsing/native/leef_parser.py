"""Native IBM QRadar Log Event Extended Format (LEEF) parser plugin."""

import re
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser
from ulpf.parsing.native.utils import parse_timestamp_safe

LEEF_HEADER_PATTERN = re.compile(
    r"^(?:<\d+>)?\s*(?:[A-Za-z]{3}\s+\d+\s+\d+:\d+:\d+\s+[\w.-]+\s+)?LEEF:\s*([0-9.]+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$",
    re.DOTALL,
)


class LEEFParser(BaseParser):
    """Native parser for IBM QRadar Log Event Extended Format (LEEF 1.0 & 2.0)."""

    def __init__(self, name: str = "leef_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for IBM QRadar Log Event Extended Format (LEEF)",
            supported_formats=["leef"],
            capabilities=["qradar", "leef1", "leef2", "custom_delimiters"],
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
        metadata: dict[str, Any] = {"format": "leef"}

        if not raw_text:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Cannot parse empty LEEF content",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        match = LEEF_HEADER_PATTERN.match(raw_text)
        if not match:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Payload does not match standard LEEF header specification",
                unextracted_data=raw_text,
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        version, vendor, product, dev_version, event_id, ext = match.groups()

        extracted_fields: dict[str, Any] = {
            "leef_version": version,
            "vendor": vendor,
            "product": product,
            "version": dev_version,
            "event_id": event_id,
        }

        metadata.update(
            {
                "vendor": vendor,
                "product": product,
                "version": dev_version,
                "event_id": event_id,
            }
        )

        # In LEEF 2.0, the first segment of extension might be a custom delimiter
        delimiter = "\t"
        extension_body = ext.strip()

        if version.startswith("2.") and "|" in extension_body:
            delim_part, remaining_ext = extension_body.split("|", 1)
            if len(delim_part) == 1:
                delimiter = delim_part
                extension_body = remaining_ext
            elif delim_part.startswith("x") or delim_part.startswith("0x"):
                try:
                    delimiter = chr(int(delim_part.replace("0x", "").replace("x", ""), 16))
                    extension_body = remaining_ext
                except Exception:
                    pass

        metadata["delimiter"] = repr(delimiter)

        # Parse key=value pairs by delimiter
        pairs = extension_body.split(delimiter)
        for pair in pairs:
            if not pair.strip():
                continue
            if "=" in pair:
                k, v = pair.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"')
                if v.isdigit():
                    extracted_fields[k] = int(v)
                else:
                    extracted_fields[k] = v
            else:
                warnings.append(f"LEEF attribute without key-value assignment: '{pair}'")

        # Extract timestamp candidate (devTime, identTime, etc.)
        for ts_k in ("devTime", "identTime", "timestamp", "EventTime"):
            if ts_k in extracted_fields:
                dt, warn = parse_timestamp_safe(extracted_fields[ts_k])
                if dt:
                    metadata["extracted_timestamp"] = dt.isoformat()
                    metadata["timestamp_field"] = ts_k
                    break
                elif warn:
                    warnings.append(f"LEEF attribute '{ts_k}': {warn}")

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
