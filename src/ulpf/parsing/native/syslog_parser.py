"""Native Syslog parser plugin supporting IETF RFC 5424 and BSD RFC 3164."""

import re
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser
from ulpf.parsing.native.utils import parse_timestamp_safe

RFC5424_PATTERN = re.compile(
    r"^<(\d{1,3})>1\s+(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?|-)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[.*?\]|-)\s*(.*)$",
    re.DOTALL,
)

RFC3164_PRI_PATTERN = re.compile(
    r"^<(\d{1,3})>([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([a-zA-Z0-9_.-]+)\s+([a-zA-Z0-9_./()@-]+?)(?:\[(\d+)\])?:\s*(.*)$",
    re.DOTALL,
)

RFC3164_PLAIN_PATTERN = re.compile(
    r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+([a-zA-Z0-9_.-]+)\s+([a-zA-Z0-9_./()@-]+?)(?:\[(\d+)\])?:\s*(.*)$",
    re.DOTALL,
)

MACOS_AIRPORT_PATTERN = re.compile(
    r"^(?:[A-Za-z]{3}\s+)?([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+\[([a-zA-Z0-9_.-]+)\](?:/(\d+))?\s*(.*)$",
    re.DOTALL,
)

STRUCTURED_DATA_PATTERN = re.compile(r'\[(\S+?)\s+([^\]]+)\]')
SD_KV_PATTERN = re.compile(r'(\S+?)="([^"\\]*(?:\\.[^"\\]*)*)"')


def _decode_pri(pri_num: int) -> tuple[int, int]:
    """Decode Syslog priority code into (facility, severity)."""
    facility = pri_num >> 3
    severity = pri_num & 7
    return facility, severity


def _parse_structured_data(sd_text: str) -> dict[str, Any]:
    """Parse RFC 5424 structured data elements into dictionary."""
    if not sd_text or sd_text == "-":
        return {}

    result: dict[str, Any] = {}
    for sd_match in STRUCTURED_DATA_PATTERN.finditer(sd_text):
        sd_id, params_str = sd_match.groups()
        param_dict: dict[str, str] = {}
        for kv in SD_KV_PATTERN.finditer(params_str):
            param_dict[kv.group(1)] = kv.group(2)
        result[sd_id] = param_dict

    return result


class SyslogParser(BaseParser):
    """Native parser for Syslog protocols (RFC 5424 & RFC 3164)."""

    def __init__(self, name: str = "syslog_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for Syslog (RFC 5424 & RFC 3164 BSD)",
            supported_formats=["syslog", "syslog_rfc5424", "syslog_rfc3164"],
            capabilities=["rfc5424", "rfc3164", "pri_decoding", "structured_data"],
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
        metadata: dict[str, Any] = {"format": "syslog"}

        if not raw_text:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Cannot parse empty Syslog content",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        extracted_fields: dict[str, Any] = {}

        # 1. Try RFC 5424
        m_5424 = RFC5424_PATTERN.match(raw_text)
        if m_5424:
            pri, ts, host, app, procid, msgid, sd, msg = m_5424.groups()
            pri_num = int(pri)
            facility, severity = _decode_pri(pri_num)

            metadata["rfc"] = "5424"
            extracted_fields = {
                "pri": pri_num,
                "facility": facility,
                "severity": severity,
                "timestamp_raw": ts,
                "hostname": host if host != "-" else None,
                "app_name": app if app != "-" else None,
                "process_id": procid if procid != "-" else None,
                "message_id": msgid if msgid != "-" else None,
                "structured_data": _parse_structured_data(sd),
                "message": msg.strip(),
            }

            if ts != "-":
                dt, warn = parse_timestamp_safe(ts)
                if dt:
                    metadata["extracted_timestamp"] = dt.isoformat()
                elif warn:
                    warnings.append(warn)

        # 2. Try RFC 3164 with PRI
        elif (m_3164_pri := RFC3164_PRI_PATTERN.match(raw_text)):
            pri, ts, host, tag, pid, msg = m_3164_pri.groups()
            pri_num = int(pri)
            facility, severity = _decode_pri(pri_num)

            metadata["rfc"] = "3164"
            extracted_fields = {
                "pri": pri_num,
                "facility": facility,
                "severity": severity,
                "timestamp_raw": ts,
                "hostname": host,
                "app_name": tag,
                "process_id": pid,
                "message": msg.strip(),
            }

            dt, warn = parse_timestamp_safe(ts)
            if dt:
                metadata["extracted_timestamp"] = dt.isoformat()
            elif warn:
                warnings.append(warn)

        # 3. Try RFC 3164 without PRI (plain BSD)
        elif (m_3164_plain := RFC3164_PLAIN_PATTERN.match(raw_text)):
            ts, host, tag, pid, msg = m_3164_plain.groups()
            metadata["rfc"] = "3164"
            extracted_fields = {
                "timestamp_raw": ts,
                "hostname": host,
                "app_name": tag,
                "process_id": pid,
                "message": msg.strip(),
            }

            dt, warn = parse_timestamp_safe(ts)
            if dt:
                metadata["extracted_timestamp"] = dt.isoformat()
            elif warn:
                warnings.append(warn)

        # 4. Try macOS Airport Syslog format
        elif (m_airport := MACOS_AIRPORT_PATTERN.match(raw_text)):
            ts, tag, pid, msg = m_airport.groups()
            metadata["rfc"] = "3164"
            extracted_fields = {
                "timestamp_raw": ts,
                "hostname": None,
                "app_name": tag,
                "process_id": pid,
                "message": msg.strip(),
            }

            dt, warn = parse_timestamp_safe(ts)
            if dt:
                metadata["extracted_timestamp"] = dt.isoformat()
            elif warn:
                warnings.append(warn)

        else:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Syslog header does not match RFC 5424 or RFC 3164 specification",
                unextracted_data=raw_text,
                parser_name=self.parser_name,
                parser_version=self.version,
            )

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
