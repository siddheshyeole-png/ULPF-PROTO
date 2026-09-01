"""Native Apache & Nginx access log parser plugin."""

import re
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser

# Regex matching Common & Combined log formats
APACHE_COMBINED_PATTERN = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^"]+)\s+HTTP/[0-9.]+"\s+(\d{3})\s+(\d+|-)(?:\s+"([^"]*)"\s+"([^"]*)")?',
    re.IGNORECASE,
)

APACHE_COMMON_PATTERN = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d{3})\s+(\d+|-)',
    re.IGNORECASE,
)


class ApacheParser(BaseParser):
    """Native parser for Apache and Nginx web server access logs (CLF / Combined)."""

    def __init__(self, name: str = "apache_clf_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for Apache and Nginx access logs",
            supported_formats=["apache", "web_access", "nginx", "clf"],
            capabilities=["clf_parsing", "status_extraction", "http_metadata"],
            priority=95,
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

        extracted: dict[str, Any] = {}

        # 1. Try Combined format
        m_comb = APACHE_COMBINED_PATTERN.match(cleaned)
        if m_comb:
            ip, ident, user, dt, method, path, status, bytes_sent, ref, ua = m_comb.groups()
            extracted = {
                "src_ip": ip,
                "ident": ident if ident != "-" else None,
                "user": user if user != "-" else None,
                "timestamp": dt,
                "http_method": method,
                "http_request": path,
                "status_code": int(status),
                "bytes_out": int(bytes_sent) if bytes_sent and bytes_sent != "-" else 0,
                "http_referrer": ref if ref and ref != "-" else None,
                "http_user_agent": ua if ua and ua != "-" else None,
            }
        else:
            # 2. Try Common format
            m_comm = APACHE_COMMON_PATTERN.match(cleaned)
            if m_comm:
                ip, ident, user, dt, req, status, bytes_sent = m_comm.groups()
                parts = req.split()
                method = parts[0] if len(parts) > 0 else "GET"
                path = parts[1] if len(parts) > 1 else req
                extracted = {
                    "src_ip": ip,
                    "ident": ident if ident != "-" else None,
                    "user": user if user != "-" else None,
                    "timestamp": dt,
                    "http_method": method,
                    "http_request": path,
                    "status_code": int(status),
                    "bytes_out": int(bytes_sent) if bytes_sent and bytes_sent != "-" else 0,
                }
            else:
                return ParseResult(
                    status=ParseStatus.FAILED,
                    error_message="Log line does not match Apache Common or Combined Log Format",
                    parser_name=self.parser_name,
                    parser_version=self.version,
                )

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
