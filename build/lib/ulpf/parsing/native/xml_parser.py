"""Native XML log parser plugin."""

import xml.etree.ElementTree as ET
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser
from ulpf.parsing.native.utils import extract_timestamp_candidate, parse_timestamp_safe


def _element_to_dict(element: ET.Element) -> dict[str, Any] | str:
    """Recursively convert XML element tree into Python dictionary."""
    result: dict[str, Any] = {}

    # 1. Include attributes prefixed with '@'
    for k, v in element.attrib.items():
        result[f"@{k}"] = v

    # 2. Process children
    child_dict: dict[str, Any] = {}
    for child in element:
        # Strip namespace if present
        tag_name = child.tag.split("}")[-1] if "}" in child.tag else child.tag
        child_val = _element_to_dict(child)

        if tag_name in child_dict:
            existing = child_dict[tag_name]
            if isinstance(existing, list):
                existing.append(child_val)
            else:
                child_dict[tag_name] = [existing, child_val]
        else:
            child_dict[tag_name] = child_val

    result.update(child_dict)

    # 3. Include text content
    text = (element.text or "").strip()
    if text:
        if not result:
            return text  # Leaf element
        result["#text"] = text

    return result if result else (text or "")


class XMLParser(BaseParser):
    """Native parser for hierarchical XML documents and Windows Event logs."""

    def __init__(self, name: str = "xml_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for XML log formats and Windows Event Log XML",
            supported_formats=["xml"],
            capabilities=["hierarchical", "namespaces", "attributes"],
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
        metadata: dict[str, Any] = {"format": "xml"}

        if not raw_text:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Cannot parse empty XML content",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        try:
            from ulpf.core.security.sanitize import sanitize_xml_for_xxe
            clean_xml = sanitize_xml_for_xxe(raw_text)
            root = ET.fromstring(clean_xml)
            root_tag = root.tag.split("}")[-1] if "}" in root.tag else root.tag
            metadata["root_tag"] = root_tag

            tree_dict = _element_to_dict(root)
            extracted_fields: dict[str, Any] = (
                {root_tag: tree_dict} if isinstance(tree_dict, (dict, str)) else {"data": tree_dict}
            )

            # Special check for Windows Event Log TimeCreated
            time_created = root.find(".//{*}TimeCreated")
            if time_created is None:
                time_created = root.find(".//TimeCreated")
            if time_created is not None:
                sys_time = time_created.get("SystemTime")
                if sys_time:
                    dt, warn = parse_timestamp_safe(sys_time)
                    if dt:
                        metadata["extracted_timestamp"] = dt.isoformat()
                        metadata["timestamp_field"] = "TimeCreated@SystemTime"
                    elif warn:
                        warnings.append(f"Windows TimeCreated: {warn}")

            if "extracted_timestamp" not in metadata and isinstance(tree_dict, dict):
                ts_key, ts_val = extract_timestamp_candidate(tree_dict)
                if ts_key:
                    dt, warn = parse_timestamp_safe(ts_val)
                    if dt:
                        metadata["extracted_timestamp"] = dt.isoformat()
                        metadata["timestamp_field"] = ts_key
                    elif warn:
                        warnings.append(f"Timestamp field '{ts_key}': {warn}")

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
        except Exception as exc:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message=f"XML parsing error: {exc}",
                unextracted_data=raw_text,
                parser_name=self.parser_name,
                parser_version=self.version,
            )
