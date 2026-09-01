"""Native CSV, TSV, and Delimited tabular log parser plugin."""

import csv
import io
from typing import Any
from ulpf.core.interfaces.parser import ParseResult, ParseStatus
from ulpf.core.models.event import RawEvent, RawLogRecord, ParsedEvent
from ulpf.parsing.base import BaseParser
from ulpf.parsing.native.utils import extract_timestamp_candidate, parse_timestamp_safe


class CSVParser(BaseParser):
    """Native parser for CSV, TSV, and delimited tabular log data."""

    def __init__(self, name: str = "csv_parser", version: str = "1.0.0") -> None:
        super().__init__(
            name=name,
            version=version,
            description="Native parser for delimited tabular logs (CSV, TSV, DSV)",
            supported_formats=["csv", "tsv"],
            capabilities=["tabular", "delimiter_detection", "multi_row"],
            priority=90,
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
        metadata: dict[str, Any] = {"format": "csv"}

        if not raw_text:
            return ParseResult(
                status=ParseStatus.FAILED,
                error_message="Cannot parse empty CSV content",
                parser_name=self.parser_name,
                parser_version=self.version,
            )

        # Detect delimiter
        delimiter = ","
        first_line = raw_text.splitlines()[0] if raw_text.splitlines() else ""
        if "\t" in first_line:
            delimiter = "\t"
        elif ";" in first_line and first_line.count(";") > first_line.count(","):
            delimiter = ";"
        elif "|" in first_line and first_line.count("|") > first_line.count(","):
            delimiter = "|"

        metadata["delimiter"] = delimiter

        try:
            reader = list(csv.reader(io.StringIO(raw_text), delimiter=delimiter))
            if not reader:
                return ParseResult(
                    status=ParseStatus.FAILED,
                    error_message="No CSV records found in payload",
                    parser_name=self.parser_name,
                    parser_version=self.version,
                )

            # Check if first line looks like a header (all non-numeric string tokens)
            first_row = reader[0]
            has_header = len(reader) > 1 and all(
                not col.replace(".", "", 1).isdigit() for col in first_row
            )

            extracted_fields: dict[str, Any] = {}

            if has_header:
                headers = [h.strip() or f"col_{i}" for i, h in enumerate(first_row)]
                metadata["headers"] = headers
                rows_data: list[dict[str, Any]] = []

                for row_idx, row in enumerate(reader[1:], start=2):
                    if len(row) != len(headers):
                        warnings.append(
                            f"Row {row_idx} column count ({len(row)}) does not match header count ({len(headers)})"
                        )
                    from ulpf.core.security.sanitize import sanitize_csv_cell
                    row_dict = {
                        (headers[i] if i < len(headers) else f"extra_col_{i}"): sanitize_csv_cell(val.strip())
                        for i, val in enumerate(row)
                    }
                    rows_data.append(row_dict)

                if len(rows_data) == 1:
                    extracted_fields = rows_data[0]
                else:
                    extracted_fields = {"rows": rows_data, "row_count": len(rows_data)}
            else:
                # Single row or rows without header
                from ulpf.core.security.sanitize import sanitize_csv_cell
                if len(reader) == 1:
                    extracted_fields = {
                        f"col_{i}": sanitize_csv_cell(val.strip()) for i, val in enumerate(first_row)
                    }
                else:
                    rows_data = [
                        {f"col_{i}": sanitize_csv_cell(val.strip()) for i, val in enumerate(r)}
                        for r in reader
                    ]
                    extracted_fields = {"rows": rows_data, "row_count": len(rows_data)}

            # Extract timestamp candidate
            ts_key, ts_val = extract_timestamp_candidate(extracted_fields)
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
                error_message=f"CSV parsing error: {exc}",
                unextracted_data=raw_text,
                parser_name=self.parser_name,
                parser_version=self.version,
            )
