"""Incremental stream exporter for JSON, JSONL (NDJSON), CSV, and PDF."""

import csv
import json
from pathlib import Path
from typing import Any, TextIO

from ulpf.core.models.event import NormalizedEvent
from ulpf.core.quality.quality_engine import EventQualityScore


CSV_OCSF_HEADERS = [
    "event_id",
    "time",
    "class_uid",
    "class_name",
    "category_uid",
    "activity_id",
    "severity_id",
    "status_id",
    "domain",
    "event_type",
    "confidence",
    "quality_score",
    "quality_level",
    "user",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_port",
    "process",
    "file",
    "message",
    "format",
    "parser",
]


class StreamExporter:
    """Manages incremental streaming of normalized events directly to disk."""

    def __init__(
        self,
        output_path: str | Path,
        format_type: str = "jsonl",
        source_name: str = "",
        ocsf_version: str = "1.1.0",
    ) -> None:
        self.output_path = Path(output_path)
        self.format_type = format_type.lower().strip()
        self.source_name = source_name
        self.ocsf_version = ocsf_version

        # Ensure parent directory exists
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

        self._file: TextIO | None = None
        self._csv_writer: Any | None = None
        self._is_first_batch = True
        self._exported_count = 0

    def open(self) -> None:
        """Open output file stream and write initial headers."""
        self._file = open(self.output_path, "w", encoding="utf-8", newline="")
        if self.format_type == "json":
            # Start JSON object and events array
            self._file.write("{\n")
            self._file.write(f'  "source": {json.dumps(self.source_name)},\n')
            self._file.write(f'  "ocsf_schema_version": {json.dumps(self.ocsf_version)},\n')
            self._file.write('  "events": [\n')
        elif self.format_type == "csv":
            self._csv_writer = csv.writer(self._file)
            self._csv_writer.writerow(CSV_OCSF_HEADERS)

    def write_batch(
        self,
        events: list[NormalizedEvent],
        qualities: list[EventQualityScore] | None = None,
    ) -> int:
        """Write a chunk of normalized events incrementally."""
        if not self._file:
            self.open()

        assert self._file is not None
        count = 0

        for idx, event in enumerate(events):
            q_score = qualities[idx] if qualities and idx < len(qualities) else None
            data = event.ocsf_event

            if self.format_type == "jsonl" or self.format_type == "ndjson":
                line = json.dumps(data)
                self._file.write(line + "\n")
                count += 1

            elif self.format_type == "json":
                if not self._is_first_batch or idx > 0:
                    self._file.write(",\n")
                # Pretty print event with 4 space indent
                ev_json = json.dumps(data, indent=4)
                indented = "\n".join("    " + ln for ln in ev_json.splitlines())
                self._file.write(indented)
                count += 1

            elif self.format_type == "csv":
                row = self._flatten_to_csv_row(event, q_score)
                self._csv_writer.writerow(row)
                count += 1

        self._is_first_batch = False
        self._exported_count += count
        self._file.flush()
        return count

    def close(self, metadata_summary: dict[str, Any] | None = None) -> int:
        """Write closing structure (if JSON) and close file."""
        if self._file:
            if self.format_type == "json":
                self._file.write("\n  ]")
                if metadata_summary:
                    self._file.write(",\n  \"summary\": " + json.dumps(metadata_summary, indent=4))
                self._file.write("\n}\n")
            self._file.close()
            self._file = None
        return self._exported_count

    def _flatten_to_csv_row(
        self,
        event: NormalizedEvent,
        q_score: EventQualityScore | None = None,
    ) -> list[Any]:
        """Extract flat fields for standard CSV row."""
        data = event.ocsf_event
        meta = event.metadata or {}

        # Actor user
        user = data.get("user", {}).get("name", "") if isinstance(data.get("user"), dict) else ""

        # Endpoints
        src_ip = data.get("src_endpoint", {}).get("ip", "") if isinstance(data.get("src_endpoint"), dict) else ""
        src_port = data.get("src_endpoint", {}).get("port", "") if isinstance(data.get("src_endpoint"), dict) else ""
        dst_ip = data.get("dst_endpoint", {}).get("ip", "") if isinstance(data.get("dst_endpoint"), dict) else ""
        dst_port = data.get("dst_endpoint", {}).get("port", "") if isinstance(data.get("dst_endpoint"), dict) else ""

        # Process & File
        proc = data.get("process", {}).get("name", "") if isinstance(data.get("process"), dict) else ""
        file_val = data.get("file", {}).get("name", "") if isinstance(data.get("file"), dict) else ""

        # Message
        msg = data.get("message", "")

        return [
            event.event_id,
            data.get("time", ""),
            event.ocsf_class_uid,
            meta.get("class_name", ""),
            event.ocsf_category_uid,
            data.get("activity_id", ""),
            data.get("severity_id", ""),
            data.get("status_id", ""),
            meta.get("domain", ""),
            meta.get("event_type", ""),
            meta.get("mapping_confidence", 1.0),
            round(q_score.score, 1) if q_score else "",
            q_score.level if q_score else "",
            user,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            proc,
            file_val,
            msg,
            meta.get("detected_format", ""),
            meta.get("parser_name", ""),
        ]


def resolve_export_path(input_file: str | Path, output_arg: str | None, format_ext: str = "jsonl") -> Path:
    """Resolve predictable destination path: output/normalized/<stem>_normalized.<ext>."""
    p_in = Path(input_file)
    stem = p_in.stem.replace(".log", "")

    if output_arg:
        p_out = Path(output_arg)
        if p_out.is_dir() or output_arg.endswith("/") or output_arg.endswith("\\"):
            return p_out / f"{stem}_normalized.{format_ext}"
        return p_out

    return Path("output") / "normalized" / f"{stem}_normalized.{format_ext}"
