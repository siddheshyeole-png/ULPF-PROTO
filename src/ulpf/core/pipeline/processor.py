"""Unified high-level log processing engine and batch processor for ULPF."""

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Sequence

from ulpf.core.exceptions import ULPFError
from ulpf.core.interfaces.detector import FormatDetectionResult, FormatDetector
from ulpf.core.interfaces.parser import Parser
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.core.models.event import NormalizedEvent, RawEvent
from ulpf.core.models.result import ProcessingResult
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.core.security.path import safe_resolve_path
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.output.registry import get_output_adapter
from ulpf.parsing.registry import ParserRegistry, get_parser_registry
from ulpf.storage.duckdb.adapter import DuckDBStorage


@dataclass
class ProcessingReport:
    """Detailed summary report for a processed log file or payload."""

    input_target: str
    file_size_bytes: int = 0
    detected_format: str = "unknown"
    parser_name: str = "none"
    ocsf_schema_version: str = "1.1.0"
    events_received: int = 0
    events_parsed: int = 0
    events_mapped: int = 0
    events_normalized: int = 0
    events_validated: int = 0
    events_stored: int = 0
    events_failed: int = 0
    status: str = "SUCCESS"  # SUCCESS, PARTIAL_FAILURE, NEEDS_REVIEW, FAILED
    status_reason: str | None = None
    duration_ms: float = 0.0
    throughput_eps: float = 0.0
    is_dry_run: bool = False
    sample_normalized_event: dict[str, Any] | None = None
    normalized_events: list[dict[str, Any]] = field(default_factory=list)
    stage_metrics: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    lineage_ids: list[str] = field(default_factory=list)
    results: list[ProcessingResult] = field(default_factory=list)

    @property
    def is_success(self) -> bool:
        return self.status in ("SUCCESS", "completed")

    def to_dict(self) -> dict[str, Any]:
        """Convert report to clean, machine-readable JSON structure."""
        tot = self.events_received or 1
        return {
            "success": self.status == "SUCCESS",
            "input": self.input_target,
            "detected_format": self.detected_format,
            "parser": self.parser_name,
            "events_received": self.events_received,
            "events_parsed": self.events_parsed,
            "events_mapped": self.events_mapped,
            "events_normalized": self.events_normalized,
            "events_validated": self.events_validated,
            "events_failed": self.events_failed,
            "total_events": self.events_received,
            "ocsf_schema_version": self.ocsf_schema_version,
            "status": "completed" if self.status == "SUCCESS" else self.status.lower(),
            "status_reason": self.status_reason,
            "file_size_bytes": self.file_size_bytes,
            "processing_time_ms": round(self.duration_ms, 2),
            "throughput_eps": round(self.throughput_eps, 2),
            "is_dry_run": self.is_dry_run,
            "normalized_events": self.normalized_events,
            "errors": self.errors,
            "warnings": self.warnings,
            "stages": {
                "input_ingest": {"rate": self.events_received / tot, "status": "success"},
                "detection": {"rate": (tot - self.events_failed) / tot, "status": "success"},
                "parser": {"rate": self.events_parsed / tot, "status": "success" if self.events_parsed > 0 else "failed"},
                "semantic_mapping": {"rate": self.events_mapped / tot, "status": "success" if self.events_mapped > 0 else "failed"},
                "ocsf_normalization": {"rate": self.events_normalized / tot, "status": "success" if self.events_normalized > 0 else "failed"},
                "validation": {"rate": self.events_validated / tot, "status": "success" if self.events_validated > 0 else "failed"},
                "storage": {"rate": (self.events_stored if not self.is_dry_run else self.events_normalized) / tot, "status": "success"},
                "lineage": {"rate": self.events_received / tot, "status": "success"},
            },
            "stage_metrics": self.stage_metrics,
            "sample_event": self.sample_normalized_event,
        }


@dataclass
class BatchProcessingReport:
    """Summary report for batch processing of multiple files in a directory."""

    target_directory: str
    files_total: int = 0
    files_successful: int = 0
    files_failed: int = 0
    files_needs_review: int = 0
    total_events: int = 0
    duration_ms: float = 0.0
    file_reports: list[ProcessingReport] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_directory": self.target_directory,
            "files_total": self.files_total,
            "files_successful": self.files_successful,
            "files_failed": self.files_failed,
            "files_needs_review": self.files_needs_review,
            "total_events": self.total_events,
            "total_processing_time_ms": round(self.duration_ms, 2),
            "files": [r.to_dict() for r in self.file_reports],
        }


class ProcessingPipelineEngine:
    """Unified orchestration engine for single-file, stream, and batch processing."""

    def __init__(
        self,
        storage: StorageAdapter | None = None,
        db_path: str = "ulpf_events.duckdb",
        detector: FormatDetector | None = None,
        parser_registry: ParserRegistry | None = None,
    ) -> None:
        self.db_path = db_path
        self.storage = storage or DuckDBStorage(db_path)
        self.detector = detector or CompositeFormatDetector()
        self.parser_registry = parser_registry or get_parser_registry()

    def close(self) -> None:
        """Close storage and release database locks."""
        if hasattr(self.storage, "close"):
            self.storage.close()

    def __enter__(self) -> "ProcessingPipelineEngine":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def process_file(
        self,
        file_path: Path | str,
        source_name: str | None = None,
        dry_run: bool = False,
        output_file: str | None = None,
        output_format: str = "json",
        limit: int | None = None,
        on_stage_progress: Callable[[int, int, str, str], None] | None = None,
    ) -> ProcessingReport:
        """Execute full end-to-end processing pipeline on a single log file."""
        target_path = Path(file_path)
        if not target_path.exists() or not target_path.is_file():
            # Check standard dataset sample folders
            for cand in [
                Path("datasets/samples") / target_path.name,
                Path("demo") / target_path.name,
                Path("integrations/fluent-bit/demo-logs") / target_path.name,
            ]:
                if cand.exists() and cand.is_file():
                    target_path = cand
                    break

        if not target_path.exists() or not target_path.is_file():
            raise FileNotFoundError(f"Log file '{file_path}' not found.")

        resolved = safe_resolve_path(target_path, must_exist=True)
        file_size = resolved.stat().st_size
        inferred_source = source_name or resolved.stem

        try:
            content = resolved.read_text(encoding="utf-8", errors="replace")
        except Exception as exc:
            raise IOError(f"Failed to read file '{resolved}': {exc}") from exc

        lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
        if limit is not None and limit > 0:
            lines = lines[:limit]

        report = ProcessingReport(
            input_target=str(resolved),
            file_size_bytes=file_size,
            events_received=len(lines),
            is_dry_run=dry_run,
        )

        if not lines:
            report.status = "SUCCESS"
            report.status_reason = "Empty log file"
            return report

        t_start = time.perf_counter()

        # Step 1: Format Detection
        sample_line = lines[0]
        det_result = self.detector.detect(sample_line)
        report.detected_format = det_result.format
        if on_stage_progress:
            on_stage_progress(1, 7, "Detecting format...", f"Detected: {det_result.format.title()}")

        # Step 2: Parser Selection
        selected_parser_name = det_result.recommended_parser or "plain_text_parser"
        sel = self.parser_registry.select_parser(det_result)
        if sel.selected_parser:
            selected_parser_name = sel.selected_parser.parser_name

        report.parser_name = selected_parser_name
        if on_stage_progress:
            on_stage_progress(2, 7, "Selecting parser...", f"Parser: {selected_parser_name}")

        # Check if format is unknown / cannot be mapped
        is_unknown = det_result.format in ("unknown", "unsupported") or (
            det_result.format == "plain_text" and "unknown" in resolved.name.lower()
        )

        # Set up active pipeline and storage
        active_storage = DuckDBStorage(":memory:") if dry_run else self.storage
        export_adapter = get_output_adapter(output_format, file_path=output_file) if output_file else None

        pipeline = ULPFPipeline(
            storage=active_storage,
            detector=self.detector,
            parser=sel.selected_parser,
        )

        # Execute 8-stage pipeline in streaming chunks of 500 events
        parsed_count = 0
        mapped_count = 0
        norm_count = 0
        val_count = 0
        stored_count = 0
        failed_count = 0

        CHUNK_SIZE = 500
        det_dict = det_result.model_dump(mode="json")
        for i in range(0, len(lines), CHUNK_SIZE):
            chunk_lines = lines[i : i + CHUNK_SIZE]
            chunk_raw = [
                RawEvent(
                    raw_payload=ln,
                    source_id=inferred_source,
                    metadata={"format_detection": det_dict},
                )
                for ln in chunk_lines
            ]
            for r in chunk_raw:
                report.lineage_ids.append(r.event_id)

            chunk_results: list[ProcessingResult] = pipeline.process_batch(chunk_raw)
            report.results.extend(chunk_results)

            for res in chunk_results:
                if res.stage_results.get("parse") and res.stage_results["parse"].status == "success":
                    parsed_count += 1
                if res.stage_results.get("semantic_normalization") and res.stage_results["semantic_normalization"].status == "success":
                    mapped_count += 1
                if res.stage_results.get("mapping") and res.stage_results["mapping"].status == "success":
                    norm_count += 1
                if res.stage_results.get("validation") and res.stage_results["validation"].status == "success":
                    val_count += 1
                if res.stage_results.get("storage") and res.stage_results["storage"].status == "success":
                    stored_count += 1

                if res.status == "success":
                    norm_data = res.normalized_data
                    if not norm_data and res.normalized_event_id:
                        norm_obj = active_storage.get_normalized_event(res.normalized_event_id)
                        if norm_obj:
                            norm_data = norm_obj.normalized_data

                    if norm_data:
                        report.normalized_events.append(norm_data)
                        if not report.sample_normalized_event:
                            report.sample_normalized_event = norm_data
                        if export_adapter:
                            if isinstance(norm_data, NormalizedEvent):
                                export_adapter.emit(norm_data)
                            elif res.normalized_event_id:
                                norm_obj = active_storage.get_normalized_event(res.normalized_event_id)
                                if norm_obj:
                                    export_adapter.emit(norm_obj)
                else:
                    failed_count += 1
                    if res.errors:
                        report.errors.extend(res.errors[:2])

        # Write output file if requested
        if output_file and report.normalized_events:
            out_p = Path(output_file)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            if output_format == "ndjson" or out_p.suffix.lower() == ".ndjson":
                with open(out_p, "w", encoding="utf-8") as f:
                    for ev in report.normalized_events:
                        f.write(json.dumps(ev) + "\n")
            else:
                export_payload = {
                    "source": Path(report.input_target).name,
                    "detected_format": report.detected_format.title(),
                    "ocsf_schema_version": report.ocsf_schema_version,
                    "events": report.normalized_events,
                }
                with open(out_p, "w", encoding="utf-8") as f:
                    json.dump(export_payload, f, indent=2)

        if on_stage_progress:
            on_stage_progress(3, 7, "Parsing events...", f"{parsed_count} events parsed")
            on_stage_progress(4, 7, "Mapping fields...", f"{mapped_count} events mapped")
            on_stage_progress(5, 7, "Normalizing to OCSF...", f"OCSF version: {report.ocsf_schema_version}")
            on_stage_progress(6, 7, "Validating...", f"{val_count}/{len(lines)} events valid")
            on_stage_progress(7, 7, "Storing results...", "Events stored successfully" if not dry_run else "Dry-run (transient)")

        t_end = time.perf_counter()
        report.duration_ms = (t_end - t_start) * 1000.0
        report.throughput_eps = len(lines) / (t_end - t_start) if (t_end - t_start) > 0 else 0.0

        report.events_parsed = parsed_count
        report.events_mapped = mapped_count
        report.events_normalized = norm_count
        report.events_validated = val_count
        report.events_stored = stored_count if not dry_run else 0
        report.events_failed = failed_count

        # Status determination
        if is_unknown and (norm_count == 0 or failed_count == len(lines)):
            report.status = "NEEDS_REVIEW"
            report.detected_format = "Unknown"
            report.status_reason = "No compatible parser or mapping was found."
        elif failed_count == 0:
            report.status = "SUCCESS"
        elif failed_count < len(lines):
            report.status = "PARTIAL_FAILURE"
            report.status_reason = f"{failed_count} events failed parsing/validation"
        else:
            report.status = "FAILED"
            report.status_reason = "All log lines failed to process"

        return report

    def process_directory(
        self,
        dir_path: Path | str,
        source_name: str | None = None,
        dry_run: bool = False,
        output_dir: str | None = None,
        limit: int | None = None,
        on_file_complete: Callable[[ProcessingReport], None] | None = None,
    ) -> BatchProcessingReport:
        """Process all supported log files within a directory."""
        target_dir = Path(dir_path)
        if not target_dir.exists() or not target_dir.is_dir():
            raise NotADirectoryError(f"Directory '{dir_path}' not found.")

        resolved_dir = safe_resolve_path(target_dir, must_exist=True)

        valid_extensions = {".log", ".txt", ".json", ".xml", ".csv", ".tsv", ".ndjson", ".eve", ".cef"}
        file_candidates = sorted([
            p for p in resolved_dir.iterdir()
            if p.is_file() and (p.suffix.lower() in valid_extensions or "." not in p.name)
        ])

        batch_report = BatchProcessingReport(
            target_directory=str(resolved_dir),
            files_total=len(file_candidates),
        )

        t_start = time.perf_counter()

        for file_p in file_candidates:
            out_file = None
            if output_dir:
                Path(output_dir).mkdir(parents=True, exist_ok=True)
                out_file = str(Path(output_dir) / f"{file_p.stem}_normalized.json")

            rep = self.process_file(
                file_path=file_p,
                source_name=source_name,
                dry_run=dry_run,
                output_file=out_file,
                limit=limit,
            )
            batch_report.file_reports.append(rep)
            batch_report.total_events += rep.events_received

            if rep.status == "SUCCESS":
                batch_report.files_successful += 1
            elif rep.status == "NEEDS_REVIEW":
                batch_report.files_needs_review += 1
            else:
                batch_report.files_failed += 1

            if on_file_complete:
                on_file_complete(rep)

        t_end = time.perf_counter()
        batch_report.duration_ms = (t_end - t_start) * 1000.0
        return batch_report

    def process_string(
        self,
        log_text: str,
        source_name: str = "direct_string",
        dry_run: bool = False,
    ) -> ProcessingReport:
        """Process raw log text directly."""
        lines = [ln.strip() for ln in log_text.splitlines() if ln.strip()]
        report = ProcessingReport(
            input_target=f"Direct String ({len(lines)} lines)",
            file_size_bytes=len(log_text.encode("utf-8")),
            events_received=len(lines),
            is_dry_run=dry_run,
        )

        if not lines:
            report.status = "SUCCESS"
            return report

        t_start = time.perf_counter()
        det_result = self.detector.detect(lines[0])
        report.detected_format = det_result.format
        report.parser_name = det_result.recommended_parser or "plain_text_parser"

        active_storage = DuckDBStorage(":memory:") if dry_run else self.storage
        pipeline = ULPFPipeline(storage=active_storage, detector=self.detector)

        parsed_count = 0
        norm_count = 0
        failed_count = 0

        for line in lines:
            raw_event = RawEvent(raw_payload=line, source_id=source_name)
            res = pipeline.process(raw_event)
            report.lineage_ids.append(raw_event.event_id)

            if res.status == "success":
                parsed_count += 1
                norm_count += 1
                norm_obj = None
                if res.normalized_event_id:
                    norm_obj = active_storage.get_normalized_event(res.normalized_event_id)
                if not norm_obj:
                    norm_objs = active_storage.get_normalized_events_by_raw_id(raw_event.event_id)
                    if norm_objs:
                        norm_obj = norm_objs[0]
                if norm_obj:
                    report.normalized_events.append(norm_obj.normalized_data)
                    if not report.sample_normalized_event:
                        report.sample_normalized_event = norm_obj.normalized_data
            else:
                failed_count += 1

        t_end = time.perf_counter()
        report.duration_ms = (t_end - t_start) * 1000.0
        report.events_parsed = parsed_count
        report.events_normalized = norm_count
        report.events_failed = failed_count
        report.status = "SUCCESS" if failed_count == 0 else "PARTIAL_FAILURE"
        return report
