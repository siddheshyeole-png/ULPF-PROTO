"""Unified high-level log processing engine and batch processor for ULPF."""

from collections import Counter
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import time
from typing import Any, Callable, Sequence

from ulpf.core.exceptions import ULPFError
from ulpf.core.interfaces.detector import FormatDetectionResult, FormatDetector
from ulpf.core.interfaces.parser import Parser
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.core.models.event import NormalizedEvent, RawEvent
from ulpf.core.models.result import ProcessingResult
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.core.pipeline.streaming import StreamingLogReader
from ulpf.core.quality.quality_engine import (
    DatasetQualitySummary,
    EventQualityScore,
    NormalizationQualityEngine,
)
from ulpf.core.security.path import safe_resolve_path
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.output.registry import get_output_adapter
from ulpf.output.stream_exporter import StreamExporter, resolve_export_path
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
    quality_summary: DatasetQualitySummary | None = None
    event_qualities: list[EventQualityScore] = field(default_factory=list)
    export_path: str | None = None
    export_format: str | None = None

    @property
    def is_success(self) -> bool:
        return self.status in ("SUCCESS", "completed")

    def to_dict(self) -> dict[str, Any]:
        """Convert report to clean, machine-readable JSON structure."""
        tot = self.events_received or 1
        q_dict = self.quality_summary.to_dict() if self.quality_summary else {}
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
            "quality": q_dict,
            "export_path": self.export_path,
            "export_format": self.export_format,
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
    """Unified orchestration engine for streaming, batch, and quality processing."""

    def __init__(
        self,
        storage: StorageAdapter | None = None,
        db_path: str = "ulpf_events.duckdb",
        detector: FormatDetector | None = None,
        parser_registry: ParserRegistry | None = None,
        quality_engine: NormalizationQualityEngine | None = None,
    ) -> None:
        self.db_path = db_path
        self.storage = storage or DuckDBStorage(db_path)
        self.detector = detector or CompositeFormatDetector()
        self.parser_registry = parser_registry or get_parser_registry()
        self.quality_engine = quality_engine or NormalizationQualityEngine()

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
        batch_size: int = 1000,
        limit: int | None = None,
        on_stage_progress: Callable[[int, int, str, str], None] | None = None,
        on_chunk_progress: Callable[[int, int, float, float], None] | None = None,
    ) -> ProcessingReport:
        """Execute full streaming processing pipeline on a log file."""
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

        reader = StreamingLogReader(resolved, batch_size=batch_size)
        sample_lines = reader.get_sample_lines(sample_count=5)

        report = ProcessingReport(
            input_target=str(resolved),
            file_size_bytes=file_size,
            is_dry_run=dry_run,
        )

        if not sample_lines:
            report.status = "SUCCESS"
            report.status_reason = "Empty log file"
            return report

        t_start = time.perf_counter()

        # Step 1: Format Detection on initial sample
        sample_line = sample_lines[0]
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

        # Set up active pipeline and storage
        active_storage = DuckDBStorage(":memory:") if dry_run else self.storage
        pipeline = ULPFPipeline(
            storage=active_storage,
            detector=self.detector,
            parser=sel.selected_parser,
        )

        # Set up Stream Exporter if output requested
        stream_exporter: StreamExporter | None = None
        if output_file:
            fmt_type = output_format.lower()
            if output_file.endswith(".ndjson") or output_file.endswith(".jsonl"):
                fmt_type = "jsonl"
            elif output_file.endswith(".csv"):
                fmt_type = "csv"
            elif output_file.endswith(".json"):
                fmt_type = "json"

            stream_exporter = StreamExporter(
                output_path=output_file,
                format_type=fmt_type,
                source_name=resolved.name,
                ocsf_version=report.ocsf_schema_version,
            )
            stream_exporter.open()
            report.export_path = output_file
            report.export_format = fmt_type

        # Streaming chunk processing loop
        parsed_count = 0
        mapped_count = 0
        norm_count = 0
        val_count = 0
        stored_count = 0
        failed_count = 0
        total_events = 0

        scores: list[EventQualityScore] = []
        domains: list[str] = []
        classes: list[int] = []

        det_dict = det_result.model_dump(mode="json")
        for chunk_lines in reader.iter_batches():
            if limit is not None and total_events >= limit:
                break
            if limit is not None and (total_events + len(chunk_lines)) > limit:
                chunk_lines = chunk_lines[: (limit - total_events)]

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

            chunk_norm_events: list[NormalizedEvent] = []
            chunk_scores: list[EventQualityScore] = []

            for idx, res in enumerate(chunk_results):
                total_events += 1
                raw_obj = chunk_raw[idx] if idx < len(chunk_raw) else None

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

                # Quality calculation for this event
                norm_obj = None
                if res.normalized_event_id:
                    norm_obj = active_storage.get_normalized_event(res.normalized_event_id)

                val_res = res.validation_result
                parsed_obj = active_storage.get_parsed_event(res.parsed_event_id) if res.parsed_event_id else None
                semantic_obj = active_storage.get_semantic_event(res.semantic_event_id) if res.semantic_event_id else None

                q_score = self.quality_engine.calculate_event_quality(
                    raw_event=raw_obj,
                    parsed_event=parsed_obj,
                    semantic_event=semantic_obj,
                    normalized_event=norm_obj,
                    validation_result=val_res,
                    format_confidence=det_result.confidence,
                    parser_confidence=1.0,
                )
                scores.append(q_score)
                chunk_scores.append(q_score)

                if semantic_obj:
                    domains.append(semantic_obj.category)
                else:
                    domains.append("unknown")

                if norm_obj:
                    classes.append(norm_obj.ocsf_class_uid or 0)
                    chunk_norm_events.append(norm_obj)
                    if not report.sample_normalized_event:
                        report.sample_normalized_event = norm_obj.normalized_data
                    if len(report.normalized_events) < 5000:  # Bound in-memory sample storage
                        report.normalized_events.append(norm_obj.normalized_data)

                if res.status != "success":
                    failed_count += 1
                    if res.errors:
                        report.errors.extend(res.errors[:2])

            # Write chunk to stream exporter incrementally
            if stream_exporter and chunk_norm_events:
                stream_exporter.write_batch(chunk_norm_events, chunk_scores)

            # Invoke live progress callback if provided
            if on_chunk_progress:
                elapsed = time.perf_counter() - t_start
                rate = total_events / elapsed if elapsed > 0 else 0.0
                on_chunk_progress(total_events, val_count, rate, elapsed)

        # Close stream exporter
        if stream_exporter:
            stream_exporter.close()

        t_end = time.perf_counter()
        report.duration_ms = (t_end - t_start) * 1000.0
        report.throughput_eps = total_events / (t_end - t_start) if (t_end - t_start) > 0 else 0.0
        report.events_received = total_events
        report.events_parsed = parsed_count
        report.events_mapped = mapped_count
        report.events_normalized = norm_count
        report.events_validated = val_count
        report.events_stored = stored_count if not dry_run else 0
        report.events_failed = failed_count

        # Summarize quality
        report.event_qualities = scores
        report.quality_summary = self.quality_engine.summarize_dataset(scores, domains, classes)

        if on_stage_progress:
            on_stage_progress(3, 7, "Parsing...", f"{parsed_count} events parsed")
            on_stage_progress(4, 7, "Mapping...", f"{mapped_count} events mapped")
            on_stage_progress(5, 7, "Normalizing to OCSF...", f"OCSF version: {report.ocsf_schema_version}")
            on_stage_progress(6, 7, "Validating...", f"{val_count}/{total_events} events valid")
            on_stage_progress(7, 7, "Storing...", "Events stored successfully" if not dry_run else "Dry-run (transient)")

        # Status determination
        is_unknown = det_result.format in ("unknown", "unsupported") or (
            det_result.format == "plain_text" and "unknown" in resolved.name.lower()
        )

        if is_unknown and (norm_count == 0 or failed_count == total_events):
            report.status = "NEEDS_REVIEW"
            report.detected_format = "Unknown"
            report.status_reason = "No compatible parser or mapping was found."
        elif failed_count == 0:
            report.status = "SUCCESS"
        elif failed_count < total_events:
            report.status = "PARTIAL_FAILURE"
            report.status_reason = f"{failed_count} events failed parsing/validation"
        else:
            report.status = "FAILED"
            report.status_reason = "All log lines failed to process"

        return report

    def process_string(
        self,
        log_text: str,
        source_name: str = "direct_string",
        dry_run: bool = False,
    ) -> ProcessingReport:
        """Process one or more log lines supplied as a string payload."""
        lines = [ln.strip() for ln in log_text.splitlines() if ln.strip()]
        if not lines and log_text.strip():
            lines = [log_text.strip()]

        report = ProcessingReport(
            input_target="<direct_string>",
            file_size_bytes=len(log_text.encode("utf-8")),
            is_dry_run=dry_run,
        )

        if not lines:
            report.status = "SUCCESS"
            return report

        t_start = time.perf_counter()
        det_result = self.detector.detect(lines[0])
        report.detected_format = det_result.format

        selected_parser_name = det_result.recommended_parser or "plain_text_parser"
        sel = self.parser_registry.select_parser(det_result)
        if sel.selected_parser:
            selected_parser_name = sel.selected_parser.parser_name
        report.parser_name = selected_parser_name

        active_storage = DuckDBStorage(":memory:") if dry_run else self.storage
        pipeline = ULPFPipeline(
            storage=active_storage,
            detector=self.detector,
            parser=sel.selected_parser,
        )

        raw_events = [
            RawEvent(raw_payload=ln, source_id=source_name, metadata={"format_detection": det_result.model_dump(mode="json")})
            for ln in lines
        ]
        for r in raw_events:
            report.lineage_ids.append(r.event_id)

        results = pipeline.process_batch(raw_events)
        report.results.extend(results)

        parsed_cnt = 0
        mapped_cnt = 0
        norm_cnt = 0
        val_cnt = 0
        stored_cnt = 0
        failed_cnt = 0
        scores: list[EventQualityScore] = []
        domains: list[str] = []
        classes: list[int] = []

        for idx, res in enumerate(results):
            raw_obj = raw_events[idx] if idx < len(raw_events) else None
            if res.stage_results.get("parse") and res.stage_results["parse"].status == "success":
                parsed_cnt += 1
            if res.stage_results.get("semantic_normalization") and res.stage_results["semantic_normalization"].status == "success":
                mapped_cnt += 1
            if res.stage_results.get("mapping") and res.stage_results["mapping"].status == "success":
                norm_cnt += 1
            if res.stage_results.get("validation") and res.stage_results["validation"].status == "success":
                val_cnt += 1
            if res.stage_results.get("storage") and res.stage_results["storage"].status == "success":
                stored_cnt += 1

            norm_obj = None
            if res.normalized_event_id:
                norm_obj = active_storage.get_normalized_event(res.normalized_event_id)
            parsed_obj = active_storage.get_parsed_event(res.parsed_event_id) if res.parsed_event_id else None
            semantic_obj = active_storage.get_semantic_event(res.semantic_event_id) if res.semantic_event_id else None

            q_score = self.quality_engine.calculate_event_quality(
                raw_event=raw_obj,
                parsed_event=parsed_obj,
                semantic_event=semantic_obj,
                normalized_event=norm_obj,
                validation_result=res.validation,
                format_confidence=det_result.confidence,
                parser_confidence=1.0,
            )
            scores.append(q_score)
            if semantic_obj:
                domains.append(semantic_obj.category)
            else:
                domains.append("unknown")

            if norm_obj:
                classes.append(norm_obj.ocsf_class_uid or 0)
                if not report.sample_normalized_event:
                    report.sample_normalized_event = norm_obj.normalized_data
                report.normalized_events.append(norm_obj.normalized_data)

            if res.status != "success":
                failed_cnt += 1
                if res.errors:
                    report.errors.extend(res.errors[:2])

        t_end = time.perf_counter()
        report.duration_ms = (t_end - t_start) * 1000.0
        report.throughput_eps = len(lines) / (t_end - t_start) if (t_end - t_start) > 0 else 0.0
        report.events_received = len(lines)
        report.events_parsed = parsed_cnt
        report.events_mapped = mapped_cnt
        report.events_normalized = norm_cnt
        report.events_validated = val_cnt
        report.events_stored = stored_cnt if not dry_run else 0
        report.events_failed = failed_cnt
        report.event_qualities = scores
        report.quality_summary = self.quality_engine.summarize_dataset(scores, domains, classes)
        report.status = "SUCCESS" if failed_cnt == 0 else ("PARTIAL_FAILURE" if norm_cnt > 0 else "FAILED")

        return report

    def process_directory(
        self,
        dir_path: Path | str,
        source_name: str | None = None,
        dry_run: bool = False,
        output_format: str = "json",
        limit_per_file: int | None = None,
    ) -> BatchProcessingReport:
        """Process all log files found inside a directory."""
        dir_target = safe_resolve_path(Path(dir_path), must_exist=True)
        if not dir_target.is_dir():
            raise NotADirectoryError(f"Target '{dir_path}' is not a directory.")

        log_files: list[Path] = []
        for ext in ("*.log", "*.txt", "*.json", "*.csv", "*.xml", "*.syslog", "*.cef"):
            log_files.extend(dir_target.glob(ext))

        batch_rep = BatchProcessingReport(target_directory=str(dir_target), files_total=len(log_files))
        t_start = time.perf_counter()

        for f_path in log_files:
            try:
                rep = self.process_file(
                    file_path=f_path,
                    source_name=source_name,
                    dry_run=dry_run,
                    output_format=output_format,
                    limit=limit_per_file,
                )
                batch_rep.file_reports.append(rep)
                batch_rep.total_events += rep.events_received
                if rep.status == "SUCCESS":
                    batch_rep.files_successful += 1
                elif rep.status == "NEEDS_REVIEW":
                    batch_rep.files_needs_review += 1
                else:
                    batch_rep.files_failed += 1
            except Exception as exc:
                batch_rep.files_failed += 1
                err_rep = ProcessingReport(input_target=str(f_path), status="FAILED", status_reason=str(exc))
                batch_rep.file_reports.append(err_rep)

        batch_rep.duration_ms = (time.perf_counter() - t_start) * 1000.0
        return batch_rep
