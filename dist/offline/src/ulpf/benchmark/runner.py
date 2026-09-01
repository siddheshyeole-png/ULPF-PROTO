"""Benchmark measurement runner executing empirical evaluation over LogHub datasets."""

import json
from pathlib import Path
import time
from typing import Any

from ulpf.benchmark.models import BenchmarkMetric, BenchmarkReport
from ulpf.core.logging import get_logger
from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.storage.duckdb.adapter import DuckDBStorage

logger = get_logger("benchmark")


class BenchmarkRunner:
    """Executes empirical performance and accuracy evaluation across LogHub datasets."""

    def __init__(
        self,
        manifest_path: str | Path = "datasets/manifest.json",
        storage: DuckDBStorage | None = None,
    ) -> None:
        self.manifest_path = Path(manifest_path)
        self.storage = storage or DuckDBStorage(":memory:")
        self.pipeline = ULPFPipeline(storage=self.storage)

    def load_manifest(self) -> dict[str, Any]:
        """Load manifest dataset definitions."""
        if not self.manifest_path.exists():
            raise FileNotFoundError(f"Manifest file not found at '{self.manifest_path}'")
        with open(self.manifest_path, "r", encoding="utf-8") as f:
            return json.load(f)

    def run_dataset(self, dataset_def: dict[str, Any], base_dir: Path) -> BenchmarkMetric:
        """Run benchmark evaluation on a single dataset definition."""
        d_id = dataset_def["dataset_id"]
        d_name = dataset_def["name"]
        rel_sample = dataset_def["sample_file"]
        sample_path = base_dir / rel_sample

        if not sample_path.exists():
            # Try resolving relative to workspace root
            sample_path = Path(rel_sample)
            if not sample_path.exists():
                logger.warning(f"Sample file not found for dataset '{d_id}': {rel_sample}")
                return BenchmarkMetric(dataset_id=d_id, name=d_name)

        lines = [ln.strip() for ln in sample_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        total_events = len(lines)

        if total_events == 0:
            return BenchmarkMetric(dataset_id=d_id, name=d_name)

        parsed_count = 0
        semantic_count = 0
        ocsf_count = 0
        traceable_count = 0
        templates_seen: set[str] = set()
        detected_formats: dict[str, int] = {}

        t_start = time.perf_counter()

        for line in lines:
            raw_event = RawEvent(raw_payload=line, source_id=f"loghub_{d_id}")
            res = self.pipeline.process(raw_event)

            # Format detection counting
            fmt = res.stage_results.get("detect_format")
            if fmt and fmt.output_summary:
                det_f = fmt.output_summary.get("format") or fmt.output_summary.get("detected_format") or "unknown"
                detected_formats[det_f] = detected_formats.get(det_f, 0) + 1

            # Parsing success
            p_res = res.stage_results.get("parse")
            if p_res and p_res.status == "success":
                parsed_count += 1

            # Template tracking (from Drain3 mining step in lineage or parsed metadata)
            lineage = self.storage.get_lineage(raw_event.payload_hash)
            if lineage:
                for step in lineage.steps:
                    if step.stage == "TEMPLATE" and step.details and "template" in step.details:
                        templates_seen.add(step.details["template"])
                is_valid = lineage.verify_integrity(line)
                if is_valid and len(lineage.steps) >= 3:
                    traceable_count += 1

            # Semantic mapping success
            s_res = res.stage_results.get("semantic_normalization")
            if s_res and s_res.status == "success":
                semantic_count += 1

            # OCSF Validation success
            v_res = res.stage_results.get("validation")
            if v_res and v_res.status == "success" and res.normalized_event_id:
                ocsf_count += 1

        t_end = time.perf_counter()
        total_time_ms = (t_end - t_start) * 1000.0
        total_time_sec = t_end - t_start
        throughput_eps = total_events / total_time_sec if total_time_sec > 0 else 0.0

        # Unique templates fallback: if structured JSON had no Drain3 templates, count schemas/classes
        if not templates_seen:
            templates_seen.add(dataset_def.get("format_hint", "structured"))

        return BenchmarkMetric(
            dataset_id=d_id,
            name=d_name,
            event_count=total_events,
            unique_templates=len(templates_seen),
            parsing_success_count=parsed_count,
            parsing_success_rate=round((parsed_count / total_events) * 100.0, 2),
            semantic_mapping_success_count=semantic_count,
            semantic_mapping_success_rate=round((semantic_count / total_events) * 100.0, 2),
            ocsf_validation_success_count=ocsf_count,
            ocsf_validation_success_rate=round((ocsf_count / total_events) * 100.0, 2),
            traceability_count=traceable_count,
            traceability_rate=round((traceable_count / total_events) * 100.0, 2),
            processing_time_ms=round(total_time_ms, 2),
            throughput_eps=round(throughput_eps, 2),
            detected_formats=detected_formats,
        )

    def run_all(self, target_dataset: str | None = None) -> BenchmarkReport:
        """Run benchmark across all datasets defined in manifest."""
        manifest = self.load_manifest()
        base_dir = self.manifest_path.parent.parent if self.manifest_path.parent.name == "datasets" else self.manifest_path.parent
        datasets = manifest.get("datasets", [])

        if target_dataset:
            target_clean = target_dataset.strip().lower()
            datasets = [d for d in datasets if d["dataset_id"].lower() == target_clean or d["name"].lower() == target_clean]
            if not datasets:
                raise ValueError(f"Dataset '{target_dataset}' not found in manifest.")

        t_total_start = time.perf_counter()
        dataset_metrics: list[BenchmarkMetric] = []

        for d_def in datasets:
            m = self.run_dataset(d_def, base_dir)
            dataset_metrics.append(m)

        t_total_end = time.perf_counter()
        grand_time_ms = (t_total_end - t_total_start) * 1000.0
        grand_events = sum(m.event_count for m in dataset_metrics)
        grand_parsed = sum(m.parsing_success_count for m in dataset_metrics)
        grand_semantic = sum(m.semantic_mapping_success_count for m in dataset_metrics)
        grand_ocsf = sum(m.ocsf_validation_success_count for m in dataset_metrics)
        grand_traceable = sum(m.traceability_count for m in dataset_metrics)

        total_sec = t_total_end - t_total_start
        overall_eps = grand_events / total_sec if total_sec > 0 else 0.0

        return BenchmarkReport(
            total_events=grand_events,
            total_processing_time_ms=round(grand_time_ms, 2),
            overall_throughput_eps=round(overall_eps, 2),
            overall_parsing_rate=round((grand_parsed / grand_events) * 100.0, 2) if grand_events > 0 else 0.0,
            overall_semantic_rate=round((grand_semantic / grand_events) * 100.0, 2) if grand_events > 0 else 0.0,
            overall_ocsf_rate=round((grand_ocsf / grand_events) * 100.0, 2) if grand_events > 0 else 0.0,
            overall_traceability_rate=round((grand_traceable / grand_events) * 100.0, 2) if grand_events > 0 else 0.0,
            dataset_metrics=dataset_metrics,
        )
