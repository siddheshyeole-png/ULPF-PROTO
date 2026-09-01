"""Domain models for empirical benchmark measurements and evaluation reports."""

from datetime import datetime, timezone
import platform
import sys
from typing import Any
import uuid
from pydantic import BaseModel, Field


class BenchmarkMetric(BaseModel):
    """Empirical measurements recorded for a specific dataset run."""

    dataset_id: str = Field(..., description="Unique dataset identifier")
    name: str = Field(..., description="Human-readable dataset name")
    event_count: int = Field(default=0, description="Total events evaluated")
    unique_templates: int = Field(default=0, description="Unique log templates identified/mined")
    parsing_success_count: int = Field(default=0, description="Events successfully parsed")
    parsing_success_rate: float = Field(default=0.0, description="Percentage of events parsed successfully (0..100)")
    semantic_mapping_success_count: int = Field(default=0, description="Events mapped to canonical semantic concepts")
    semantic_mapping_success_rate: float = Field(default=0.0, description="Percentage of events semantically mapped (0..100)")
    ocsf_validation_success_count: int = Field(default=0, description="Events matching OCSF schema validation")
    ocsf_validation_success_rate: float = Field(default=0.0, description="Percentage of events valid under OCSF (0..100)")
    traceability_count: int = Field(default=0, description="Events with complete 8-stage lineage and valid SHA-256")
    traceability_rate: float = Field(default=0.0, description="Percentage of events fully traceable (0..100)")
    processing_time_ms: float = Field(default=0.0, description="Total wall-clock processing time in milliseconds")
    throughput_eps: float = Field(default=0.0, description="Processing throughput in events per second (EPS)")
    detected_formats: dict[str, int] = Field(default_factory=dict, description="Counts of detected formats")


class BenchmarkReport(BaseModel):
    """Aggregated benchmark evaluation report containing empirical measurements."""

    report_id: str = Field(default_factory=lambda: str(uuid.uuid4()), description="Unique report identifier")
    total_events: int = Field(default=0, description="Grand total of events across all evaluated datasets")
    total_processing_time_ms: float = Field(default=0.0, description="Total wall-clock time in milliseconds")
    overall_throughput_eps: float = Field(default=0.0, description="Aggregate throughput in events per second (EPS)")
    overall_parsing_rate: float = Field(default=0.0, description="Aggregate parsing success percentage (0..100)")
    overall_semantic_rate: float = Field(default=0.0, description="Aggregate semantic mapping percentage (0..100)")
    overall_ocsf_rate: float = Field(default=0.0, description="Aggregate OCSF validation percentage (0..100)")
    overall_traceability_rate: float = Field(default=0.0, description="Aggregate lineage traceability percentage (0..100)")
    dataset_metrics: list[BenchmarkMetric] = Field(default_factory=list, description="Per-dataset metrics")
    environment_info: dict[str, Any] = Field(
        default_factory=lambda: {
            "python_version": sys.version.split()[0],
            "os_platform": platform.platform(),
            "processor": platform.processor() or "unknown",
            "duckdb_version": "1.5.5",
        },
        description="Execution environment runtime metadata",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Benchmark execution timestamp in UTC",
    )
