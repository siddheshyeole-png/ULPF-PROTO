"""Pipeline context and result execution models."""

import time
import uuid
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field

from ulpf.core.config.settings import ULPFSettings, get_settings
from ulpf.core.models.event import RawEvent, ParsedEvent, SemanticEvent, NormalizedEvent
from ulpf.core.models.lineage import TransformationStep
from ulpf.core.models.result import StageResult, ValidationResult, ProcessingResult


class PipelineContext(BaseModel):
    """Execution context and runtime state passed through pipeline stages."""

    session_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique session execution identifier",
    )
    settings: ULPFSettings = Field(
        default_factory=get_settings,
        description="Active framework settings",
    )
    raw_event: RawEvent | None = Field(
        default=None, description="Original ingested RawEvent"
    )
    parsed_event: ParsedEvent | None = Field(
        default=None, description="Structured parsed event representation"
    )
    semantic_event: SemanticEvent | None = Field(
        default=None, description="Canonical vendor-neutral semantic event"
    )
    normalized_event: NormalizedEvent | None = Field(
        default=None, description="Target-schema normalized event (e.g. OCSF)"
    )
    transformation_steps: list[TransformationStep] = Field(
        default_factory=list, description="Ordered transformation audit trail"
    )
    stage_results: dict[str, StageResult] = Field(
        default_factory=dict, description="Diagnostics keyed by stage name"
    )
    validation: ValidationResult | None = Field(
        default=None, description="Schema validation result if performed"
    )
    errors: list[str] = Field(
        default_factory=list, description="Fatal and non-fatal error messages"
    )
    warnings: list[str] = Field(
        default_factory=list, description="Warning messages"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Custom pipeline execution metadata"
    )
    metrics: dict[str, int] = Field(
        default_factory=lambda: {
            "ingested_count": 0,
            "detected_count": 0,
            "parsed_count": 0,
            "mapped_count": 0,
            "validated_count": 0,
            "stored_count": 0,
            "emitted_count": 0,
            "error_count": 0,
        },
        description="Runtime counter metrics",
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Context creation timestamp in UTC",
    )
    start_time_monotonic: float = Field(
        default_factory=time.monotonic,
        description="Monotonic start timestamp for duration measurement",
    )

    def increment(self, metric_name: str, count: int = 1) -> None:
        """Increment a metric counter."""
        self.metrics[metric_name] = self.metrics.get(metric_name, 0) + count

    def add_error(self, message: str, stage: str | None = None) -> None:
        """Record an error event during execution."""
        prefix = f"[{stage}] " if stage else ""
        self.errors.append(f"{prefix}{message}")
        self.increment("error_count")

    def add_warning(self, message: str, stage: str | None = None) -> None:
        """Record a warning event."""
        prefix = f"[{stage}] " if stage else ""
        self.warnings.append(f"{prefix}{message}")

    def add_stage_result(self, stage_name: str, stage_result: StageResult) -> None:
        """Record the outcome of a pipeline stage."""
        self.stage_results[stage_name] = stage_result
        if stage_result.status == "failed":
            self.increment("error_count")
            if stage_result.error_message:
                self.errors.append(f"[{stage_name}] {stage_result.error_message}")

    def record_step(
        self,
        step_name: str,
        component: str,
        status: str = "success",
        input_event_id: str | None = None,
        output_event_id: str | None = None,
        duration_ms: float | None = None,
        details: dict[str, Any] | None = None,
        stage: str | None = None,
        version: str | None = None,
        provenance: str = "system",
        input_ref: str | None = None,
        output_ref: str | None = None,
    ) -> TransformationStep:
        """Append an audit transformation step to the lineage history."""
        in_ref = input_ref or input_event_id
        out_ref = output_ref or output_event_id
        step = TransformationStep(
            stage=stage or step_name.upper(),
            step_name=step_name,
            component=component,
            version=version,
            component_version=version,
            status=status,
            input_ref=in_ref,
            input_event_id=in_ref,
            output_ref=out_ref,
            output_event_id=out_ref,
            provenance=provenance,
            duration_ms=duration_ms,
            details=details or {},
        )
        self.transformation_steps.append(step)
        return step

    @property
    def elapsed_seconds(self) -> float:
        """Get elapsed seconds since pipeline execution began."""
        return time.monotonic() - self.start_time_monotonic

    @property
    def elapsed_ms(self) -> float:
        """Get elapsed milliseconds since pipeline execution began."""
        return self.elapsed_seconds * 1000.0

    def to_processing_result(self) -> ProcessingResult:
        """Convert current context into a finalized ProcessingResult."""
        has_failed = len(self.errors) > 0 or any(
            sr.status == "failed" for sr in self.stage_results.values()
        )
        has_partial = any(sr.status == "partial" for sr in self.stage_results.values())

        if has_failed:
            overall_status = "failed"
        elif has_partial:
            overall_status = "partial"
        else:
            overall_status = "success"

        raw_id = self.raw_event.event_id if self.raw_event else ""
        raw_hash = self.raw_event.payload_hash if self.raw_event else ""
        raw_payload = self.raw_event.raw_payload if self.raw_event else None
        parsed_id = self.parsed_event.parsed_id if self.parsed_event else None
        extracted_fields = self.parsed_event.extracted_fields if self.parsed_event else None
        semantic_id = self.semantic_event.semantic_id if self.semantic_event else None
        sem_class = (
            {
                "category": self.semantic_event.category,
                "action": self.semantic_event.action,
                "outcome": self.semantic_event.outcome,
                "severity": self.semantic_event.severity,
                "confidence": self.semantic_event.metadata.get("confidence", 1.0),
                "method": self.semantic_event.metadata.get("method", "Rule-Based + OSSEM"),
                "actor": self.semantic_event.actor,
                "target": self.semantic_event.target,
            }
            if self.semantic_event
            else None
        )
        normalized_id = self.normalized_event.normalized_id if self.normalized_event else None
        norm_data = self.normalized_event.normalized_data if self.normalized_event else None

        return ProcessingResult(
            result_id=str(uuid.uuid4()),
            status=overall_status,
            raw_event_id=raw_id,
            raw_payload=raw_payload,
            parsed_event_id=parsed_id,
            extracted_fields=extracted_fields,
            semantic_event_id=semantic_id,
            semantic_classification=sem_class,
            normalized_event_id=normalized_id,
            normalized_data=norm_data,
            payload_hash=raw_hash,
            stage_results=self.stage_results,
            transformation_steps=self.transformation_steps,
            validation=self.validation,
            warnings=self.warnings,
            errors=self.errors,
            processing_time_ms=self.elapsed_ms,
        )


class PipelineResult(BaseModel):
    """Summary of a multi-event pipeline batch or stream run."""

    session_id: str = Field(..., description="Session identifier")
    success: bool = Field(..., description="Overall execution success status")
    total_records: int = Field(..., description="Total input records encountered")
    processed_records: int = Field(..., description="Total records successfully processed")
    failed_records: int = Field(..., description="Total records that failed processing")
    duration_seconds: float = Field(..., description="Execution wall-clock duration in seconds")
    metrics: dict[str, int] = Field(default_factory=dict, description="Detailed stage metrics")
    errors: list[str] = Field(default_factory=list, description="Collected error messages")
    results: list[ProcessingResult] = Field(
        default_factory=list, description="Individual per-event processing results"
    )
