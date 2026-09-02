"""Result domain models for validation, stage outcomes, and end-to-end processing."""

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field

from ulpf.core.models.lineage import TransformationStep


class ProcessingStatus(str, Enum):
    """Status outcomes for log processing."""

    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"


class ValidationResult(BaseModel):
    """Result of schema validation on a normalized or semantic event."""

    is_valid: bool = Field(..., description="Whether the event complies with the target schema")
    target_schema: str = Field(default="ocsf", description="Schema name validated against")
    schema_version: str | None = Field(default=None, description="Schema version validated against")
    errors: list[str] = Field(
        default_factory=list, description="Fatal validation errors preventing schema conformance"
    )
    warnings: list[str] = Field(
        default_factory=list, description="Non-fatal warnings or deprecated field usages"
    )
    validated_fields: list[str] = Field(
        default_factory=list, description="List of fields that passed validation"
    )
    missing_required_fields: list[str] = Field(
        default_factory=list, description="Required schema fields that were absent"
    )
    validated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when validation completed in UTC",
    )
    details: dict[str, Any] = Field(
        default_factory=dict, description="Detailed diagnostic metrics or rule IDs"
    )


class StageResult(BaseModel):
    """Outcome and diagnostics for a single processing pipeline stage."""

    stage_name: str = Field(..., description="Name of the stage (e.g. 'detect', 'parse', 'map')")
    status: Literal["success", "partial", "failed", "skipped"] = Field(
        default="success", description="Outcome status of this stage"
    )
    duration_ms: float = Field(default=0.0, description="Stage execution duration in milliseconds")
    output_summary: dict[str, Any] = Field(
        default_factory=dict, description="Key outputs or summary metrics from this stage"
    )
    error_message: str | None = Field(
        default=None, description="Error message if the stage failed"
    )


class ProcessingResult(BaseModel):
    """Complete end-to-end outcome of processing a raw log event through the pipeline."""

    result_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this processing result",
    )
    status: Literal["success", "partial", "failed"] = Field(
        default="success", description="Overall outcome status of log processing"
    )
    raw_event_id: str = Field(..., description="Identifier of originating RawEvent")
    parsed_event_id: str | None = Field(
        default=None, description="Identifier of intermediate ParsedEvent if generated"
    )
    semantic_event_id: str | None = Field(
        default=None, description="Identifier of intermediate SemanticEvent if generated"
    )
    normalized_event_id: str | None = Field(
        default=None, description="Identifier of final NormalizedEvent if generated"
    )
    normalized_data: dict[str, Any] | None = Field(
        default=None, description="Normalized event payload dictionary"
    )
    raw_payload: str | None = Field(
        default=None, description="Original raw log line text"
    )
    extracted_fields: dict[str, Any] | None = Field(
        default=None, description="Parsed and extracted key-value fields"
    )
    semantic_classification: dict[str, Any] | None = Field(
        default=None, description="Semantic classification, category, confidence, and method"
    )
    payload_hash: str = Field(..., description="SHA-256 hash of original raw log payload")
    stage_results: dict[str, StageResult] = Field(
        default_factory=dict, description="Per-stage execution diagnostics keyed by stage name"
    )
    transformation_steps: list[TransformationStep] = Field(
        default_factory=list, description="Ordered history of transformations applied"
    )
    validation: ValidationResult | None = Field(
        default=None, description="Final schema validation outcome if performed"
    )
    warnings: list[str] = Field(
        default_factory=list, description="Aggregated non-fatal warnings encountered"
    )
    errors: list[str] = Field(
        default_factory=list, description="Aggregated error messages encountered"
    )
    processing_time_ms: float = Field(
        default=0.0, description="Total end-to-end processing time in milliseconds"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Processing completion timestamp in UTC",
    )

    @property
    def validation_result(self) -> ValidationResult | None:
        """Compatibility property for validation."""
        return self.validation

    @property
    def event_ids(self) -> dict[str, str | None]:
        """Dictionary of all event identifiers across the processing lifecycle."""
        return {
            "raw_event_id": self.raw_event_id,
            "parsed_event_id": self.parsed_event_id,
            "semantic_event_id": self.semantic_event_id,
            "normalized_event_id": self.normalized_event_id,
        }

    def add_stage_result(self, stage_name: str, stage_result: StageResult) -> None:
        """Record the result of a processing stage."""
        self.stage_results[stage_name] = stage_result
        if stage_result.status == "failed":
            self.status = "failed"
            if stage_result.error_message:
                self.errors.append(f"[{stage_name}] {stage_result.error_message}")
        elif stage_result.status == "partial" and self.status != "failed":
            self.status = "partial"

    def add_warning(self, warning: str) -> None:
        """Add a warning message."""
        self.warnings.append(warning)

    def add_error(self, error: str) -> None:
        """Add an error message and set status to failed."""
        self.errors.append(error)
        self.status = "failed"
