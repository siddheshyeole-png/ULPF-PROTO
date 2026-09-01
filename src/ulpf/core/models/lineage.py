"""Lineage and audit trail data models for ULPF framework."""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any, Literal
from pydantic import BaseModel, Field, model_validator


class TransformationStep(BaseModel):
    """A discrete transformation or processing step performed on a log event."""

    step_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this transformation step",
    )
    stage: str = Field(
        default="unknown",
        description="Stage name: RAW, DETECTION, PARSER, TEMPLATE, EXTRACTED_FIELDS, SEMANTIC_EVENT, OCSF, VALIDATION",
    )
    step_name: str = Field(
        default="",
        description="Detailed step name (e.g. 'ingest', 'detect_format', 'parse', 'map', 'validate')",
    )
    component: str = Field(..., description="Component or plugin that executed the step")
    version: str | None = Field(
        default=None, description="Version of the executing component"
    )
    component_version: str | None = Field(
        default=None, description="Compatibility alias for version"
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when the step was executed in UTC",
    )
    status: Literal["success", "partial", "failed", "skipped"] = Field(
        default="success", description="Outcome status of this transformation step"
    )
    input_ref: str | None = Field(
        default=None, description="Identifier of the input event passed into this step"
    )
    input_event_id: str | None = Field(
        default=None, description="Compatibility alias for input_ref"
    )
    output_ref: str | None = Field(
        default=None, description="Identifier of the resulting event produced by this step"
    )
    output_event_id: str | None = Field(
        default=None, description="Compatibility alias for output_ref"
    )
    provenance: str = Field(
        default="system", description="Provenance, rule reference, or catalog origin"
    )
    duration_ms: float | None = Field(
        default=None, description="Execution duration of this step in milliseconds"
    )
    details: dict[str, Any] = Field(
        default_factory=dict, description="Metadata or parameters associated with the step"
    )

    @model_validator(mode="before")
    @classmethod
    def _sync_aliases(cls, data: Any) -> Any:
        if isinstance(data, dict):
            # Sync step_name and stage
            if "stage" not in data and "step_name" in data:
                data["stage"] = data["step_name"].upper()
            if not data.get("step_name") and data.get("stage"):
                data["step_name"] = data["stage"].lower()

            # Sync version
            if "version" in data and "component_version" not in data:
                data["component_version"] = data["version"]
            elif "component_version" in data and "version" not in data:
                data["version"] = data["component_version"]

            # Sync input_ref
            if "input_ref" in data and "input_event_id" not in data:
                data["input_event_id"] = data["input_ref"]
            elif "input_event_id" in data and "input_ref" not in data:
                data["input_ref"] = data["input_event_id"]

            # Sync output_ref
            if "output_ref" in data and "output_event_id" not in data:
                data["output_event_id"] = data["output_ref"]
            elif "output_event_id" in data and "output_ref" not in data:
                data["output_ref"] = data["output_event_id"]

        return data


class LineageRecord(BaseModel):
    """End-to-end transformation lineage record tying raw log to normalized output."""

    raw_sha256: str = Field(..., description="Cryptographic SHA-256 hash of the original raw log")
    raw_event_id: str | None = Field(
        default=None, description="Identifier of the original raw log event"
    )
    event_id: str | None = Field(
        default=None, description="Identifier of the resulting normalized event"
    )
    steps: list[TransformationStep] = Field(
        default_factory=list, description="Ordered list of transformation steps"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Record creation timestamp in UTC",
    )

    def verify_integrity(self, raw_payload: str | bytes) -> bool:
        """Verify that a given raw log payload matches the cryptographic hash recorded in lineage.

        RAW EVENT MUST NEVER BE MODIFIED.
        """
        if isinstance(raw_payload, str):
            raw_payload = raw_payload.encode("utf-8")
        computed_hash = hashlib.sha256(raw_payload).hexdigest()
        return computed_hash == self.raw_sha256

    def add_step(
        self,
        step_name: str,
        component: str,
        details: dict[str, Any] | None = None,
        component_version: str | None = None,
        status: Literal["success", "partial", "failed", "skipped"] = "success",
        input_event_id: str | None = None,
        output_event_id: str | None = None,
        provenance: str = "system",
        duration_ms: float | None = None,
        stage: str | None = None,
    ) -> TransformationStep:
        """Append a new transformation step to the lineage trail."""
        step = TransformationStep(
            stage=stage or step_name.upper(),
            step_name=step_name,
            component=component,
            version=component_version,
            component_version=component_version,
            timestamp=datetime.now(timezone.utc),
            status=status,
            input_ref=input_event_id,
            input_event_id=input_event_id,
            output_ref=output_event_id,
            output_event_id=output_event_id,
            provenance=provenance,
            duration_ms=duration_ms,
            details=details or {},
        )
        self.steps.append(step)
        return step
