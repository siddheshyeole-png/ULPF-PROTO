"""Domain models and lifecycle states for unknown source onboarding."""

from enum import Enum
import uuid
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class OnboardingState(str, Enum):
    """Lifecycle states of the unknown source onboarding workflow."""

    DISCOVERED = "DISCOVERED"
    ANALYZING = "ANALYZING"
    REVIEW = "REVIEW"
    APPROVED = "APPROVED"
    ACTIVE = "ACTIVE"
    REJECTED = "REJECTED"
    FAILED = "FAILED"


class OnboardingCandidateField(BaseModel):
    """Field extracted from sample with suggested semantic concept and OCSF target."""

    source_field: str = Field(..., description="Field name or parameter index in source log")
    sample_value: Any = Field(default=None, description="Sample value extracted from log")
    semantic_concept: str | None = Field(default=None, description="Suggested canonical concept")
    ocsf_target: str | None = Field(default=None, description="Suggested OCSF target attribute path")
    provider: str = Field(
        default="deterministic",
        description="Originating provider (previously_approved, ossem, deterministic, public_template, drain3)",
    )
    confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Mapping confidence score")
    provenance: str = Field(default="heuristic", description="Traceable provenance rule or origin")
    is_approved: bool = Field(default=False, description="Whether this candidate field is approved")


class OnboardingSession(BaseModel):
    """Encapsulates the state, analysis findings, and mappings for an onboarding session."""

    session_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Unique session identifier"
    )
    source_name: str = Field(..., description="Target source system identifier")
    sample_log: str = Field(..., description="Original raw sample log text")
    sample_file_path: str | None = Field(default=None, description="Original file path if provided")
    state: OnboardingState = Field(
        default=OnboardingState.DISCOVERED, description="Current onboarding state"
    )
    detected_format: str | None = Field(default=None, description="Detected log format")
    format_confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Format confidence")
    selected_parser: str | None = Field(default=None, description="Identifier of selected parser")
    is_unstructured: bool = Field(default=False, description="Whether log was parsed via Drain3")
    drain3_template: str | None = Field(default=None, description="Mined Drain3 log template")
    drain3_cluster_id: int | None = Field(default=None, description="Drain3 cluster ID")
    extracted_fields: dict[str, Any] = Field(
        default_factory=dict, description="Raw fields extracted by parser"
    )
    candidate_mappings: list[OnboardingCandidateField] = Field(
        default_factory=list, description="Extracted candidate field mappings"
    )
    overall_confidence: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Overall mapping confidence"
    )
    saved_config_path: str | None = Field(
        default=None, description="Path to persisted reusable configuration"
    )
    error_message: str | None = Field(default=None, description="Error details if analysis failed")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc), description="Creation timestamp in UTC"
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc), description="Last update timestamp in UTC"
    )
