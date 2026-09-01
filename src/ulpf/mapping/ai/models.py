"""Domain models for optional AI-assisted mapping providers."""

from typing import Any
from pydantic import BaseModel, Field


class AIMappingInput(BaseModel):
    """Contextual payload provided to the AI mapping provider for semantic inference."""

    source: str = Field(..., description="Target source system identifier")
    vendor: str = Field(default="Generic", description="Source vendor name")
    raw_sample: str = Field(..., description="Original raw sample log message")
    drain3_template: str | None = Field(
        default=None, description="Drain3 mined log template if unstructured"
    )
    extracted_fields: dict[str, Any] = Field(
        default_factory=dict, description="Raw fields extracted from log sample"
    )
    source_metadata: dict[str, Any] = Field(
        default_factory=dict, description="Metadata tags, channel, or environment information"
    )
    ossem_context: dict[str, Any] = Field(
        default_factory=dict, description="OSSEM DDM event definition and CDM field definitions"
    )
    candidate_mappings: list[dict[str, Any]] = Field(
        default_factory=list, description="Deterministic and heuristic candidate mappings"
    )
    ocsf_context: dict[str, Any] = Field(
        default_factory=dict, description="Available OCSF classes, category IDs, and attribute paths"
    )


class AIMappingAlternative(BaseModel):
    """Alternative candidate concept or target when primary suggestion has lower confidence."""

    semantic_concept: str = Field(..., description="Alternative canonical concept")
    ocsf_target: str = Field(..., description="Alternative OCSF target path")
    confidence: float = Field(..., ge=0.0, le=1.0, description="Alternative confidence score")
    reasoning: str = Field(..., description="Explanation of why this alternative is viable")


class AIMappingFieldSuggestion(BaseModel):
    """Field-level semantic inference, proposed OCSF target, evidence, warnings, and alternatives."""

    source_field: str = Field(..., description="Original source field name")
    semantic_concept: str | None = Field(
        default=None, description="Inferred canonical semantic concept"
    )
    semantic_meaning: str = Field(
        default="", description="Natural language explanation of the field purpose and semantic role"
    )
    proposed_ocsf_target: str = Field(
        default="unmapped", description="Proposed destination OCSF attribute path"
    )
    confidence: float = Field(
        default=0.8, ge=0.0, le=1.0, description="Inference confidence score (0.0 to 1.0)"
    )
    evidence: list[str] = Field(
        default_factory=list,
        description="Reasoning cues, regex patterns, or value examples supporting inference",
    )
    warnings: list[str] = Field(
        default_factory=list,
        description="Potential ambiguity, data truncation, or type mismatch cautions",
    )
    alternatives: list[AIMappingAlternative] = Field(
        default_factory=list, description="Ranked alternative interpretations"
    )
    is_validated: bool = Field(
        default=False, description="Whether proposed target was verified against pinned OCSF schema"
    )
    validation_error: str | None = Field(
        default=None, description="Schema validation failure details if invalid"
    )


class AIMappingResult(BaseModel):
    """Aggregate output from an AI mapping inference execution."""

    source: str = Field(..., description="Target source identifier")
    provider_name: str = Field(..., description="Name of AI provider that produced inference")
    suggestions: list[AIMappingFieldSuggestion] = Field(
        default_factory=list, description="Field-level mapping suggestions"
    )
    overall_confidence: float = Field(
        default=0.0, ge=0.0, le=1.0, description="Average confidence score across all fields"
    )
    summary: str = Field(
        default="", description="High-level narrative summary of log source and event behavior"
    )
    raw_response: str | None = Field(
        default=None, description="Raw model response text or telemetry"
    )
