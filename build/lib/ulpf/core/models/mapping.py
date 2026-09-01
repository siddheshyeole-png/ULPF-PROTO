"""Mapping domain models for schema translation specifications."""

import uuid
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class MappingRule(BaseModel):
    """Declarative field-level mapping rule."""

    source_field: str = Field(..., description="Field path or key from source/semantic event")
    target_field: str = Field(..., description="Destination field path in target schema")
    transformation: str | None = Field(
        default=None, description="Optional transformation function or expression identifier"
    )
    default_value: Any = Field(
        default=None, description="Fallback value if source field is absent"
    )
    is_required: bool = Field(
        default=False, description="Whether the mapped field is mandatory in target schema"
    )
    description: str | None = Field(
        default=None, description="Human-readable explanation of the mapping rule"
    )


class Mapping(BaseModel):
    """Specification mapping a source log format or semantic event to a target schema."""

    mapping_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this mapping definition",
    )
    name: str = Field(..., description="Descriptive name for this mapping")
    source_format: str = Field(
        ..., description="Originating log format or semantic category name"
    )
    target_schema: str = Field(
        default="ocsf", description="Target schema standard (e.g. 'ocsf')"
    )
    target_schema_version: str = Field(
        default="1.1.0", description="Target schema specification version"
    )
    target_class_uid: int | None = Field(
        default=None, description="Target schema class unique identifier (e.g. OCSF class_uid)"
    )
    target_class_name: str | None = Field(
        default=None, description="Target schema class name (e.g. 'Authentication')"
    )
    rules: list[MappingRule] = Field(
        default_factory=list, description="Ordered list of field mapping rules"
    )
    confidence_score: float = Field(
        default=1.0, ge=0.0, le=1.0, description="Confidence score of this mapping rule set (0.0 to 1.0)"
    )
    version: str = Field(
        default="1.0.0", description="Semantic version of this mapping definition"
    )
    is_active: bool = Field(
        default=True, description="Whether this mapping is currently active for execution"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional context or provenance tags"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when mapping was created in UTC",
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when mapping was last updated in UTC",
    )


class SemanticFieldMapping(BaseModel):
    """Provenance and transformation record for a single mapped semantic field."""

    source_field: str = Field(..., description="Original field key from parsed log")
    target_concept: str = Field(..., description="Canonical vocabulary concept name")
    method: str = Field(..., description="Mapping method (e.g. 'exact_alias', 'ip_normalization')")
    confidence: float = Field(
        default=1.0, ge=0.0, le=1.0, description="Mapping confidence score (0.0 to 1.0)"
    )
    original_value: Any = Field(default=None, description="Original un-normalized value")
    normalized_value: Any = Field(default=None, description="Normalized typed value")
    provenance: str = Field(
        default="heuristic_alias_vocabulary", description="Provenance origin description"
    )
