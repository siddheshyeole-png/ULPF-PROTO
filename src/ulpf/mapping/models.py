"""Domain models for field mapping registry, audit events, and suggestions."""

from enum import Enum
import uuid
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class ApprovalStatus(str, Enum):
    """Lifecycle approval state of a field mapping."""

    DRAFT = "draft"
    APPROVED = "approved"
    REJECTED = "rejected"
    DEPRECATED = "deprecated"


class MappingAuditEvent(BaseModel):
    """Immutable audit record generated whenever a mapping state changes."""

    audit_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Unique audit event identifier"
    )
    mapping_id: str = Field(..., description="Target mapping identifier")
    action: str = Field(
        ..., description="Action performed: create, approve, reject, update, version, deprecate"
    )
    actor: str = Field(default="system", description="User, administrator, or system process")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Event occurrence timestamp in UTC",
    )
    previous_state: dict[str, Any] | None = Field(
        default=None, description="Snapshot of mapping state prior to action"
    )
    new_state: dict[str, Any] = Field(
        default_factory=dict, description="Snapshot of mapping state after action"
    )
    note: str = Field(default="", description="Reason, ticket ID, or audit remarks")


class FieldMappingRecord(BaseModel):
    """Comprehensive field-level mapping record in the registry."""

    mapping_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()), description="Unique identifier for this mapping"
    )
    source: str = Field(
        default="*", description="Originating data source identifier (e.g. 'windows_security', '*')"
    )
    vendor: str = Field(
        default="Generic", description="Originating vendor name (e.g. 'Microsoft', 'Palo Alto Networks')"
    )
    source_field: str = Field(..., description="Source log field key or attribute name")
    semantic_concept: str = Field(..., description="Canonical ULPF semantic concept")
    ocsf_target: str = Field(..., description="Target OCSF attribute path (e.g. 'user.name', 'src_endpoint.ip')")
    method: str = Field(
        default="deterministic", description="Resolution method: deterministic, ossem, public_template, previously_approved, manual"
    )
    confidence: float = Field(
        default=1.0, ge=0.0, le=1.0, description="Mapping confidence score (0.0 to 1.0)"
    )
    provenance: str = Field(
        default="manual_entry", description="Originating source catalog or rule ID"
    )
    version: str = Field(default="1.0.0", description="Semantic version of this mapping")
    approval_status: ApprovalStatus = Field(
        default=ApprovalStatus.DRAFT, description="Approval status: draft, approved, rejected, deprecated"
    )
    is_active: bool = Field(default=True, description="Whether mapping is active for pipeline use")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional context or tags")
    audit_trail: list[MappingAuditEvent] = Field(
        default_factory=list, description="Chronological audit history of this mapping"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc), description="Creation timestamp in UTC"
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc), description="Last modification timestamp in UTC"
    )


class FieldMappingSuggestion(BaseModel):
    """Suggested mapping candidate produced across provider tiers."""

    source: str = Field(..., description="Source identifier")
    source_field: str = Field(..., description="Source field key")
    semantic_concept: str = Field(..., description="Recommended canonical ULPF concept")
    ocsf_target: str = Field(..., description="Recommended OCSF target attribute path")
    provider: str = Field(
        ..., description="Originating provider: previously_approved, ossem, deterministic, public_template"
    )
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Confidence score")
    provenance: str = Field(..., description="Traceable provenance reference")
    is_approved: bool = Field(default=False, description="Whether this is a previously approved mapping")
    existing_mapping_id: str | None = Field(
        default=None, description="Existing mapping ID if previously registered"
    )
