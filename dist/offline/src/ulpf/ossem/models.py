"""Domain models for OSSEM security events metadata and knowledge representation."""

from typing import Any
from pydantic import BaseModel, Field


class OssemFieldMetadata(BaseModel):
    """Metadata definition for a standard OSSEM CDM field."""

    name: str = Field(..., description="Canonical OSSEM field name (e.g. 'src_ip', 'user_name')")
    description: str = Field(..., description="Detailed semantic meaning of the field")
    data_type: str = Field(default="string", description="Field data type (ip, integer, string, timestamp)")
    semantic_concept: str | None = Field(
        default=None, description="Mapped canonical ULPF semantic concept"
    )
    aliases: list[str] = Field(
        default_factory=list, description="Known vendor synonyms and field variations"
    )


class OssemEventField(BaseModel):
    """Metadata for a field within a specific DDM event structure."""

    ossem_field: str = Field(..., description="Standard OSSEM CDM field name")
    meaning: str = Field(..., description="Contextual description of this field in this event")
    concept: str | None = Field(
        default=None, description="Direct mapping to canonical ULPF concept"
    )


class OssemEventMetadata(BaseModel):
    """Definition and schema for a security event type in OSSEM DDM."""

    event_id: str | int = Field(..., description="Event identifier (e.g. 4624, 1, 'SYSCALL')")
    event_name: str = Field(..., description="Human-readable event name")
    event_family: str = Field(..., description="Security event family (e.g. 'logon', 'process_creation')")
    category: str = Field(..., description="Event category (authentication, process, network, file)")
    description: str = Field(..., description="Summary of event meaning and security context")
    source_name: str = Field(default="", description="Originating data source identifier")
    fields: dict[str, OssemEventField] = Field(
        default_factory=dict, description="Field definitions keyed by source vendor field name"
    )


class OssemEnrichmentSuggestion(BaseModel):
    """Semantic mapping suggestion produced by OSSEM lookup."""

    source_field: str = Field(..., description="Raw or parsed vendor field name")
    target_concept: str = Field(..., description="Recommended canonical ULPF semantic concept")
    ossem_field: str = Field(..., description="Standard OSSEM CDM field name")
    meaning: str = Field(..., description="Field explanation from OSSEM dictionary")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0, description="Suggestion confidence")
    provenance: str = Field(..., description="Traceable OSSEM source catalogue reference")
