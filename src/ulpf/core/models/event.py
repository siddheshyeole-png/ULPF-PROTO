"""Core event models for raw, parsed, semantic, and normalized logs in ULPF."""

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ulpf.core.models.lineage import LineageRecord, TransformationStep


def compute_sha256(content: str | bytes) -> str:
    """Compute SHA-256 hex digest for given text or binary content."""
    if isinstance(content, str):
        content = content.encode("utf-8")
    return hashlib.sha256(content).hexdigest()


class RawEvent(BaseModel):
    """Immutable representation of an ingested raw log event with cryptographic integrity."""

    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this raw log event",
    )
    source_id: str = Field(
        default="unknown_source",
        description="Identifier of the log source / ingestion point",
    )
    received_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when the log was received in UTC",
    )
    raw_payload: str = Field(
        ..., description="Exact original raw log payload (preserved losslessly)"
    )
    payload_hash: str = Field(
        default="", description="Cryptographic SHA-256 hash of the raw payload"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Ingestion context, transport headers, or source tags"
    )

    # Immutability requirement
    model_config = ConfigDict(frozen=True, extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def populate_hash_and_compat_fields(cls, data: Any) -> Any:
        """Ensure SHA-256 payload_hash is calculated and handle compatibility aliases."""
        if isinstance(data, dict):
            # Compatibility alias: raw_content -> raw_payload
            if "raw_content" in data and "raw_payload" not in data:
                data["raw_payload"] = data.pop("raw_content")
            # Compatibility alias: id -> event_id
            if "id" in data and "event_id" not in data:
                data["event_id"] = data.pop("id")
            # Compatibility alias: source_uri -> source_id
            if "source_uri" in data and "source_id" not in data:
                data["source_id"] = data.pop("source_uri") or "unknown_source"
            # Compatibility alias: ingested_at -> received_at
            if "ingested_at" in data and "received_at" not in data:
                data["received_at"] = data.pop("ingested_at")

            payload = data.get("raw_payload")
            if payload is not None and not data.get("payload_hash"):
                # Compatibility alias: sha256 -> payload_hash
                if data.get("sha256"):
                    data["payload_hash"] = data.pop("sha256")
                else:
                    data["payload_hash"] = compute_sha256(payload)
        return data

    def verify_integrity(self) -> bool:
        """Verify that the payload matches the stored SHA-256 cryptographic hash."""
        return compute_sha256(self.raw_payload) == self.payload_hash

    # Compatibility properties
    @property
    def id(self) -> str:
        """Compatibility property for event_id."""
        return self.event_id

    @property
    def raw_content(self) -> str:
        """Compatibility property for raw_payload."""
        return self.raw_payload

    @property
    def sha256(self) -> str:
        """Compatibility property for payload_hash."""
        return self.payload_hash

    @property
    def source_uri(self) -> str:
        """Compatibility property for source_id."""
        return self.source_id

    @property
    def ingested_at(self) -> datetime:
        """Compatibility property for received_at."""
        return self.received_at


# Backwards compatibility alias
RawLogRecord = RawEvent


class ParsedEvent(BaseModel):
    """Structured representation of a log after format extraction, referencing the RawEvent."""

    parsed_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this parsed event",
    )
    raw_event_id: str = Field(
        ..., description="Reference identifier of the originating RawEvent"
    )
    payload_hash: str = Field(
        ..., description="SHA-256 hash of the originating RawEvent payload for verification"
    )
    parser_name: str = Field(
        ..., description="Name of the parser that produced this structured event"
    )
    parser_version: str | None = Field(
        default=None, description="Version of the parser"
    )
    parsed_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when parsing occurred in UTC",
    )
    extracted_fields: dict[str, Any] = Field(
        default_factory=dict, description="Directly extracted key-value pairs from raw payload"
    )
    unextracted_data: str | None = Field(
        default=None, description="Any unparsed remainder of the raw log message"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Parser diagnostics, matched patterns, or rule IDs"
    )


class SemanticEvent(BaseModel):
    """Vendor-neutral canonical security event model representing core cybersecurity concepts."""

    semantic_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this canonical semantic event",
    )
    raw_event_id: str = Field(
        ..., description="Reference ID of the originating RawEvent"
    )
    parsed_id: str | None = Field(
        default=None, description="Reference ID of the intermediate ParsedEvent if applicable"
    )
    payload_hash: str = Field(
        ..., description="SHA-256 hash of the original raw log"
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Event occurrence timestamp extracted from log or ingestion time",
    )
    category: str = Field(
        ..., description="Canonical security category (e.g. 'authentication', 'network', 'system', 'process')"
    )
    action: str | None = Field(
        default=None, description="Normalized action performed (e.g. 'logon', 'logoff', 'connect', 'create')"
    )
    outcome: str | None = Field(
        default=None, description="Action outcome (e.g. 'success', 'failure', 'unknown')"
    )
    severity: str | None = Field(
        default=None, description="Normalized severity rating (e.g. 'informational', 'low', 'medium', 'high', 'critical')"
    )
    actor: dict[str, Any] = Field(
        default_factory=dict, description="Entity initiating the action (user, account, process, etc.)"
    )
    target: dict[str, Any] = Field(
        default_factory=dict, description="Target entity or resource affected (host, file, endpoint, user)"
    )
    source_entity: dict[str, Any] = Field(
        default_factory=dict, description="Originating entity or network source (IP, port, hostname)"
    )
    attributes: dict[str, Any] = Field(
        default_factory=dict, description="Additional vendor-neutral structured security attributes"
    )
    unparsed_data: str | None = Field(
        default=None, description="Remainder of log message that was not structured"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Processing diagnostics and semantic context"
    )

    @model_validator(mode="before")
    @classmethod
    def handle_compat_fields(cls, data: Any) -> Any:
        """Handle compatibility aliases from Phase 1."""
        if isinstance(data, dict):
            if "event_id" in data and "semantic_id" not in data:
                data["semantic_id"] = data.pop("event_id")
            if "raw_ref_id" in data and "raw_event_id" not in data:
                data["raw_event_id"] = data.pop("raw_ref_id")
            if "raw_sha256" in data and "payload_hash" not in data:
                data["payload_hash"] = data.pop("raw_sha256")
            if "event_type" in data and "category" not in data:
                data["category"] = data.pop("event_type")
        return data

    # Compatibility properties
    @property
    def event_id(self) -> str:
        return self.semantic_id

    @property
    def raw_ref_id(self) -> str:
        return self.raw_event_id

    @property
    def raw_sha256(self) -> str:
        return self.payload_hash

    @property
    def event_type(self) -> str:
        return self.category


class NormalizedEvent(BaseModel):
    """Normalized target-schema event container (OCSF ready, schema agnostic)."""

    normalized_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for normalized event",
    )
    raw_event_id: str = Field(
        ..., description="Reference ID of the originating RawEvent"
    )
    semantic_id: str = Field(
        default="", description="Reference ID of the originating SemanticEvent"
    )
    payload_hash: str = Field(
        ..., description="SHA-256 hash of the original raw log"
    )
    target_schema: str = Field(
        default="ocsf", description="Target schema name (e.g. 'ocsf')"
    )
    schema_version: str = Field(
        default="1.1.0", description="Target schema specification version"
    )
    class_uid: int | None = Field(
        default=None, description="Schema class unique identifier (e.g. OCSF class_uid)"
    )
    class_name: str | None = Field(
        default=None, description="Schema class name (e.g. 'Authentication', 'Process Activity')"
    )
    category_uid: int | None = Field(
        default=None, description="Schema category unique identifier (e.g. OCSF category_uid)"
    )
    normalized_data: dict[str, Any] = Field(
        default_factory=dict, description="Fully structured target schema event payload"
    )
    unmapped_data: dict[str, Any] = Field(
        default_factory=dict, description="Fields from semantic event that could not be mapped"
    )
    mapping_rules_applied: list[Any] = Field(
        default_factory=list, description="List of mapping rules applied during normalization"
    )
    mapping_confidence: float = Field(
        default=1.0, description="Overall mapping confidence score (0.0 - 1.0)"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Processing and classification metadata"
    )
    lineage: LineageRecord | None = Field(
        default=None, description="End-to-end transformation lineage audit record"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Normalization completion timestamp in UTC",
    )

    @model_validator(mode="before")
    @classmethod
    def handle_compat_fields(cls, data: Any) -> Any:
        """Handle compatibility aliases from Phase 1."""
        if isinstance(data, dict):
            if "event_id" in data and "normalized_id" not in data:
                data["normalized_id"] = data.pop("event_id")
            if "raw_ref_id" in data and "raw_event_id" not in data:
                data["raw_event_id"] = data.pop("raw_ref_id")
            if "raw_sha256" in data and "payload_hash" not in data:
                data["payload_hash"] = data.pop("raw_sha256")
            if "schema_name" in data and "target_schema" not in data:
                data["target_schema"] = data.pop("schema_name")
            if "data" in data and "normalized_data" not in data:
                data["normalized_data"] = data.pop("data")
            if "ocsf_class_uid" in data and "class_uid" not in data:
                data["class_uid"] = data.pop("ocsf_class_uid")
            if "ocsf_category_uid" in data and "category_uid" not in data:
                data["category_uid"] = data.pop("ocsf_category_uid")
            if "ocsf_schema_version" in data and "schema_version" not in data:
                data["schema_version"] = data.pop("ocsf_schema_version")
            if "ocsf_event" in data and "normalized_data" not in data:
                data["normalized_data"] = data.pop("ocsf_event")
        return data

    # Compatibility properties
    @property
    def event_id(self) -> str:
        return self.normalized_id

    @property
    def raw_ref_id(self) -> str:
        return self.raw_event_id

    @property
    def raw_sha256(self) -> str:
        return self.payload_hash

    @property
    def schema_name(self) -> str:
        return self.target_schema

    @property
    def data(self) -> dict[str, Any]:
        return self.normalized_data

    @property
    def ocsf_class_uid(self) -> int | None:
        return self.class_uid

    @property
    def ocsf_category_uid(self) -> int | None:
        return self.category_uid

    @property
    def ocsf_schema_version(self) -> str:
        return self.schema_version

    @property
    def ocsf_event(self) -> dict[str, Any]:
        return self.normalized_data
