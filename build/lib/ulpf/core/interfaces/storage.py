"""Storage adapter interface for ULPF framework.

Decouples log processing pipeline from the underlying database or storage engine.
"""

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Sequence
from ulpf.core.models.source import Source
from ulpf.core.models.event import RawEvent, ParsedEvent, SemanticEvent, NormalizedEvent
from ulpf.core.models.mapping import Mapping
from ulpf.core.models.lineage import TransformationStep, LineageRecord


class StorageAdapter(ABC):
    """Abstract base class defining database storage operations for all ULPF domain models."""

    @property
    @abstractmethod
    def engine_name(self) -> str:
        """Name of the underlying storage engine (e.g. 'duckdb')."""
        pass

    @abstractmethod
    def initialize(self) -> None:
        """Initialize database schemas, tables, and indexes."""
        pass

    @abstractmethod
    def close(self) -> None:
        """Close database connections and release resources."""
        pass

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Perform a storage health check and return connection/table statistics."""
        pass

    # -------------------------------------------------------------------------
    # Source Storage
    # -------------------------------------------------------------------------

    @abstractmethod
    def store_source(self, source: Source) -> str:
        """Store or update a log source definition.

        Returns:
            The source_id.
        """
        pass

    @abstractmethod
    def get_source(self, source_id: str) -> Source | None:
        """Retrieve a log source by its ID."""
        pass

    @abstractmethod
    def list_sources(self, active_only: bool = False) -> list[Source]:
        """List registered log sources."""
        pass

    # -------------------------------------------------------------------------
    # RawEvent Storage (Lossless Preservation, SHA-256 Integrity, Immutable)
    # -------------------------------------------------------------------------

    @abstractmethod
    def store_raw_event(self, event: RawEvent) -> str:
        """Store an immutable raw log event with SHA-256 integrity verification.

        Raises:
            StorageError: If hash mismatch is detected or if an update is attempted.

        Returns:
            The event_id.
        """
        pass

    @abstractmethod
    def store_raw_events_batch(self, events: Sequence[RawEvent]) -> list[str]:
        """Atomically store a batch of raw log events.

        Returns:
            List of stored event_ids.
        """
        pass

    @abstractmethod
    def get_raw_event(self, event_id: str) -> RawEvent | None:
        """Retrieve a raw log event by its event_id."""
        pass

    @abstractmethod
    def get_raw_event_by_hash(self, payload_hash: str) -> RawEvent | None:
        """Retrieve a raw log event by its SHA-256 hash."""
        pass

    @abstractmethod
    def list_raw_events(
        self,
        source_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[RawEvent]:
        """Query raw log events with source and timestamp filtering."""
        pass

    # -------------------------------------------------------------------------
    # ParsedEvent Storage
    # -------------------------------------------------------------------------

    @abstractmethod
    def store_parsed_event(self, event: ParsedEvent) -> str:
        """Store a parsed structured event."""
        pass

    @abstractmethod
    def store_parsed_events_batch(self, events: Sequence[ParsedEvent]) -> list[str]:
        """Atomically store a batch of parsed events."""
        pass

    @abstractmethod
    def get_parsed_event(self, parsed_id: str) -> ParsedEvent | None:
        """Retrieve a parsed event by its ID."""
        pass

    @abstractmethod
    def get_parsed_events_by_raw_id(self, raw_event_id: str) -> list[ParsedEvent]:
        """Retrieve all parsed events associated with a raw event ID."""
        pass

    @abstractmethod
    def list_parsed_events(
        self,
        parser_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[ParsedEvent]:
        """Query parsed events with parser and timestamp filtering."""
        pass

    # -------------------------------------------------------------------------
    # SemanticEvent Storage
    # -------------------------------------------------------------------------

    @abstractmethod
    def store_semantic_event(self, event: SemanticEvent) -> str:
        """Store a canonical vendor-neutral semantic event."""
        pass

    @abstractmethod
    def store_semantic_events_batch(self, events: Sequence[SemanticEvent]) -> list[str]:
        """Atomically store a batch of semantic events."""
        pass

    @abstractmethod
    def get_semantic_event(self, semantic_id: str) -> SemanticEvent | None:
        """Retrieve a semantic event by its ID."""
        pass

    @abstractmethod
    def get_semantic_events_by_raw_id(self, raw_event_id: str) -> list[SemanticEvent]:
        """Retrieve all semantic events associated with a raw event ID."""
        pass

    @abstractmethod
    def list_semantic_events(
        self,
        category: str | None = None,
        action: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[SemanticEvent]:
        """Query semantic events with category, action, and timestamp filtering."""
        pass

    # -------------------------------------------------------------------------
    # NormalizedEvent Storage
    # -------------------------------------------------------------------------

    @abstractmethod
    def store_normalized_event(self, event: NormalizedEvent) -> str:
        """Store a normalized target-schema event."""
        pass

    @abstractmethod
    def store_normalized_events_batch(self, events: Sequence[NormalizedEvent]) -> list[str]:
        """Atomically store a batch of normalized events."""
        pass

    @abstractmethod
    def get_normalized_event(self, normalized_id: str) -> NormalizedEvent | None:
        """Retrieve a normalized event by its ID."""
        pass

    @abstractmethod
    def get_normalized_events_by_raw_id(self, raw_event_id: str) -> list[NormalizedEvent]:
        """Retrieve all normalized events associated with a raw event ID."""
        pass

    @abstractmethod
    def list_normalized_events(
        self,
        target_schema: str | None = None,
        class_uid: int | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[NormalizedEvent]:
        """Query normalized events with schema, class, and timestamp filtering."""
        pass

    # -------------------------------------------------------------------------
    # Mapping Storage
    # -------------------------------------------------------------------------

    @abstractmethod
    def store_mapping(self, mapping: Mapping) -> str:
        """Store or update a schema mapping definition."""
        pass

    @abstractmethod
    def get_mapping(self, mapping_id: str) -> Mapping | None:
        """Retrieve a mapping by its ID."""
        pass

    @abstractmethod
    def get_mapping_by_format(
        self, source_format: str, target_schema: str = "ocsf"
    ) -> Mapping | None:
        """Retrieve the active mapping definition for a given format and target schema."""
        pass

    @abstractmethod
    def list_mappings(self, is_active: bool | None = None) -> list[Mapping]:
        """List schema mapping definitions."""
        pass

    # -------------------------------------------------------------------------
    # TransformationStep & Lineage Storage
    # -------------------------------------------------------------------------

    @abstractmethod
    def store_transformation_step(self, step: TransformationStep) -> str:
        """Store an individual transformation step."""
        pass

    @abstractmethod
    def store_transformation_steps_batch(
        self, steps: Sequence[TransformationStep]
    ) -> list[str]:
        """Atomically store a batch of transformation steps."""
        pass

    @abstractmethod
    def get_transformation_steps_for_event(self, event_id: str) -> list[TransformationStep]:
        """Retrieve all transformation steps linked to a specific event ID (input or output)."""
        pass

    # -------------------------------------------------------------------------
    # Backwards Compatibility Aliases
    # -------------------------------------------------------------------------

    def store_raw(self, record: RawEvent) -> str:
        """Compatibility alias for store_raw_event."""
        return self.store_raw_event(record)

    def store_normalized(self, event: NormalizedEvent) -> str:
        """Compatibility alias for store_normalized_event."""
        return self.store_normalized_event(event)

    def store_lineage(self, lineage: LineageRecord) -> str:
        """Compatibility alias for storing steps in a lineage record."""
        self.store_transformation_steps_batch(lineage.steps)
        return lineage.raw_sha256

    def get_raw_by_sha256(self, sha256: str) -> RawEvent | None:
        """Compatibility alias for get_raw_event_by_hash."""
        return self.get_raw_event_by_hash(sha256)

    def get_normalized_by_id(self, event_id: str) -> NormalizedEvent | None:
        """Compatibility alias for get_normalized_event."""
        return self.get_normalized_event(event_id)
