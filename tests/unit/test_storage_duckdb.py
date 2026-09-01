"""Unit tests for DuckDBStorage adapter covering all domain models and integrity constraints."""

from datetime import datetime, timezone, timedelta
import pytest

from ulpf.core.exceptions import DuckDBStorageError
from ulpf.core.models.source import Source
from ulpf.core.models.event import (
    RawEvent,
    ParsedEvent,
    SemanticEvent,
    NormalizedEvent,
    compute_sha256,
)
from ulpf.core.models.mapping import Mapping, MappingRule
from ulpf.core.models.lineage import TransformationStep, LineageRecord
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def storage() -> DuckDBStorage:
    """Provide an initialized in-memory DuckDB storage instance."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()
    yield db
    db.close()


# ============================================================================
# 1. Database Initialization & Health Check
# ============================================================================

def test_database_initialization_and_health_check(storage: DuckDBStorage) -> None:
    """Test table creation and health check reporting."""
    health = storage.health_check()
    assert health["status"] == "healthy"
    assert health["engine"] == "duckdb"
    assert health["is_in_memory"] is True
    assert health["tables"]["sources"] == 0
    assert health["tables"]["raw_events"] == 0
    assert health["tables"]["parsed_events"] == 0
    assert health["tables"]["semantic_events"] == 0
    assert health["tables"]["normalized_events"] == 0
    assert health["tables"]["mappings"] == 0
    assert health["tables"]["transformation_steps"] == 0


# ============================================================================
# 2. Source Storage Tests
# ============================================================================

def test_source_store_and_retrieve(storage: DuckDBStorage) -> None:
    """Test storing, retrieving by ID, and listing sources."""
    src1 = Source(
        source_id="src-01",
        name="Firewall Syslog",
        source_type="syslog",
        location="udp://0.0.0.0:514",
        is_active=True,
    )
    src2 = Source(
        source_id="src-02",
        name="Legacy Auth File",
        source_type="file",
        location="/var/log/auth.log",
        is_active=False,
    )

    storage.store_source(src1)
    storage.store_source(src2)

    retrieved = storage.get_source("src-01")
    assert retrieved is not None
    assert retrieved.name == "Firewall Syslog"
    assert retrieved.source_type == "syslog"
    assert retrieved.is_active is True

    # List all vs active only
    all_sources = storage.list_sources(active_only=False)
    assert len(all_sources) == 2

    active_sources = storage.list_sources(active_only=True)
    assert len(active_sources) == 1
    assert active_sources[0].source_id == "src-01"


# ============================================================================
# 3. RawEvent Storage Tests (Immutability, SHA-256, Integrity, Filters)
# ============================================================================

def test_raw_event_store_and_retrieve_by_id_and_hash(storage: DuckDBStorage) -> None:
    """Test storing RawEvent, retrieving by event_id, and retrieving by hash."""
    payload = "Sep 1 12:00:00 server sshd[100]: Failed password for invalid user admin from 10.0.0.1"
    event = RawEvent(
        source_id="src-01",
        raw_payload=payload,
        metadata={"facility": "auth"},
    )

    event_id = storage.store_raw_event(event)
    assert event_id == event.event_id

    # Retrieve by ID
    by_id = storage.get_raw_event(event.event_id)
    assert by_id is not None
    assert by_id.event_id == event.event_id
    assert by_id.raw_payload == payload
    assert by_id.payload_hash == event.payload_hash
    assert by_id.metadata.get("facility") == "auth"
    assert by_id.verify_integrity() is True

    # Retrieve by SHA-256 hash
    by_hash = storage.get_raw_event_by_hash(event.payload_hash)
    assert by_hash is not None
    assert by_hash.event_id == event.event_id


def test_raw_event_hash_verification_mismatch_fails(storage: DuckDBStorage) -> None:
    """Test that storing a RawEvent with forged/mismatched hash raises DuckDBStorageError."""
    event = RawEvent(
        raw_payload="Authentic message",
        payload_hash="0000000000000000000000000000000000000000000000000000000000000000",
    )
    with pytest.raises(DuckDBStorageError) as exc_info:
        storage.store_raw_event(event)

    assert "Hash mismatch detected" in str(exc_info.value)


def test_raw_event_immutability_update_restriction(storage: DuckDBStorage) -> None:
    """Test that attempting to update an existing RawEvent is strictly rejected."""
    event1 = RawEvent(
        event_id="evt-fixed-id",
        source_id="src-01",
        raw_payload="First original message",
    )
    storage.store_raw_event(event1)

    # Idempotent re-insert of identical event succeeds
    storage.store_raw_event(event1)

    # Attempting to insert a modified event with same ID must fail
    mutated_event = RawEvent(
        event_id="evt-fixed-id",
        source_id="src-01",
        raw_payload="Tampered message with different payload",
    )
    with pytest.raises(DuckDBStorageError) as exc_info:
        storage.store_raw_event(mutated_event)

    assert "Cannot update immutable RawEvent" in str(exc_info.value)


def test_raw_event_source_and_timestamp_filtering(storage: DuckDBStorage) -> None:
    """Test filtering raw events by source_id and timestamp range."""
    base_time = datetime(2026, 9, 1, 10, 0, 0, tzinfo=timezone.utc)

    events = [
        RawEvent(
            source_id="src-A",
            raw_payload="Message A1",
            received_at=base_time + timedelta(minutes=10),
        ),
        RawEvent(
            source_id="src-A",
            raw_payload="Message A2",
            received_at=base_time + timedelta(minutes=20),
        ),
        RawEvent(
            source_id="src-B",
            raw_payload="Message B1",
            received_at=base_time + timedelta(minutes=30),
        ),
    ]

    for ev in events:
        storage.store_raw_event(ev)

    # Filter by source_id
    src_a_events = storage.list_raw_events(source_id="src-A")
    assert len(src_a_events) == 2
    assert all(e.source_id == "src-A" for e in src_a_events)

    # Filter by timestamp range
    time_filtered = storage.list_raw_events(
        start_time=base_time + timedelta(minutes=15),
        end_time=base_time + timedelta(minutes=35),
    )
    assert len(time_filtered) == 2
    assert [e.raw_payload for e in time_filtered] == ["Message A2", "Message B1"]

    # Pagination test
    paged = storage.list_raw_events(limit=1, offset=1)
    assert len(paged) == 1
    assert paged[0].raw_payload == "Message A2"


def test_raw_events_batch_insertion(storage: DuckDBStorage) -> None:
    """Test atomic batch insertion of raw events."""
    events = [
        RawEvent(source_id="src-1", raw_payload=f"Batch payload {i}")
        for i in range(10)
    ]

    stored_ids = storage.store_raw_events_batch(events)
    assert len(stored_ids) == 10

    health = storage.health_check()
    assert health["tables"]["raw_events"] == 10


def test_raw_events_batch_rollback_on_hash_mismatch(storage: DuckDBStorage) -> None:
    """Test that a batch with an invalid event rolls back entirely."""
    events = [
        RawEvent(source_id="src-1", raw_payload="Good 1"),
        RawEvent(
            source_id="src-1",
            raw_payload="Bad 2",
            payload_hash="invalid_forged_hash",
        ),
        RawEvent(source_id="src-1", raw_payload="Good 3"),
    ]

    with pytest.raises(DuckDBStorageError):
        storage.store_raw_events_batch(events)

    # Table must remain empty due to rollback
    health = storage.health_check()
    assert health["tables"]["raw_events"] == 0


# ============================================================================
# 4. ParsedEvent Storage Tests
# ============================================================================

def test_parsed_event_store_retrieve_and_batch(storage: DuckDBStorage) -> None:
    """Test storing, batch inserting, and retrieving parsed events."""
    raw = RawEvent(raw_payload="User admin auth success")
    storage.store_raw_event(raw)

    parsed = ParsedEvent(
        raw_event_id=raw.event_id,
        payload_hash=raw.payload_hash,
        parser_name="auth_parser",
        parser_version="1.0.0",
        extracted_fields={"user": "admin", "status": "success"},
    )

    storage.store_parsed_event(parsed)

    retrieved = storage.get_parsed_event(parsed.parsed_id)
    assert retrieved is not None
    assert retrieved.raw_event_id == raw.event_id
    assert retrieved.extracted_fields["user"] == "admin"

    # Retrieve by raw_event_id
    by_raw = storage.get_parsed_events_by_raw_id(raw.event_id)
    assert len(by_raw) == 1
    assert by_raw[0].parsed_id == parsed.parsed_id

    # Batch test
    batch_parsed = [
        ParsedEvent(
            raw_event_id=raw.event_id,
            payload_hash=raw.payload_hash,
            parser_name="batch_parser",
            extracted_fields={"index": i},
        )
        for i in range(5)
    ]
    storage.store_parsed_events_batch(batch_parsed)

    listed = storage.list_parsed_events(parser_name="batch_parser")
    assert len(listed) == 5


# ============================================================================
# 5. SemanticEvent Storage Tests
# ============================================================================

def test_semantic_event_store_retrieve_and_filters(storage: DuckDBStorage) -> None:
    """Test storing, querying, and filtering canonical semantic events."""
    raw = RawEvent(raw_payload="Connection allowed from 1.2.3.4")
    storage.store_raw_event(raw)

    sem1 = SemanticEvent(
        raw_event_id=raw.event_id,
        payload_hash=raw.payload_hash,
        category="network",
        action="allow",
        outcome="success",
        source_entity={"ip": "1.2.3.4"},
        attributes={"protocol": "tcp"},
    )
    sem2 = SemanticEvent(
        raw_event_id=raw.event_id,
        payload_hash=raw.payload_hash,
        category="authentication",
        action="logon",
        outcome="failure",
        actor={"user": "root"},
    )

    storage.store_semantic_event(sem1)
    storage.store_semantic_event(sem2)

    retrieved = storage.get_semantic_event(sem1.semantic_id)
    assert retrieved is not None
    assert retrieved.category == "network"
    assert retrieved.source_entity["ip"] == "1.2.3.4"

    # Filter by category
    net_events = storage.list_semantic_events(category="network")
    assert len(net_events) == 1
    assert net_events[0].semantic_id == sem1.semantic_id

    # Filter by action
    logon_events = storage.list_semantic_events(action="logon")
    assert len(logon_events) == 1
    assert logon_events[0].semantic_id == sem2.semantic_id

    # Retrieve by raw_event_id
    by_raw = storage.get_semantic_events_by_raw_id(raw.event_id)
    assert len(by_raw) == 2


# ============================================================================
# 6. NormalizedEvent Storage Tests
# ============================================================================

def test_normalized_event_store_retrieve_and_filters(storage: DuckDBStorage) -> None:
    """Test storing and filtering normalized schema events with lineage."""
    raw = RawEvent(raw_payload="Audit log entry")
    storage.store_raw_event(raw)

    lineage = LineageRecord(raw_sha256=raw.payload_hash)
    lineage.add_step("ingest", "file_adapter")
    lineage.add_step("normalize", "ocsf_mapper")

    norm1 = NormalizedEvent(
        raw_event_id=raw.event_id,
        semantic_id="sem-1",
        payload_hash=raw.payload_hash,
        target_schema="ocsf",
        schema_version="1.1.0",
        class_uid=3002,
        class_name="Authentication",
        normalized_data={"activity_id": 1, "status": "Success"},
        lineage=lineage,
    )
    norm2 = NormalizedEvent(
        raw_event_id=raw.event_id,
        semantic_id="sem-2",
        payload_hash=raw.payload_hash,
        target_schema="ocsf",
        schema_version="1.1.0",
        class_uid=4001,
        class_name="Network Activity",
        normalized_data={"activity_id": 2},
    )

    storage.store_normalized_event(norm1)
    storage.store_normalized_event(norm2)

    retrieved = storage.get_normalized_event(norm1.normalized_id)
    assert retrieved is not None
    assert retrieved.class_uid == 3002
    assert retrieved.normalized_data["activity_id"] == 1
    assert retrieved.lineage is not None
    assert len(retrieved.lineage.steps) == 2

    # Filter by class_uid
    auth_norms = storage.list_normalized_events(class_uid=3002)
    assert len(auth_norms) == 1
    assert auth_norms[0].normalized_id == norm1.normalized_id

    # Retrieve by raw_event_id
    by_raw = storage.get_normalized_events_by_raw_id(raw.event_id)
    assert len(by_raw) == 2


# ============================================================================
# 7. Mapping Storage Tests
# ============================================================================

def test_mapping_store_and_lookup(storage: DuckDBStorage) -> None:
    """Test storing schema mapping and finding by source format."""
    rule = MappingRule(source_field="user", target_field="actor.user.name", is_required=True)
    mapping = Mapping(
        mapping_id="map-syslog-auth",
        name="Syslog Auth to OCSF",
        source_format="syslog_auth",
        target_schema="ocsf",
        target_schema_version="1.1.0",
        target_class_uid=3002,
        rules=[rule],
        confidence_score=0.95,
    )

    storage.store_mapping(mapping)

    retrieved = storage.get_mapping("map-syslog-auth")
    assert retrieved is not None
    assert retrieved.name == "Syslog Auth to OCSF"
    assert len(retrieved.rules) == 1
    assert retrieved.rules[0].target_field == "actor.user.name"

    # Lookup by source format
    by_format = storage.get_mapping_by_format("syslog_auth", target_schema="ocsf")
    assert by_format is not None
    assert by_format.mapping_id == "map-syslog-auth"


# ============================================================================
# 8. TransformationStep Storage Tests
# ============================================================================

def test_transformation_step_store_and_lookup_by_event(storage: DuckDBStorage) -> None:
    """Test storing and retrieving transformation steps by input/output event IDs."""
    step1 = TransformationStep(
        step_id="step-1",
        step_name="parse",
        component="syslog_parser",
        input_event_id="raw-100",
        output_event_id="parsed-100",
        duration_ms=1.5,
    )
    step2 = TransformationStep(
        step_id="step-2",
        step_name="map",
        component="ocsf_mapper",
        input_event_id="parsed-100",
        output_event_id="norm-100",
        duration_ms=3.2,
    )

    storage.store_transformation_step(step1)
    storage.store_transformation_step(step2)

    # Retrieve steps linked to parsed-100 (output of step1, input of step2)
    steps_for_parsed = storage.get_transformation_steps_for_event("parsed-100")
    assert len(steps_for_parsed) == 2

    steps_for_raw = storage.get_transformation_steps_for_event("raw-100")
    assert len(steps_for_raw) == 1
    assert steps_for_raw[0].step_id == "step-1"


# ============================================================================
# 9. Missing Records Handling
# ============================================================================

def test_missing_records_return_none(storage: DuckDBStorage) -> None:
    """Verify that querying nonexistent IDs returns None gracefully."""
    assert storage.get_source("nonexistent") is None
    assert storage.get_raw_event("nonexistent") is None
    assert storage.get_raw_event_by_hash("nonexistent") is None
    assert storage.get_parsed_event("nonexistent") is None
    assert storage.get_semantic_event("nonexistent") is None
    assert storage.get_normalized_event("nonexistent") is None
    assert storage.get_mapping("nonexistent") is None
    assert storage.get_mapping_by_format("unknown_format") is None
    assert storage.get_transformation_steps_for_event("nonexistent") == []
