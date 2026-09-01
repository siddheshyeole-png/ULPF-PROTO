"""Unit tests for core event and lineage models."""

import hashlib
from datetime import datetime, timezone
from ulpf.core.models.event import RawLogRecord, SemanticEvent, NormalizedEvent, compute_sha256
from ulpf.core.models.lineage import LineageRecord, TransformationStep


def test_compute_sha256() -> None:
    """Test SHA-256 computation utility."""
    sample = "test log message"
    expected = hashlib.sha256(sample.encode("utf-8")).hexdigest()
    assert compute_sha256(sample) == expected
    assert compute_sha256(sample.encode("utf-8")) == expected


def test_raw_log_record_sha256_auto_population() -> None:
    """Test RawLogRecord automatically calculates sha256."""
    record = RawLogRecord(raw_content="Authentication succeeded for user alice")
    assert record.sha256 != ""
    assert record.sha256 == compute_sha256("Authentication succeeded for user alice")
    assert record.id is not None
    assert record.ingested_at is not None


def test_semantic_event_instantiation() -> None:
    """Test SemanticEvent creation and attributes."""
    event = SemanticEvent(
        raw_ref_id="raw-123",
        raw_sha256="abc123hash",
        event_type="authentication",
        attributes={"user": "bob", "src_ip": "10.0.0.1", "action": "login"},
    )
    assert event.event_id is not None
    assert event.event_type == "authentication"
    assert event.attributes["user"] == "bob"


def test_normalized_event_and_lineage() -> None:
    """Test NormalizedEvent with attached LineageRecord."""
    lineage = LineageRecord(raw_sha256="abc123hash")
    lineage.add_step("ingest", "file_adapter", {"file": "auth.log"})
    lineage.add_step("map", "ocsf_mapper", {"class_uid": 3002})

    norm = NormalizedEvent(
        raw_ref_id="raw-123",
        raw_sha256="abc123hash",
        schema_name="ocsf",
        schema_version="1.1.0",
        class_uid=3002,
        class_name="Authentication",
        data={"activity_id": 1, "actor": {"user": {"name": "bob"}}},
        lineage=lineage,
    )
    assert norm.class_uid == 3002
    assert norm.lineage is not None
    assert len(norm.lineage.steps) == 2
    assert norm.lineage.steps[0].step_name == "ingest"
    assert norm.lineage.steps[1].step_name == "map"
