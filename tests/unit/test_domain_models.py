"""Unit tests for ULPF core event and domain models."""

import json
from datetime import datetime, timezone
import pytest
from pydantic import ValidationError

from ulpf.core.models.source import Source
from ulpf.core.models.event import (
    RawEvent,
    ParsedEvent,
    SemanticEvent,
    NormalizedEvent,
    compute_sha256,
)
from ulpf.core.models.lineage import (
    TransformationStep,
    LineageRecord,
)
from ulpf.core.models.mapping import (
    Mapping,
    MappingRule,
)
from ulpf.core.models.result import (
    ValidationResult,
    StageResult,
    ProcessingResult,
    ProcessingStatus,
)


# ============================================================================
# 1. Source Model Tests
# ============================================================================

def test_source_creation_and_serialization() -> None:
    """Test Source model initialization and JSON round-trip."""
    src = Source(
        name="Production Auth Server",
        source_type="syslog",
        location="/var/log/auth.log",
        environment="production",
        hostname="auth-srv-01",
        metadata={"datacenter": "us-east-1", "facility": 4},
    )
    assert src.source_id is not None
    assert src.name == "Production Auth Server"
    assert src.source_type == "syslog"
    assert src.is_active is True
    assert src.metadata["datacenter"] == "us-east-1"

    # JSON Round-trip
    json_str = src.model_dump_json()
    reconstructed = Source.model_validate_json(json_str)
    assert reconstructed.source_id == src.source_id
    assert reconstructed.name == src.name
    assert reconstructed.location == src.location


# ============================================================================
# 2. RawEvent Model Tests (Immutability & SHA-256 Integrity)
# ============================================================================

def test_raw_event_automatic_sha256_and_integrity() -> None:
    """Test RawEvent computes SHA-256 and verifies integrity."""
    raw_text = "Sep  1 12:00:00 srv sshd[567]: Accepted password for root from 10.0.0.5 port 22 ssh2"
    expected_hash = compute_sha256(raw_text)

    event = RawEvent(
        source_id="src-sshd-01",
        raw_payload=raw_text,
        metadata={"protocol": "ssh"},
    )
    assert event.event_id is not None
    assert event.raw_payload == raw_text
    assert event.payload_hash == expected_hash
    assert event.verify_integrity() is True


def test_raw_event_immutability() -> None:
    """Test that RawEvent is frozen and immutable."""
    event = RawEvent(
        raw_payload="original log payload",
        source_id="src-1",
    )
    with pytest.raises(ValidationError):
        event.raw_payload = "tampered payload"  # type: ignore

    with pytest.raises(ValidationError):
        event.payload_hash = "forged_hash"  # type: ignore


def test_raw_event_integrity_failure_on_forged_hash() -> None:
    """Test that integrity verification fails when hash does not match payload."""
    event = RawEvent(
        raw_payload="genuine payload",
        payload_hash="0000000000000000000000000000000000000000000000000000000000000000",
    )
    assert event.verify_integrity() is False


def test_raw_event_json_roundtrip() -> None:
    """Test RawEvent JSON serialization and deserialization."""
    event = RawEvent(
        raw_payload="test payload for serialization",
        source_id="src-test",
        metadata={"tag": "security"},
    )
    json_data = event.model_dump_json()
    loaded = RawEvent.model_validate_json(json_data)
    assert loaded.event_id == event.event_id
    assert loaded.raw_payload == event.raw_payload
    assert loaded.payload_hash == event.payload_hash
    assert loaded.verify_integrity() is True


# ============================================================================
# 3. ParsedEvent Model Tests
# ============================================================================

def test_parsed_event_references_raw_event() -> None:
    """Test ParsedEvent referencing RawEvent and holding extracted fields."""
    raw = RawEvent(raw_payload="User admin logged in from 192.168.1.100")

    parsed = ParsedEvent(
        raw_event_id=raw.event_id,
        payload_hash=raw.payload_hash,
        parser_name="regex_auth_parser",
        parser_version="1.2.0",
        extracted_fields={
            "user": "admin",
            "src_ip": "192.168.1.100",
            "action": "login",
        },
        unextracted_data=None,
        metadata={"matched_pattern": "^User (?P<user>\\w+) logged in"},
    )
    assert parsed.parsed_id is not None
    assert parsed.raw_event_id == raw.event_id
    assert parsed.payload_hash == raw.payload_hash
    assert parsed.extracted_fields["user"] == "admin"
    assert parsed.parser_name == "regex_auth_parser"

    # JSON round-trip
    reconstructed = ParsedEvent.model_validate_json(parsed.model_dump_json())
    assert reconstructed.parsed_id == parsed.parsed_id
    assert reconstructed.extracted_fields == parsed.extracted_fields


# ============================================================================
# 4. SemanticEvent Model Tests (Vendor-Neutral Domain Representation)
# ============================================================================

def test_semantic_event_vendor_neutral_representation() -> None:
    """Test SemanticEvent contains vendor-neutral security concepts."""
    raw = RawEvent(raw_payload="Firewall blocked traffic from 203.0.113.195 to 10.0.0.1:443")

    semantic = SemanticEvent(
        raw_event_id=raw.event_id,
        payload_hash=raw.payload_hash,
        timestamp=datetime.now(timezone.utc),
        category="network",
        action="deny",
        outcome="failure",
        severity="medium",
        actor={"process": "packet_filter"},
        target={"ip": "10.0.0.1", "port": 443, "protocol": "tcp"},
        source_entity={"ip": "203.0.113.195", "country": "US"},
        attributes={"rule_id": "FW-104", "packets_dropped": 1},
    )
    assert semantic.semantic_id is not None
    assert semantic.category == "network"
    assert semantic.action == "deny"
    assert semantic.target["port"] == 443
    assert semantic.source_entity["ip"] == "203.0.113.195"

    # JSON round-trip
    reconstructed = SemanticEvent.model_validate_json(semantic.model_dump_json())
    assert reconstructed.semantic_id == semantic.semantic_id
    assert reconstructed.category == "network"
    assert reconstructed.attributes["rule_id"] == "FW-104"


# ============================================================================
# 5. NormalizedEvent Model Tests
# ============================================================================

def test_normalized_event_structure_and_lineage() -> None:
    """Test NormalizedEvent holds target schema data and transformation lineage."""
    step1 = TransformationStep(
        step_name="ingest",
        component="file_input_adapter",
        details={"path": "/var/log/syslog"},
    )
    step2 = TransformationStep(
        step_name="map",
        component="ocsf_mapper",
        details={"target_class": "Authentication"},
    )

    lineage = LineageRecord(
        raw_sha256="aabbcc112233",
        steps=[step1, step2],
    )

    norm = NormalizedEvent(
        raw_event_id="raw-001",
        semantic_id="sem-001",
        payload_hash="aabbcc112233",
        target_schema="ocsf",
        schema_version="1.1.0",
        class_uid=3002,
        class_name="Authentication",
        category_uid=3,
        normalized_data={
            "activity_id": 1,
            "category_uid": 3,
            "class_uid": 3002,
            "actor": {"user": {"name": "alice"}},
            "status_id": 1,
        },
        unmapped_data={"legacy_code": 99},
        lineage=lineage,
    )
    assert norm.normalized_id is not None
    assert norm.target_schema == "ocsf"
    assert norm.class_uid == 3002
    assert norm.normalized_data["actor"]["user"]["name"] == "alice"
    assert norm.lineage is not None
    assert len(norm.lineage.steps) == 2

    # JSON round-trip
    reconstructed = NormalizedEvent.model_validate_json(norm.model_dump_json())
    assert reconstructed.normalized_id == norm.normalized_id
    assert reconstructed.normalized_data == norm.normalized_data
    assert len(reconstructed.lineage.steps) == 2


# ============================================================================
# 6. TransformationStep Model Tests
# ============================================================================

def test_transformation_step_lifecycle() -> None:
    """Test TransformationStep initialization and duration tracking."""
    step = TransformationStep(
        step_name="parse",
        component="syslog_parser",
        component_version="2.0.1",
        status="success",
        input_event_id="raw-1",
        output_event_id="parsed-1",
        duration_ms=2.45,
        details={"extracted_field_count": 8},
    )
    assert step.step_id is not None
    assert step.status == "success"
    assert step.duration_ms == 2.45
    assert step.details["extracted_field_count"] == 8

    # JSON round-trip
    reconstructed = TransformationStep.model_validate_json(step.model_dump_json())
    assert reconstructed.step_id == step.step_id
    assert reconstructed.component_version == "2.0.1"


# ============================================================================
# 7. Mapping Model Tests
# ============================================================================

def test_mapping_and_rules() -> None:
    """Test Mapping specification and MappingRule validation."""
    rule1 = MappingRule(
        source_field="src_user",
        target_field="actor.user.name",
        transformation="lowercase",
        is_required=True,
    )
    rule2 = MappingRule(
        source_field="client_ip",
        target_field="src_endpoint.ip",
        default_value="0.0.0.0",
    )

    mapping = Mapping(
        name="Syslog Auth to OCSF Authentication",
        source_format="syslog_auth",
        target_schema="ocsf",
        target_schema_version="1.1.0",
        target_class_uid=3002,
        target_class_name="Authentication",
        rules=[rule1, rule2],
        confidence_score=0.98,
        version="1.0.0",
    )
    assert mapping.mapping_id is not None
    assert len(mapping.rules) == 2
    assert mapping.rules[0].is_required is True
    assert mapping.confidence_score == 0.98

    # JSON round-trip
    reconstructed = Mapping.model_validate_json(mapping.model_dump_json())
    assert reconstructed.mapping_id == mapping.mapping_id
    assert len(reconstructed.rules) == 2
    assert reconstructed.rules[0].transformation == "lowercase"


# ============================================================================
# 8. ValidationResult Model Tests
# ============================================================================

def test_validation_result() -> None:
    """Test ValidationResult schema conformance representation."""
    val = ValidationResult(
        is_valid=False,
        target_schema="ocsf",
        schema_version="1.1.0",
        errors=["Missing required field: class_uid", "Invalid IP address in src_endpoint.ip"],
        warnings=["Field 'deprecated_flag' is deprecated"],
        validated_fields=["activity_id", "actor.user.name"],
        missing_required_fields=["class_uid"],
    )
    assert val.is_valid is False
    assert len(val.errors) == 2
    assert len(val.warnings) == 1
    assert "class_uid" in val.missing_required_fields

    # JSON round-trip
    reconstructed = ValidationResult.model_validate_json(val.model_dump_json())
    assert reconstructed.is_valid is False
    assert reconstructed.errors == val.errors


# ============================================================================
# 9. ProcessingResult Model Tests
# ============================================================================

def test_processing_result_lifecycle_and_event_ids() -> None:
    """Test ProcessingResult tracks status, event IDs, stages, and warnings/errors."""
    raw_id = "raw-uuid-1"
    parsed_id = "parsed-uuid-2"
    semantic_id = "semantic-uuid-3"
    norm_id = "norm-uuid-4"
    p_hash = "112233445566"

    result = ProcessingResult(
        status="success",
        raw_event_id=raw_id,
        parsed_event_id=parsed_id,
        semantic_event_id=semantic_id,
        normalized_event_id=norm_id,
        payload_hash=p_hash,
        processing_time_ms=12.5,
    )

    # Check event IDs property
    ids = result.event_ids
    assert ids["raw_event_id"] == raw_id
    assert ids["parsed_event_id"] == parsed_id
    assert ids["semantic_event_id"] == semantic_id
    assert ids["normalized_event_id"] == norm_id

    # Add stage result
    stage_detect = StageResult(
        stage_name="detect",
        status="success",
        duration_ms=1.2,
        output_summary={"format": "syslog", "confidence": 0.99},
    )
    result.add_stage_result("detect", stage_detect)
    assert "detect" in result.stage_results
    assert result.status == "success"

    # Add warning
    result.add_warning("Unmapped field: extra_info")
    assert len(result.warnings) == 1

    # Add failing stage
    stage_val = StageResult(
        stage_name="validate",
        status="failed",
        duration_ms=0.8,
        error_message="Schema validation error",
    )
    result.add_stage_result("validate", stage_val)
    assert result.status == "failed"
    assert len(result.errors) == 1
    assert "[validate] Schema validation error" in result.errors[0]

    # JSON round-trip
    reconstructed = ProcessingResult.model_validate_json(result.model_dump_json())
    assert reconstructed.result_id == result.result_id
    assert reconstructed.status == "failed"
    assert reconstructed.event_ids == ids
