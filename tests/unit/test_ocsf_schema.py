"""Unit tests for official OCSF v1.1.0 offline schema integration, loader, registry, mapper, and validator."""

from datetime import datetime, timezone
import pytest
from ulpf.core.models.event import RawEvent, ParsedEvent, SemanticEvent, NormalizedEvent
from ulpf.core.pipeline import ULPFPipeline
from ulpf.ocsf.loader import OCSFSchemaLoader
from ulpf.ocsf.registry import OCSFClassRegistry
from ulpf.ocsf.mapper import OCSFMapper
from ulpf.ocsf.validator import OCSFValidator
from ulpf.storage.duckdb.adapter import DuckDBStorage
from tests.fixtures.sample_logs import (
    CEF_PALOALTO_THREAT,
    AWS_CLOUDTRAIL_JSON,
    WINDOWS_EVENT_4624_XML,
)


# ============================================================================
# 1. Offline Schema Loading Tests
# ============================================================================

def test_ocsf_offline_loader_loads_schema_info() -> None:
    """Test that OCSFSchemaLoader reads schema metadata from local disk offline."""
    loader = OCSFSchemaLoader()
    info = loader.load_schema_info()

    assert info["version"] == "1.1.0"
    assert "categories" in info
    assert "3" in info["categories"]  # IAM
    assert "4" in info["categories"]  # Network
    assert "1" in info["categories"]  # System

    classes = loader.list_classes()
    assert len(classes) >= 4
    uids = [c["class_uid"] for c in classes]
    assert 3002 in uids  # Authentication
    assert 4001 in uids  # Network Activity
    assert 1007 in uids  # Process Activity
    assert 1001 in uids  # File Activity


def test_ocsf_offline_loader_loads_class_schemas() -> None:
    """Test loading specific class schema files from local disk."""
    loader = OCSFSchemaLoader()

    auth_schema = loader.load_class_schema(3002)
    assert auth_schema["name"] == "authentication"
    assert auth_schema["category_uid"] == 3
    assert "required_attributes" in auth_schema
    assert "class_uid" in auth_schema["required_attributes"]
    assert "user" in auth_schema["attributes"]

    net_schema = loader.load_class_schema("network_activity")
    assert net_schema["class_uid"] == 4001
    assert net_schema["category_uid"] == 4


# ============================================================================
# 2. OCSF Class Registry Tests
# ============================================================================

def test_ocsf_class_registry_queries() -> None:
    """Test querying class definitions and required attributes in OCSFClassRegistry."""
    registry = OCSFClassRegistry()

    # Query Authentication
    auth_cls = registry.get_class(3002)
    assert auth_cls["name"] == "authentication"
    req_attrs = registry.get_required_attributes(3002)
    assert "class_uid" in req_attrs
    assert "time" in req_attrs
    assert "severity_id" in req_attrs

    # Query Process Activity
    proc_cls = registry.get_class("process_activity")
    assert proc_cls["class_uid"] == 1007
    assert proc_cls["category_uid"] == 1

    # Query File Activity
    file_cls = registry.get_class(1001)
    assert file_cls["name"] == "file_activity"


# ============================================================================
# 3. Semantic to OCSF Mapping Tests
# ============================================================================

def test_ocsf_mapper_authentication_event() -> None:
    """Test mapping an authentication SemanticEvent to OCSF 3002 Authentication event."""
    mapper = OCSFMapper()
    semantic = SemanticEvent(
        raw_event_id="raw-1",
        parsed_id="parsed-1",
        payload_hash="sha256-1",
        timestamp=datetime(2026, 8, 31, 20, 30, 0, tzinfo=timezone.utc),
        category="authentication",
        action="logon",
        severity="informational",
        attributes={
            "username": "secadmin",
            "source_ip": "192.168.1.50",
            "source_port": 52140,
            "authentication": True,
        },
    )

    map_result = mapper.map(semantic)
    assert map_result.success is True
    assert map_result.event is not None
    assert isinstance(map_result.event, NormalizedEvent)

    ocsf = map_result.event.ocsf_event
    assert ocsf["class_uid"] == 3002
    assert ocsf["category_uid"] == 3
    assert ocsf["activity_id"] == 1  # Logon
    assert ocsf["severity_id"] == 1  # Informational
    assert ocsf["status_id"] == 1  # Success
    assert ocsf["user"]["name"] == "secadmin"
    assert ocsf["src_endpoint"]["ip"] == "192.168.1.50"
    assert ocsf["src_endpoint"]["port"] == 52140
    assert ocsf["is_mfa"] is True
    assert ocsf["time"] > 0


def test_ocsf_mapper_network_activity_event() -> None:
    """Test mapping a network SemanticEvent to OCSF 4001 Network Activity event."""
    mapper = OCSFMapper()
    semantic = SemanticEvent(
        raw_event_id="raw-2",
        parsed_id="parsed-2",
        payload_hash="sha256-2",
        timestamp=datetime(2026, 8, 31, 20, 35, 0, tzinfo=timezone.utc),
        category="network",
        action="blocked",
        severity="critical",
        attributes={
            "source_ip": "10.0.0.15",
            "destination_ip": "192.168.1.10",
            "source_port": 49152,
            "destination_port": 443,
            "protocol": "tcp",
        },
    )

    map_result = mapper.map(semantic)
    assert map_result.success is True
    ocsf = map_result.event.ocsf_event
    assert ocsf["class_uid"] == 4001
    assert ocsf["category_uid"] == 4
    assert ocsf["severity_id"] == 5  # Critical
    assert ocsf["disposition_id"] == 2  # Blocked
    assert ocsf["src_endpoint"]["ip"] == "10.0.0.15"
    assert ocsf["dst_endpoint"]["ip"] == "192.168.1.10"
    assert ocsf["connection_info"]["protocol_name"] == "tcp"


def test_ocsf_mapper_process_and_file_events() -> None:
    """Test mapping process and file activity events."""
    mapper = OCSFMapper()

    # Process Event
    proc_semantic = SemanticEvent(
        raw_event_id="raw-3",
        payload_hash="hash3",
        category="process",
        action="launch",
        attributes={"process": "powershell.exe", "username": "admin"},
    )
    proc_res = mapper.map(proc_semantic)
    assert proc_res.event.ocsf_class_uid == 1007
    assert proc_res.event.ocsf_event["process"]["name"] == "powershell.exe"

    # File Event
    file_semantic = SemanticEvent(
        raw_event_id="raw-4",
        payload_hash="hash4",
        category="file",
        action="create",
        attributes={"file": "C:\\temp\\malware.exe"},
    )
    file_res = mapper.map(file_semantic)
    assert file_res.event.ocsf_class_uid == 1001
    assert file_res.event.ocsf_event["file"]["name"] == "C:\\temp\\malware.exe"


# ============================================================================
# 4. OCSF Schema Validation Tests
# ============================================================================

def test_ocsf_validator_accepts_valid_event() -> None:
    """Test that OCSFValidator passes a compliant OCSF event."""
    validator = OCSFValidator()
    mapper = OCSFMapper()

    semantic = SemanticEvent(
        raw_event_id="raw-1",
        payload_hash="hash-1",
        category="authentication",
        action="logon",
        severity="low",
        attributes={"username": "alice", "source_ip": "10.1.2.3"},
    )
    norm_event = mapper.map(semantic).event
    assert norm_event is not None

    val_res = validator.validate(norm_event)
    assert val_res.is_valid is True
    assert len(val_res.errors) == 0


def test_ocsf_validator_rejects_missing_mandatory_fields() -> None:
    """Test that OCSFValidator catches missing required fields."""
    validator = OCSFValidator()

    # Missing time and severity_id
    bad_payload = {
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "type_uid": 300201,
        "metadata": {"version": "1.1.0"},
    }

    val_res = validator.validate(bad_payload)
    assert val_res.is_valid is False
    assert len(val_res.errors) > 0
    assert any("time" in err for err in val_res.errors)
    assert any("severity_id" in err for err in val_res.errors)


def test_ocsf_validator_rejects_invalid_data_types() -> None:
    """Test that OCSFValidator detects attribute type mismatches."""
    validator = OCSFValidator()

    # time is a string instead of integer, src_endpoint is a string instead of object
    bad_type_payload = {
        "class_uid": 4001,
        "category_uid": 4,
        "activity_id": 1,
        "severity_id": 1,
        "time": "not-an-integer-epoch",
        "type_uid": 400101,
        "metadata": {"version": "1.1.0"},
        "src_endpoint": "10.0.0.1",  # Should be dict object
    }

    val_res = validator.validate(bad_type_payload)
    assert val_res.is_valid is False
    assert any("time" in err and "integer" in err for err in val_res.errors)
    assert any("src_endpoint" in err and "object" in err for err in val_res.errors)


# ============================================================================
# 5. End-to-End Pipeline Integration: RAW -> DETECT -> PARSE -> SEMANTIC -> OCSF -> VALIDATE -> STORE
# ============================================================================

def test_pipeline_full_ocsf_lifecycle_and_duckdb_storage() -> None:
    """Test complete pipeline flow generating validated OCSF event stored in DuckDB."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()
    pipeline = ULPFPipeline(storage=db)

    # Process Palo Alto CEF threat log
    result = pipeline.process(CEF_PALOALTO_THREAT)

    assert result.status == "success"
    assert result.raw_event_id != ""
    assert result.parsed_event_id is not None
    assert result.semantic_event_id is not None
    assert result.normalized_event_id is not None

    # Check all active stage outcomes
    assert result.stage_results["ingest"].status == "success"
    assert result.stage_results["detect_format"].status == "success"
    assert result.stage_results["parse"].status == "success"
    assert result.stage_results["semantic_normalization"].status == "success"
    assert result.stage_results["mapping"].status == "success"
    assert result.stage_results["mapping"].output_summary["class_uid"] == 4001
    assert result.stage_results["validation"].status == "success"
    assert result.stage_results["validation"].output_summary["is_valid"] is True
    assert result.stage_results["storage"].status == "success"

    # Verify NormalizedEvent in DuckDB
    stored_norm = db.get_normalized_event(result.normalized_event_id)
    assert stored_norm is not None
    assert stored_norm.ocsf_class_uid == 4001
    assert stored_norm.ocsf_category_uid == 4
    assert stored_norm.ocsf_schema_version == "1.1.0"
    assert stored_norm.ocsf_event["src_endpoint"]["ip"] == "10.0.0.15"
    assert stored_norm.ocsf_event["disposition_id"] == 2  # Blocked

    db.close()
