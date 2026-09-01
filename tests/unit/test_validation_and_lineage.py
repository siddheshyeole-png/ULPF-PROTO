"""Unit tests for complete validation and lineage system."""

import hashlib
import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from ulpf.cli.main import app
from ulpf.core.models.event import RawEvent
from ulpf.core.models.lineage import LineageRecord, TransformationStep
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.ocsf.validator import OCSFValidator
from ulpf.storage.duckdb.adapter import DuckDBStorage


# ============================================================================
# 1. End-to-End Pipeline Lineage Chain
# ============================================================================

def test_full_pipeline_lineage_chain_recorded(tmp_path: Path) -> None:
    """Test that every stage in the pipeline produces discrete TransformationSteps with full metadata."""
    db_file = tmp_path / "lineage_test.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    pipeline = ULPFPipeline(storage=storage)

    sample_raw = json.dumps({
        "timestamp": "2026-08-31T12:00:00Z",
        "src_ip": "192.168.1.50",
        "src_port": 51234,
        "dst_ip": "10.0.0.1",
        "dst_port": 443,
        "username": "alice",
        "action": "logon",
        "status": "success",
    })

    raw_event = RawEvent(raw_payload=sample_raw, source_id="auth_gateway")
    result = pipeline.process(raw_event)

    assert result.status in ("success", "partial")
    assert result.raw_event_id == raw_event.event_id

    # Retrieve persisted lineage record from DuckDB
    lineage = storage.get_lineage(raw_event.event_id)
    assert lineage is not None
    assert lineage.raw_sha256 == raw_event.payload_hash

    # Verify cryptographic integrity of raw payload
    assert lineage.verify_integrity(sample_raw) is True
    assert lineage.verify_integrity("TAMPERED_LOG_PAYLOAD") is False

    # Verify stage progression
    stages_recorded = [step.stage for step in lineage.steps]
    assert "RAW" in stages_recorded
    assert "DETECTION" in stages_recorded
    assert "PARSER" in stages_recorded
    assert "EXTRACTED_FIELDS" in stages_recorded
    assert "SEMANTIC_EVENT" in stages_recorded
    assert "OCSF" in stages_recorded
    assert "VALIDATION" in stages_recorded
    assert "STORAGE" in stages_recorded

    # Verify step metadata
    ingest_step = next(s for s in lineage.steps if s.stage == "RAW")
    assert ingest_step.component == "IngestStage"
    assert ingest_step.provenance == "lossless_ingest_sha256"
    assert ingest_step.status == "success"
    assert ingest_step.output_ref == raw_event.event_id

    val_step = next(s for s in lineage.steps if s.stage == "VALIDATION")
    assert val_step.component == "ocsf_schema_validator"
    assert val_step.provenance == "ocsf_schema_validator_v1.1.0"
    assert val_step.version == "1.1.0"
    assert val_step.status == "success"


def test_drain3_unstructured_template_lineage(tmp_path: Path) -> None:
    """Test that unstructured logs record TEMPLATE mining stage in lineage."""
    db_file = tmp_path / "drain3_lineage.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    pipeline = ULPFPipeline(storage=storage)

    unstructured_log = "SYSTEM_FAULT: Thread 1044 encountered memory violation at 0xdeadbeef while executing worker task"
    raw_event = RawEvent(raw_payload=unstructured_log, source_id="raw_kernel_log")
    result = pipeline.process(raw_event)

    assert result.raw_event_id == raw_event.event_id

    lineage = storage.get_lineage(raw_event.payload_hash)
    assert lineage is not None

    # Check for TEMPLATE step
    template_steps = [s for s in lineage.steps if s.stage == "TEMPLATE"]
    assert len(template_steps) >= 1
    assert template_steps[0].provenance == "drain3_template_miner"
    assert "template" in template_steps[0].details


# ============================================================================
# 2. Strict Schema & Semantic Validation Rules
# ============================================================================

def test_ocsf_validator_catches_invalid_ip_addresses() -> None:
    """Test that validator catches malformed IPv4 and IPv6 strings."""
    validator = OCSFValidator()

    # Valid IP
    valid_payload = {
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "type_uid": 300201,
        "severity_id": 1,
        "time": 1725105600,
        "metadata": {"version": "1.1.0", "product": {"name": "Test"}},
        "src_endpoint": {"ip": "192.168.1.1", "port": 443},
    }
    res_valid = validator.validate(valid_payload)
    assert res_valid.is_valid is True

    # Invalid IP
    invalid_payload = dict(valid_payload)
    invalid_payload["src_endpoint"] = {"ip": "999.999.999.999", "port": 443}
    res_invalid = validator.validate(invalid_payload)
    assert res_invalid.is_valid is False
    assert any("Invalid IP address format" in err for err in res_invalid.errors)


def test_ocsf_validator_catches_invalid_ports() -> None:
    """Test that validator catches out-of-bounds or non-integer port numbers."""
    validator = OCSFValidator()

    base_payload = {
        "class_uid": 4001,
        "category_uid": 4,
        "activity_id": 1,
        "type_uid": 400101,
        "severity_id": 1,
        "time": 1725105600,
        "metadata": {"version": "1.1.0"},
        "dst_endpoint": {"ip": "10.0.0.1", "port": 70000},  # Out of range > 65535
    }

    res = validator.validate(base_payload)
    assert res.is_valid is False
    assert any("Invalid port range" in err for err in res.errors)

    # Negative port
    base_payload["dst_endpoint"]["port"] = -5
    res_neg = validator.validate(base_payload)
    assert res_neg.is_valid is False
    assert any("Invalid port range" in err for err in res_neg.errors)


def test_ocsf_validator_catches_invalid_enums_and_type_uid() -> None:
    """Test validator checks enum vocabularies and type_uid formula."""
    validator = OCSFValidator()

    base_payload = {
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "type_uid": 999999,  # Mismatch: should be 3002 * 100 + 1 = 300201
        "severity_id": 42,   # Invalid severity_id
        "status_id": 10,     # Invalid status_id
        "time": 1725105600,
        "metadata": {"version": "1.1.0"},
    }

    res = validator.validate(base_payload)
    assert res.is_valid is False
    assert any("Invalid type_uid" in err for err in res.errors)
    assert any("Invalid severity_id" in err for err in res.errors)
    assert any("Invalid status_id" in err for err in res.errors)


def test_ocsf_validator_catches_invalid_timestamp() -> None:
    """Test validator checks for positive epoch integer or ISO-8601 string."""
    validator = OCSFValidator()

    base_payload = {
        "class_uid": 3002,
        "category_uid": 3,
        "activity_id": 1,
        "type_uid": 300201,
        "severity_id": 1,
        "time": -100,  # Negative timestamp
        "metadata": {"version": "1.1.0"},
    }

    res = validator.validate(base_payload)
    assert res.is_valid is False
    assert any("Invalid timestamp" in err for err in res.errors)

    # Malformed ISO timestamp string
    base_payload["time"] = "not_a_timestamp"
    res_str = validator.validate(base_payload)
    assert res_str.is_valid is False
    assert any("Invalid timestamp format" in err for err in res_str.errors)


# ============================================================================
# 3. CLI Lineage Inspector
# ============================================================================

def test_cli_lineage_command(tmp_path: Path) -> None:
    """Test CLI command 'ulpf lineage <event_id>' displays full tree and verified SHA-256 badge."""
    db_file = tmp_path / "cli_lineage.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    pipeline = ULPFPipeline(storage=storage)

    sample = json.dumps({
        "timestamp": "2026-08-31T12:00:00Z",
        "src_ip": "10.0.0.5",
        "src_port": 54321,
        "dst_ip": "10.0.0.1",
        "dst_port": 443,
        "username": "sec_admin",
        "action": "logon",
        "status": "success",
    })
    raw_event = RawEvent(raw_payload=sample, source_id="cli_test_source")
    pipeline.process(raw_event)
    storage.close()

    runner = CliRunner()
    result = runner.invoke(app, ["lineage", raw_event.event_id, "--db", str(db_file)])

    assert result.exit_code == 0
    assert "ULPF End-to-End Event Transformation Lineage" in result.output
    assert "VERIFIED" in result.output
    assert "Transformation Chain" in result.output
    assert "RAW" in result.output
    assert "DETECTION" in result.output
    assert "PARSER" in result.output
    assert "VALIDATION" in result.output
    assert "Lineage Summary & Metrics" in result.output


def test_cli_lineage_not_found(tmp_path: Path) -> None:
    """Test CLI command with non-existent event ID exits with error."""
    db_file = tmp_path / "empty.duckdb"
    runner = CliRunner()
    result = runner.invoke(app, ["lineage", "non_existent_id", "--db", str(db_file)])

    assert result.exit_code == 1
    assert "No lineage record found" in result.output
