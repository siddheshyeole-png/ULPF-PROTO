"""Unit tests for ULPF Semantic Event layer (vocabulary, alias resolution, normalizers, provenance)."""

from datetime import datetime, timezone
import pytest
from ulpf.core.models.event import RawEvent, ParsedEvent, SemanticEvent
from ulpf.core.pipeline import ULPFPipeline
from ulpf.parsing.native.cef_parser import CEFParser
from ulpf.parsing.native.json_parser import JSONParser
from ulpf.parsing.native.xml_parser import XMLParser
from ulpf.semantic.vocabulary import SemanticVocabulary, CANONICAL_CONCEPTS
from ulpf.semantic.normalizers import (
    normalize_ip,
    normalize_port,
    normalize_severity,
    normalize_timestamp,
    normalize_boolean,
    normalize_protocol,
)
from ulpf.semantic.engine import SemanticEngine
from ulpf.storage.duckdb.adapter import DuckDBStorage
from tests.fixtures.sample_logs import (
    CEF_PALOALTO_THREAT,
    AWS_CLOUDTRAIL_JSON,
    WINDOWS_EVENT_4624_XML,
    SYSLOG_RFC5424_AUTH,
)


# ============================================================================
# 1. Alias Resolution Tests
# ============================================================================

def test_vocabulary_resolves_all_14_canonical_concepts() -> None:
    """Test that SemanticVocabulary resolves known aliases for all 14 canonical concepts."""
    vocab = SemanticVocabulary()

    test_aliases = {
        "source_ip": ["src", "src_ip", "sourceAddress", "sourceIPAddress", "id.orig_h"],
        "destination_ip": ["dst", "dst_ip", "destinationAddress", "id.resp_h"],
        "source_port": ["spt", "src_port", "sourcePort", "IpPort", "id.orig_p"],
        "destination_port": ["dpt", "dst_port", "destinationPort", "id.resp_p"],
        "protocol": ["proto", "protocol", "transport"],
        "username": ["user", "suser", "usrName", "TargetUserName", "userName"],
        "device": ["host", "hostname", "Computer", "device_product"],
        "process": ["process", "app_name", "procid", "Execution.ProcessID"],
        "file": ["filename", "filepath", "TargetFilename"],
        "action": ["act", "action", "eventName", "status"],
        "severity": ["severity", "sev", "pri", "level"],
        "timestamp": ["@timestamp", "eventTime", "TimeCreated", "rt", "devTime"],
        "event_type": ["EventID", "event_class_id", "cat"],
        "authentication": ["auth_method", "LogonType", "MFAUsed"],
    }

    for concept, aliases in test_aliases.items():
        assert concept in CANONICAL_CONCEPTS
        for alias in aliases:
            resolved_concept, conf = vocab.resolve_alias(alias)
            assert resolved_concept == concept, f"Alias '{alias}' expected '{concept}', got '{resolved_concept}'"
            assert conf >= 0.9


# ============================================================================
# 2. Type Normalizer Tests
# ============================================================================

def test_ip_normalizer() -> None:
    """Test IPv4 and IPv6 validation and normalization."""
    ip4, conf, warn = normalize_ip("  192.168.1.100  ")
    assert ip4 == "192.168.1.100"
    assert conf == 1.0
    assert warn is None

    ip6, conf, warn = normalize_ip("2001:0db8:85a3:0000:0000:8a2e:0370:7334")
    assert ip6 == "2001:db8:85a3::8a2e:370:7334"
    assert conf == 1.0

    bad_ip, conf, warn = normalize_ip("999.999.999.999")
    assert bad_ip is None
    assert conf == 0.0
    assert warn is not None


def test_port_normalizer() -> None:
    """Test integer port validation within valid 0-65535 boundary."""
    p, conf, warn = normalize_port("443")
    assert p == 443
    assert conf == 1.0

    p_zero, _, _ = normalize_port(0)
    assert p_zero == 0

    bad_port, conf, warn = normalize_port("70000")
    assert bad_port is None
    assert warn is not None

    invalid_str, conf, warn = normalize_port("not-a-port")
    assert invalid_str is None


def test_severity_normalizer() -> None:
    """Test severity level normalization across Syslog, CEF, and text."""
    # Syslog PRI severities
    assert normalize_severity(0)[0] == "critical"
    assert normalize_severity(3)[0] == "high"
    assert normalize_severity(4)[0] == "medium"
    assert normalize_severity(5)[0] == "low"
    assert normalize_severity(6)[0] == "informational"

    # CEF scale
    assert normalize_severity(9)[0] == "critical"
    assert normalize_severity(10)[0] == "critical"

    # Strings
    assert normalize_severity("CRITICAL")[0] == "critical"
    assert normalize_severity("Warning")[0] == "medium"
    assert normalize_severity("Info")[0] == "informational"
    assert normalize_severity("random_unknown")[0] == "unknown"


def test_timestamp_normalizer() -> None:
    """Test timestamp normalization to UTC datetime."""
    dt, conf, warn = normalize_timestamp("2026-08-31T20:15:30Z")
    assert dt is not None
    assert dt.year == 2026
    assert dt.tzinfo == timezone.utc

    # Numeric epoch
    dt_epoch, conf, _ = normalize_timestamp(1725134400)
    assert dt_epoch is not None
    assert dt_epoch.year == 2024


def test_boolean_normalizer() -> None:
    """Test boolean truthy and falsy normalization."""
    for truthy in ("yes", "true", "1", True, "allow", "allowed", "success"):
        val, conf, _ = normalize_boolean(truthy)
        assert val is True, f"Expected True for '{truthy}', got {val}"

    for falsy in ("no", "false", "0", False, "deny", "denied", "blocked", "failure"):
        val, conf, _ = normalize_boolean(falsy)
        assert val is False, f"Expected False for '{falsy}', got {val}"


def test_protocol_normalizer() -> None:
    """Test protocol mapping for names and numbers."""
    assert normalize_protocol(6)[0] == "tcp"
    assert normalize_protocol(17)[0] == "udp"
    assert normalize_protocol(1)[0] == "icmp"
    assert normalize_protocol("TCP")[0] == "tcp"
    assert normalize_protocol("HTTPS")[0] == "https"


# ============================================================================
# 3. Semantic Engine & Provenance Tests
# ============================================================================

def test_semantic_engine_cef_normalization_and_provenance() -> None:
    """Test normalizing a CEF threat event into SemanticEvent with full provenance."""
    cef_parser = CEFParser()
    raw = RawEvent(raw_payload=CEF_PALOALTO_THREAT, source_id="paloalto")
    parsed_res = cef_parser.parse(raw)
    assert parsed_res.event is not None

    engine = SemanticEngine()
    semantic_event = engine.normalize(parsed_res.event)

    assert isinstance(semantic_event, SemanticEvent)
    assert semantic_event.raw_event_id == raw.event_id
    assert semantic_event.parsed_id == parsed_res.event.parsed_id

    # Normalized canonical attributes
    attrs = semantic_event.attributes
    assert attrs["source_ip"] == "10.0.0.15"
    assert attrs["destination_ip"] == "192.168.1.10"
    assert attrs["source_port"] == 49152
    assert attrs["destination_port"] == 443
    assert attrs["protocol"] == "tcp"
    assert attrs["severity"] == "critical"
    assert attrs["action"] == "blocked"
    assert attrs["username"] == "attacker"

    # Entities
    assert semantic_event.source_entity["ip"] == "10.0.0.15"
    assert semantic_event.source_entity["port"] == 49152
    assert semantic_event.target["ip"] == "192.168.1.10"
    assert semantic_event.target["port"] == 443
    assert semantic_event.actor["username"] == "attacker"

    # Provenance tracking
    prov = semantic_event.metadata["mapping_provenance"]
    assert "source_ip" in prov
    assert prov["source_ip"]["source_field"] == "src"
    assert prov["source_ip"]["target_concept"] == "source_ip"
    assert prov["source_ip"]["method"] == "ip_normalization"
    assert prov["source_ip"]["confidence"] >= 0.9
    assert prov["source_ip"]["original_value"] == "10.0.0.15"
    assert prov["source_ip"]["normalized_value"] == "10.0.0.15"

    assert "severity" in prov
    assert prov["severity"]["method"] == "severity_normalization"


def test_semantic_engine_cloudtrail_json_nested_resolution() -> None:
    """Test resolving nested attributes in AWS CloudTrail JSON into SemanticEvent."""
    json_parser = JSONParser()
    raw = RawEvent(raw_payload=AWS_CLOUDTRAIL_JSON, source_id="aws-cloudtrail")
    parsed_res = json_parser.parse(raw)
    assert parsed_res.event is not None

    engine = SemanticEngine()
    semantic = engine.normalize(parsed_res.event)

    assert semantic.attributes["username"] == "devops-lead"
    assert semantic.attributes["action"] == "ConsoleLogin"
    assert semantic.attributes["source_ip"] == "198.51.100.25"
    assert semantic.attributes["authentication"] is True  # MFAUsed: Yes -> True

    prov = semantic.metadata["mapping_provenance"]
    assert "username" in prov
    assert prov["username"]["source_field"] == "userIdentity.userName"


def test_semantic_engine_unmapped_fields_preservation() -> None:
    """Test unmapped non-vocabulary fields are preserved losslessly in metadata."""
    parsed_event = ParsedEvent(
        raw_event_id="raw-123",
        payload_hash="sha256hash",
        parser_name="custom_parser",
        extracted_fields={
            "src": "10.0.0.1",
            "custom_signature_blob": "0xDEADBEEF",
            "threat_actor_codename": "APT29",
        },
    )

    engine = SemanticEngine()
    semantic = engine.normalize(parsed_event)

    assert semantic.attributes["source_ip"] == "10.0.0.1"
    unmapped = semantic.metadata["unmapped_fields"]
    assert "custom_signature_blob" in unmapped
    assert unmapped["custom_signature_blob"] == "0xDEADBEEF"
    assert unmapped["threat_actor_codename"] == "APT29"


# ============================================================================
# 4. End-to-End Pipeline: RAW -> DETECT -> PARSE -> SEMANTIC -> STORAGE
# ============================================================================

def test_pipeline_end_to_end_semantic_flow() -> None:
    """Test full active pipeline workflow through semantic normalization and DuckDB storage."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()
    pipeline = ULPFPipeline(storage=db)

    result = pipeline.process(CEF_PALOALTO_THREAT)

    assert result.status == "success"
    assert result.raw_event_id != ""
    assert result.parsed_event_id is not None
    assert result.semantic_event_id is not None

    # Check stage results
    assert result.stage_results["ingest"].status == "success"
    assert result.stage_results["detect_format"].status == "success"
    assert result.stage_results["parse"].status == "success"
    assert result.stage_results["semantic_normalization"].status == "success"
    assert result.stage_results["storage"].status == "success"

    # Verify SemanticEvent stored in DuckDB
    stored_semantic = db.get_semantic_event(result.semantic_event_id)
    assert stored_semantic is not None
    assert stored_semantic.semantic_id == result.semantic_event_id
    assert stored_semantic.category == "network"
    assert stored_semantic.action == "blocked"
    assert stored_semantic.severity == "critical"
    assert stored_semantic.source_entity["ip"] == "10.0.0.15"
    assert stored_semantic.target["ip"] == "192.168.1.10"

    db.close()
