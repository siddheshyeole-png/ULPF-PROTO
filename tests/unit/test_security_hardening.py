"""Security hardening unit tests covering input limits, XXE, formula injection, path traversal, and immutability."""

import json
from pathlib import Path
import pytest

from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.core.security import (
    DEFAULT_MAX_PAYLOAD_BYTES,
    PathTraversalError,
    SecurityLimitExceededError,
    detect_secrets,
    mask_secrets,
    safe_resolve_path,
    sanitize_csv_cell,
    sanitize_filename,
    sanitize_string_input,
    sanitize_xml_for_xxe,
    validate_nesting_depth,
    validate_payload_size,
)
from ulpf.parsing.native.csv_parser import CSVParser
from ulpf.parsing.native.xml_parser import XMLParser
from ulpf.storage.duckdb.adapter import DuckDBStorage


# ============================================================================
# 1. Payload Size Limits & Recursion Depth
# ============================================================================

def test_payload_size_boundary_enforcement() -> None:
    """Test validate_payload_size raises SecurityLimitExceededError on oversized payload."""
    normal_payload = "A" * 1024  # 1 KB
    assert validate_payload_size(normal_payload, max_bytes=2048) == 1024

    oversized_payload = "A" * 3000
    with pytest.raises(SecurityLimitExceededError, match="exceeds maximum allowable limit"):
        validate_payload_size(oversized_payload, max_bytes=2048)


def test_pipeline_rejects_oversized_payload() -> None:
    """Test pipeline gracefully fails on oversized payload without crashing."""
    storage = DuckDBStorage(":memory:")
    pipeline = ULPFPipeline(storage=storage)

    # 11 MB payload exceeding default 10 MB limit
    massive_payload = "A" * (DEFAULT_MAX_PAYLOAD_BYTES + 1024)
    raw_event = RawEvent(raw_payload=massive_payload, source_id="oversized_test")

    result = pipeline.process(raw_event)
    assert result.status == "failed"
    ingest_res = result.stage_results.get("ingest")
    assert ingest_res is not None
    assert ingest_res.status == "failed"
    assert "exceeds maximum allowable limit" in str(ingest_res.error_message)


def test_nesting_depth_validation() -> None:
    """Test validate_nesting_depth prevents deep recursion attacks."""
    # Build deep nested dictionary of depth 40 (exceeds default 32)
    nested = {"k": 1}
    for _ in range(40):
        nested = {"nested": nested}

    with pytest.raises(SecurityLimitExceededError, match="nesting depth exceeds maximum"):
        validate_nesting_depth(nested, max_depth=32)


# ============================================================================
# 2. Path Traversal & Filename Sanitization
# ============================================================================

def test_path_traversal_prevention(tmp_path: Path) -> None:
    """Test safe_resolve_path rejects directory traversal outside base directory."""
    base_dir = tmp_path / "sandbox"
    base_dir.mkdir()

    # Valid path inside sandbox
    valid_file = base_dir / "output.ndjson"
    resolved = safe_resolve_path(valid_file, base_dir=base_dir)
    assert resolved == valid_file.resolve()

    # Traversal attempt escaping sandbox
    malicious_path = base_dir / ".." / ".." / "etc" / "passwd"
    with pytest.raises(PathTraversalError, match="Path traversal detected"):
        safe_resolve_path(malicious_path, base_dir=base_dir)

    # NUL byte in path
    with pytest.raises(PathTraversalError, match="prohibited NUL bytes"):
        safe_resolve_path("output\x00.json", base_dir=base_dir)


def test_filename_sanitization() -> None:
    """Test sanitize_filename strips dangerous characters and path separators."""
    assert sanitize_filename("../../malicious.exe") == "malicious.exe"
    assert sanitize_filename("safe_export_2026.json") == "safe_export_2026.json"
    assert sanitize_filename("..") == "event_export"
    assert sanitize_filename("file:with*illegal?chars.txt") == "file_with_illegal_chars.txt"
    assert sanitize_filename("nul\x00byte.json") == "nulbyte.json"


# ============================================================================
# 3. XML Entity & XXE Defense
# ============================================================================

def test_xxe_external_entity_rejection() -> None:
    """Test XML external entity (XXE) declarations are strictly forbidden."""
    xxe_payload = """<?xml version="1.0"?>
    <!DOCTYPE foo [
      <!ELEMENT foo ANY >
      <!ENTITY xxe SYSTEM "file:///etc/passwd" >]>
    <foo>&xxe;</foo>"""

    with pytest.raises(ValueError, match="External XML Entity .* strictly forbidden"):
        sanitize_xml_for_xxe(xxe_payload)


def test_xml_parser_xxe_resilience() -> None:
    """Test XMLParser fails safely when encountering XXE attack payloads."""
    parser = XMLParser()
    xxe_payload = """<?xml version="1.0"?>
    <!DOCTYPE root [
      <!ENTITY xxe SYSTEM "http://malicious.attacker.com/leak" >]>
    <Event><Data>&xxe;</Data></Event>"""

    res = parser.parse(RawEvent(raw_payload=xxe_payload, source_id="xxe_test"))
    assert res.status.value in ("failed", "partial")
    assert "XXE" in str(res.error_message) or "Entity" in str(res.error_message) or "error" in str(res.error_message).lower()


# ============================================================================
# 4. CSV Formula Injection Defense
# ============================================================================

def test_sanitize_csv_cell_formula_escaping() -> None:
    """Test formula injection characters are neutralized with leading quote."""
    assert sanitize_csv_cell("=CMD('calc.exe')") == "'=CMD('calc.exe')"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1:A10)") == "'@SUM(A1:A10)"
    assert sanitize_csv_cell("|cmd /c calc") == "'|cmd /c calc"
    assert sanitize_csv_cell("Regular Text") == "Regular Text"


def test_csv_parser_formula_sanitization() -> None:
    """Test CSVParser neutralizes formula cells during parsing."""
    parser = CSVParser()
    csv_text = "username,action,comment\nalice,logon,=HYPERLINK('http://attacker.com')"
    res = parser.parse(RawEvent(raw_payload=csv_text, source_id="csv_test"))

    assert res.status.value == "success"
    fields = res.extracted_fields
    assert fields["comment"] == "'=HYPERLINK('http://attacker.com')"


# ============================================================================
# 5. Secret Redaction & Masking
# ============================================================================

def test_secret_detection_and_redaction() -> None:
    """Test detection and masking of API keys, tokens, and private keys."""
    text_with_secrets = (
        "User logged in with bearer Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-ID and "
        "api_key: AKIAIOSFODNN7EXAMPLE and password: super_secret_pass_123"
    )

    detected = detect_secrets(text_with_secrets)
    assert len(detected) >= 2

    # Dictionary masking
    event_data = {
        "user": "admin",
        "password": "plain_text_password_123",
        "api_key": "secret_api_key_value",
        "headers": {
            "Authorization": "Bearer secret_bearer_token",
        },
    }

    masked = mask_secrets(event_data)
    assert masked["password"] == "[REDACTED_SECRET]"
    assert masked["api_key"] == "[REDACTED_SECRET]"
    assert "[REDACTED_SECRET]" in masked["headers"]["Authorization"]
    assert masked["user"] == "admin"


# ============================================================================
# 6. SQL Injection Resilience (DuckDB Parameterization)
# ============================================================================

def test_duckdb_sql_injection_defense() -> None:
    """Test DuckDB adapter safely executes queries with malicious SQL injection input strings."""
    storage = DuckDBStorage(":memory:")

    # Attempt classic SQL injection payload as event ID
    sqli_payload = "'; DROP TABLE raw_events; SELECT * FROM raw_events WHERE ''='"
    raw_event = storage.get_raw_event(sqli_payload)
    assert raw_event is None

    # Verify database table is still intact
    health = storage.health_check()
    assert "raw_events" in health["tables"]


# ============================================================================
# 7. Malformed Inputs Resilience (Never Crash Framework)
# ============================================================================

def test_malformed_fuzz_payload_resilience() -> None:
    """Test that severely malformed, binary, or corrupted logs never crash the pipeline."""
    storage = DuckDBStorage(":memory:")
    pipeline = ULPFPipeline(storage=storage)

    fuzz_samples = [
        "",  # Empty
        "\x00\x01\x02\x03\xff\xfe\xfd",  # Binary garbage
        "{\"unclosed_json: true, ",  # Incomplete JSON
        "<<<INVALID XML TAGS>>>",  # Corrupted XML
        ",,,,,\n\n\n\r\r",  # Empty CSV delimiters
        "CEF:invalid|header|without|proper|structure",
        "A" * 50000,  # Long plain text
    ]

    for sample in fuzz_samples:
        raw_event = RawEvent(raw_payload=sample, source_id="fuzz_test")
        result = pipeline.process(raw_event)
        # Must return StageResult without unhandled Python exception
        assert result.status in ("success", "partial", "failed")


# ============================================================================
# 8. Cryptographic Immutability & Raw Payload Integrity
# ============================================================================

def test_raw_payload_tampering_detection() -> None:
    """Test that modifying even a single character in raw log fails integrity check."""
    original_payload = '{"time": 1725105600, "user": "alice", "action": "logon"}'
    raw_event = RawEvent(raw_payload=original_payload, source_id="tamper_test")

    assert raw_event.verify_integrity() is True

    # Tamper with 1 character
    tampered_event = RawEvent(
        event_id=raw_event.event_id,
        raw_payload='{"time": 1725105600, "user": "alice", "action": "admin"}',
        payload_hash=raw_event.payload_hash,  # Keeps old hash
        source_id="tamper_test",
    )
    assert tampered_event.verify_integrity() is False
