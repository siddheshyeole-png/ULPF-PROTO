"""Unit tests for ULPF format detection subsystem."""

import pytest
from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline import ULPFPipeline
from ulpf.detection.detector import CompositeFormatDetector
from ulpf.detection.heuristics.cef import detect_cef
from ulpf.detection.heuristics.leef import detect_leef
from ulpf.detection.heuristics.json_detector import detect_json
from ulpf.detection.heuristics.xml_detector import detect_xml
from ulpf.detection.heuristics.syslog import detect_syslog
from ulpf.detection.heuristics.csv_detector import detect_csv
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def detector() -> CompositeFormatDetector:
    """Provide a composite format detector instance."""
    return CompositeFormatDetector()


# ============================================================================
# 1. Valid Format Examples
# ============================================================================

def test_detect_valid_json_object(detector: CompositeFormatDetector) -> None:
    """Test valid single-line JSON object detection."""
    sample = '{"timestamp": "2026-08-31T20:00:00Z", "event_id": 4624, "user": "admin", "status": "success"}'
    res = detector.detect(sample)
    assert res.format == "json"
    assert res.confidence == 1.0
    assert res.recommended_parser == "json_parser"
    assert len(res.evidence) > 0


def test_detect_valid_json_array(detector: CompositeFormatDetector) -> None:
    """Test valid JSON array detection."""
    sample = '[{"id": 1, "name": "srv1"}, {"id": 2, "name": "srv2"}]'
    res = detector.detect(sample)
    assert res.format == "json"
    assert res.confidence == 1.0
    assert res.recommended_parser == "json_array_parser"


def test_detect_valid_json_lines(detector: CompositeFormatDetector) -> None:
    """Test JSON Lines (JSONL) detection."""
    sample = '{"host": "srv1", "val": 10}\n{"host": "srv2", "val": 20}\n{"host": "srv3", "val": 30}'
    res = detector.detect(sample)
    assert res.format == "json"
    assert res.confidence == 1.0
    assert res.recommended_parser == "jsonl_parser"


def test_detect_valid_cef(detector: CompositeFormatDetector) -> None:
    """Test ArcSight CEF standard format detection."""
    sample = "CEF:0|Security Vendor|Firewall App|1.0.0|100|Drop Connection|8|src=192.168.1.100 dst=10.0.0.1 spt=5432 dpt=443 proto=TCP"
    res = detector.detect(sample)
    assert res.format == "cef"
    assert res.confidence == 1.0
    assert res.recommended_parser == "cef_parser"
    assert res.metadata["vendor"] == "Security Vendor"
    assert res.metadata["product"] == "Firewall App"


def test_detect_valid_cef_with_syslog_prefix(detector: CompositeFormatDetector) -> None:
    """Test CEF event with preceding Syslog timestamp and host header."""
    sample = "Aug 31 20:00:00 fw01 CEF:0|CheckPoint|VPN-1|4.1|drop|Drop Packet|5|src=1.2.3.4"
    res = detector.detect(sample)
    assert res.format == "cef"
    assert res.confidence == 1.0
    assert res.recommended_parser == "cef_parser"


def test_detect_valid_leef(detector: CompositeFormatDetector) -> None:
    """Test IBM QRadar LEEF format detection."""
    sample = "LEEF:2.0|Microsoft|MSExchange|2013|15307|usrName=admin\tsrc=10.0.0.5\tdst=10.0.0.1"
    res = detector.detect(sample)
    assert res.format == "leef"
    assert res.confidence == 1.0
    assert res.recommended_parser == "leef_parser"
    assert res.metadata["vendor"] == "Microsoft"
    assert res.metadata["product"] == "MSExchange"


def test_detect_valid_xml_document(detector: CompositeFormatDetector) -> None:
    """Test standard XML document detection."""
    sample = '<?xml version="1.0" encoding="UTF-8"?><Event><System><EventID>4624</EventID><TimeCreated>2026-08-31T20:00:00Z</TimeCreated></System></Event>'
    res = detector.detect(sample)
    assert res.format == "xml"
    assert res.confidence == 1.0
    assert res.recommended_parser == "xml_parser"
    assert res.metadata["root_tag"] == "Event"


def test_detect_valid_syslog_rfc5424(detector: CompositeFormatDetector) -> None:
    """Test IETF Syslog RFC 5424 format detection."""
    sample = "<34>1 2026-08-31T20:15:30.123Z myhost.net authservice 1234 ID47 [exampleSDID@32473 iut=\"3\"] User authentication accepted"
    res = detector.detect(sample)
    assert res.format == "syslog"
    assert res.confidence == 1.0
    assert res.recommended_parser == "syslog_rfc5424_parser"
    assert res.metadata["rfc"] == "5424"
    assert res.metadata["app_name"] == "authservice"


def test_detect_valid_syslog_rfc3164_bsd(detector: CompositeFormatDetector) -> None:
    """Test BSD Syslog RFC 3164 format detection."""
    sample = "Aug 31 20:15:30 auth-srv sshd[4092]: Accepted publickey for admin from 192.168.1.50 port 52140"
    res = detector.detect(sample)
    assert res.format == "syslog"
    assert res.confidence >= 0.95
    assert res.recommended_parser == "syslog_rfc3164_parser"
    assert res.metadata["hostname"] == "auth-srv"
    assert res.metadata["tag"] == "sshd"


def test_detect_valid_syslog_rfc3164_with_pri(detector: CompositeFormatDetector) -> None:
    """Test BSD Syslog with PRI code."""
    sample = "<86>Aug 31 20:15:30 myhost kernel[0]: [12345.67] Link is up"
    res = detector.detect(sample)
    assert res.format == "syslog"
    assert res.confidence >= 0.95
    assert res.metadata["pri"] == 86


def test_detect_valid_csv_tabular(detector: CompositeFormatDetector) -> None:
    """Test multi-row CSV tabular text detection."""
    sample = "timestamp,source_ip,dest_ip,action\n2026-08-31 20:00:00,10.0.0.1,10.0.0.2,ALLOW\n2026-08-31 20:00:01,10.0.0.3,10.0.0.4,DENY"
    res = detector.detect(sample)
    assert res.format == "csv"
    assert res.confidence >= 0.9
    assert res.recommended_parser == "csv_parser"
    assert res.metadata["delimiter"] == ","
    assert res.metadata["column_count"] == 4


def test_detect_valid_tsv_tabular(detector: CompositeFormatDetector) -> None:
    """Test TSV tab-delimited tabular detection."""
    sample = "user\thost\tstatus\nadmin\tsrv1\tsuccess\nguest\tsrv2\tfailed"
    res = detector.detect(sample)
    assert res.format == "csv"
    assert res.recommended_parser == "tsv_parser"
    assert res.metadata["delimiter"] == "\t"


# ============================================================================
# 2. Malformed Examples
# ============================================================================

def test_detect_malformed_json(detector: CompositeFormatDetector) -> None:
    """Test malformed JSON with missing closing brace."""
    sample = '{"event": "login", "user": "admin", "details": {"ip": "10.0.0.1"'
    res = detector.detect(sample)
    assert res.format == "json"
    assert res.confidence < 1.0
    assert any("failed strict parser" in ev or "error" in ev for ev in res.evidence)


def test_detect_malformed_xml(detector: CompositeFormatDetector) -> None:
    """Test malformed XML with unclosed tag."""
    sample = '<?xml version="1.0"?><Event><UnclosedTag>Content</Event>'
    res = detector.detect(sample)
    assert res.format == "xml"
    assert res.confidence < 1.0
    assert res.metadata.get("is_malformed") is True


def test_detect_malformed_cef(detector: CompositeFormatDetector) -> None:
    """Test truncated CEF with missing header pipes."""
    sample = "CEF:0|VendorOnly|ProductOnly"
    res = detector.detect(sample)
    assert res.format == "cef"
    assert res.confidence < 1.0
    assert res.metadata.get("is_malformed") is True


def test_detect_malformed_leef(detector: CompositeFormatDetector) -> None:
    """Test truncated LEEF with missing header fields."""
    sample = "LEEF:1.0|Vendor|Product"
    res = detector.detect(sample)
    assert res.format == "leef"
    assert res.confidence < 1.0
    assert res.metadata.get("is_malformed") is True


# ============================================================================
# 3. Ambiguous and Plain Text Input
# ============================================================================

def test_detect_ambiguous_plain_text(detector: CompositeFormatDetector) -> None:
    """Test plain text log containing random brackets or numbers."""
    sample = "Disk usage is high on /var/log [95% threshold exceeded] please inspect server."
    res = detector.detect(sample)
    assert res.format == "plain_text"
    assert res.confidence == 0.5
    assert res.recommended_parser == "plain_text_parser"


def test_detect_unknown_empty_string(detector: CompositeFormatDetector) -> None:
    """Test empty string returns unknown."""
    sample = "   \n\t  "
    res = detector.detect(sample)
    assert res.format == "unknown"
    assert res.confidence == 0.0


# ============================================================================
# 4. Multiline Logs
# ============================================================================

def test_detect_multiline_json(detector: CompositeFormatDetector) -> None:
    """Test multiline indented JSON object."""
    sample = """
    {
        "event_timestamp": "2026-08-31T20:30:00Z",
        "actor": {
            "name": "security_admin",
            "role": "SOC_ANALYST"
        },
        "target": {
            "resource": "s3://prod-bucket",
            "action": "read"
        }
    }
    """
    res = detector.detect(sample)
    assert res.format == "json"
    assert res.confidence == 1.0
    assert res.recommended_parser == "json_parser"


def test_detect_multiline_xml(detector: CompositeFormatDetector) -> None:
    """Test multiline XML payload."""
    sample = """
    <AuditLog>
        <Entry id="1">
            <User>admin</User>
            <Action>ConfigChange</Action>
        </Entry>
    </AuditLog>
    """
    res = detector.detect(sample)
    assert res.format == "xml"
    assert res.confidence == 1.0
    assert res.metadata["root_tag"] == "AuditLog"


def test_detect_multiline_plain_text_stacktrace(detector: CompositeFormatDetector) -> None:
    """Test multiline plain text stacktrace."""
    sample = """
    Traceback (most recent call last):
      File "server.py", line 42, in handle_request
        response = process_data(payload)
    ZeroDivisionError: division by zero
    """
    res = detector.detect(sample)
    assert res.format == "plain_text"
    assert res.confidence == 0.5


# ============================================================================
# 5. Pipeline End-to-End: RAW -> DETECT -> STORE
# ============================================================================

def test_pipeline_raw_detect_store_flow() -> None:
    """Test pipeline processes RAW -> DETECT -> STORE sequence and records results."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()

    pipeline = ULPFPipeline(storage=db)
    raw_cef = "CEF:0|PaloAlto|PAN-OS|10.0|threat|Vulnerability Match|9|src=10.1.1.1 dst=10.2.2.2"

    result = pipeline.process(raw_cef)

    assert result.status == "success"
    assert result.raw_event_id != ""

    # Check stage execution
    assert "ingest" in result.stage_results
    assert result.stage_results["ingest"].status == "success"

    assert "detect_format" in result.stage_results
    detect_res = result.stage_results["detect_format"]
    assert detect_res.status == "success"
    assert detect_res.output_summary["format"] == "cef"
    assert detect_res.output_summary["confidence"] == 1.0
    assert detect_res.output_summary["recommended_parser"] == "cef_parser"

    assert "storage" in result.stage_results
    assert result.stage_results["storage"].status == "success"

    # Verify transformation steps recorded
    steps = [s.step_name for s in result.transformation_steps]
    assert "ingest" in steps
    assert "detect_format" in steps
    assert "storage" in steps

    # Verify event stored in DuckDB
    stored_event = db.get_raw_event(result.raw_event_id)
    assert stored_event is not None
    assert stored_event.raw_payload == raw_cef

    db.close()
