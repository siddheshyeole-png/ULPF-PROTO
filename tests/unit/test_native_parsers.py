"""Unit tests for ULPF native parsers (JSON, CSV, XML, Syslog, CEF, LEEF)."""

import pytest
from ulpf.core.interfaces.parser import ParseStatus
from ulpf.core.models.event import RawEvent, ParsedEvent
from ulpf.core.pipeline import ULPFPipeline
from ulpf.parsing.native.json_parser import JSONParser
from ulpf.parsing.native.csv_parser import CSVParser
from ulpf.parsing.native.xml_parser import XMLParser
from ulpf.parsing.native.syslog_parser import SyslogParser
from ulpf.parsing.native.cef_parser import CEFParser
from ulpf.parsing.native.leef_parser import LEEFParser
from ulpf.storage.duckdb.adapter import DuckDBStorage
from tests.fixtures.sample_logs import (
    AWS_CLOUDTRAIL_JSON,
    ZEEK_CONN_CSV,
    WINDOWS_EVENT_4624_XML,
    SYSLOG_RFC5424_AUTH,
    SYSLOG_RFC3164_BSD,
    CEF_PALOALTO_THREAT,
    CEF_CHECKPOINT_FIREWALL,
    LEEF_QRADAR_EVENT,
    LEEF_10_EVENT,
)


# ============================================================================
# 1. JSON Parser Tests
# ============================================================================

def test_json_parser_cloudtrail() -> None:
    """Test parsing AWS CloudTrail JSON audit log into ParsedEvent."""
    parser = JSONParser()
    raw = RawEvent(raw_payload=AWS_CLOUDTRAIL_JSON, source_id="aws-cloudtrail")

    result = parser.parse(raw)

    assert result.status in (ParseStatus.SUCCESS, ParseStatus.PARTIAL)
    assert result.event is not None
    assert isinstance(result.event, ParsedEvent)
    assert result.event.parser_name == "json_parser"
    assert result.event.raw_event_id == raw.event_id

    fields = result.event.extracted_fields
    assert fields["eventName"] == "ConsoleLogin"
    assert fields["eventSource"] == "signin.amazonaws.com"
    assert fields["sourceIPAddress"] == "198.51.100.25"
    assert fields["userIdentity"]["userName"] == "devops-lead"

    # Extracted timestamp metadata
    assert "extracted_timestamp" in result.metadata
    assert "2026-08-31T20:28:45" in result.metadata["extracted_timestamp"]


def test_json_parser_malformed() -> None:
    """Test JSON parser returns failed status on invalid syntax."""
    parser = JSONParser()
    raw = RawEvent(raw_payload='{"broken": json without quotes')

    result = parser.parse(raw)
    assert result.status == ParseStatus.FAILED
    assert result.error_message is not None
    assert "JSON syntax error" in result.error_message


# ============================================================================
# 2. CSV / Delimited Parser Tests
# ============================================================================

def test_csv_parser_zeek_conn() -> None:
    """Test parsing Zeek connection CSV logs."""
    parser = CSVParser()
    raw = RawEvent(raw_payload=ZEEK_CONN_CSV, source_id="zeek-conn")

    result = parser.parse(raw)

    assert result.status in (ParseStatus.SUCCESS, ParseStatus.PARTIAL)
    assert result.event is not None
    assert result.event.parser_name == "csv_parser"

    fields = result.event.extracted_fields
    assert "rows" in fields
    assert len(fields["rows"]) == 2

    row1 = fields["rows"][0]
    assert row1["id.orig_h"] == "192.168.1.105"
    assert row1["id.resp_p"] == "443"
    assert row1["proto"] == "tcp"


def test_csv_parser_column_mismatch_warning() -> None:
    """Test CSV parser generates warnings on inconsistent row lengths."""
    parser = CSVParser()
    bad_csv = "col1,col2,col3\nval1,val2\nval1,val2,val3,val4"
    raw = RawEvent(raw_payload=bad_csv)

    result = parser.parse(raw)
    assert len(result.warnings) > 0
    assert any("column count" in w for w in result.warnings)


# ============================================================================
# 3. XML Parser Tests
# ============================================================================

def test_xml_parser_windows_security_4624() -> None:
    """Test parsing Windows Security Event Log 4624 XML."""
    parser = XMLParser()
    raw = RawEvent(raw_payload=WINDOWS_EVENT_4624_XML, source_id="win-event-log")

    result = parser.parse(raw)

    assert result.status in (ParseStatus.SUCCESS, ParseStatus.PARTIAL)
    assert result.event is not None
    assert result.event.parser_name == "xml_parser"

    fields = result.event.extracted_fields
    assert "Event" in fields
    event_dict = fields["Event"]
    assert "System" in event_dict
    assert event_dict["System"]["EventID"] == "4624"

    # Extracted timestamp
    assert "extracted_timestamp" in result.metadata
    assert "2026-08-31T20:25:00" in result.metadata["extracted_timestamp"]


def test_xml_parser_malformed() -> None:
    """Test XML parser returns failed status on unclosed tags."""
    parser = XMLParser()
    raw = RawEvent(raw_payload="<Event><Unclosed>text</Event>")

    result = parser.parse(raw)
    assert result.status == ParseStatus.FAILED
    assert result.error_message is not None
    assert "XML parsing error" in result.error_message


# ============================================================================
# 4. Syslog Parser Tests
# ============================================================================

def test_syslog_parser_rfc5424() -> None:
    """Test parsing IETF Syslog RFC 5424 with PRI and structured data."""
    parser = SyslogParser()
    raw = RawEvent(raw_payload=SYSLOG_RFC5424_AUTH, source_id="auth-syslog")

    result = parser.parse(raw)

    assert result.status in (ParseStatus.SUCCESS, ParseStatus.PARTIAL)
    assert result.event is not None
    assert result.event.parser_name == "syslog_parser"

    fields = result.event.extracted_fields
    assert fields["pri"] == 34
    assert fields["facility"] == 4  # 34 >> 3 = 4 (auth)
    assert fields["severity"] == 2  # 34 & 7 = 2 (critical)
    assert fields["hostname"] == "auth-srv01.corp.net"
    assert fields["app_name"] == "sshd"
    assert fields["process_id"] == "4092"
    assert fields["structured_data"]["authSession@32473"]["user"] == "admin"


def test_syslog_parser_rfc3164_bsd() -> None:
    """Test parsing BSD RFC 3164 syslog."""
    parser = SyslogParser()
    raw = RawEvent(raw_payload=SYSLOG_RFC3164_BSD, source_id="bsd-syslog")

    result = parser.parse(raw)

    assert result.status in (ParseStatus.SUCCESS, ParseStatus.PARTIAL)
    fields = result.event.extracted_fields
    assert fields["hostname"] == "firewall01"
    assert fields["app_name"] == "sudo"
    assert fields["process_id"] == "1284"
    assert "systemctl restart iptables" in fields["message"]


# ============================================================================
# 5. CEF Parser Tests
# ============================================================================

def test_cef_parser_paloalto_threat() -> None:
    """Test parsing Palo Alto Networks threat log in CEF."""
    parser = CEFParser()
    raw = RawEvent(raw_payload=CEF_PALOALTO_THREAT, source_id="paloalto-threat")

    result = parser.parse(raw)

    assert result.status in (ParseStatus.SUCCESS, ParseStatus.PARTIAL)
    assert result.event is not None
    assert result.event.parser_name == "cef_parser"

    fields = result.event.extracted_fields
    assert fields["device_vendor"] == "Palo Alto Networks"
    assert fields["device_product"] == "PAN-OS"
    assert fields["device_version"] == "10.1.0"
    assert fields["device_event_class_id"] == "threat"
    assert fields["name"] == "Vulnerability Match"
    assert fields["severity"] == 9

    # Extensions
    assert fields["src"] == "10.0.0.15"
    assert fields["dst"] == "192.168.1.10"
    assert fields["spt"] == 49152
    assert fields["dpt"] == 443
    assert fields["act"] == "blocked"
    assert fields["cs1"] == "ExploitKit"


def test_cef_parser_malformed() -> None:
    """Test CEF parser returns failed status on truncated header."""
    parser = CEFParser()
    raw = RawEvent(raw_payload="CEF:0|OnlyVendor|OnlyProduct")

    result = parser.parse(raw)
    assert result.status == ParseStatus.FAILED
    assert result.error_message is not None


# ============================================================================
# 6. LEEF Parser Tests
# ============================================================================

def test_leef_parser_qradar() -> None:
    """Test parsing IBM QRadar LEEF 2.0 log with custom delimiter."""
    parser = LEEFParser()
    raw = RawEvent(raw_payload=LEEF_QRADAR_EVENT, source_id="qradar-leef")

    result = parser.parse(raw)

    assert result.status in (ParseStatus.SUCCESS, ParseStatus.PARTIAL)
    assert result.event is not None
    assert result.event.parser_name == "leef_parser"

    fields = result.event.extracted_fields
    assert fields["vendor"] == "Microsoft"
    assert fields["product"] == "MSExchange"
    assert fields["event_id"] == "15307"
    assert fields["usrName"] == "alice@corp.net"
    assert fields["src"] == "10.1.2.3"
    assert fields["dst"] == "10.1.2.1"
    assert fields["action"] == "LogonSuccess"


# ============================================================================
# 7. End-to-End Pipeline: RAW -> FORMAT DETECTION -> PARSER -> ParsedEvent
# ============================================================================

def test_pipeline_end_to_end_native_parsing_and_storage() -> None:
    """Test full pipeline workflow: RAW -> DETECT -> PARSE -> STORE in DuckDB."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()

    pipeline = ULPFPipeline(storage=db)

    # Process Palo Alto CEF log
    result = pipeline.process(CEF_PALOALTO_THREAT)

    assert result.status == "success"
    assert result.raw_event_id != ""
    assert result.parsed_event_id is not None

    # Check stage results
    assert result.stage_results["ingest"].status == "success"
    assert result.stage_results["detect_format"].status == "success"
    assert result.stage_results["detect_format"].output_summary["format"] == "cef"
    assert result.stage_results["parse"].status == "success"
    assert result.stage_results["parse"].output_summary["parser_name"] == "cef_parser"
    assert result.stage_results["storage"].status == "success"

    # Verify ParsedEvent stored in DuckDB
    retrieved_parsed = db.get_parsed_event(result.parsed_event_id)
    assert retrieved_parsed is not None
    assert retrieved_parsed.parser_name == "cef_parser"
    assert retrieved_parsed.extracted_fields["device_vendor"] == "Palo Alto Networks"
    assert retrieved_parsed.extracted_fields["src"] == "10.0.0.15"

    db.close()
