"""Unit tests for OSSEM local security-event knowledge provider and semantic enrichment."""

import pytest
from ulpf.core.models.event import RawEvent, ParsedEvent
from ulpf.core.pipeline import ULPFPipeline
from ulpf.ossem.provider import OssemKnowledgeProvider
from ulpf.semantic.engine import SemanticEngine
from ulpf.storage.duckdb.adapter import DuckDBStorage
from tests.fixtures.sample_logs import WINDOWS_EVENT_4624_XML


# ============================================================================
# 1. Known Windows Event Tests
# ============================================================================

def test_ossem_windows_security_event_lookup() -> None:
    """Test lookup of Windows Security event IDs (4624 Logon, 4688 Process Creation)."""
    provider = OssemKnowledgeProvider()

    # 1. Event 4624 Logon
    ev4624 = provider.lookup_event("windows_security", 4624)
    assert ev4624 is not None
    assert ev4624.event_id == 4624
    assert ev4624.event_name == "Logon"
    assert ev4624.event_family == "logon"
    assert ev4624.category == "authentication"
    assert "TargetUserName" in ev4624.fields
    assert ev4624.fields["TargetUserName"].ossem_field == "user_name"
    assert ev4624.fields["TargetUserName"].concept == "username"
    assert "IpAddress" in ev4624.fields
    assert ev4624.fields["IpAddress"].concept == "source_ip"

    # 2. Event 4688 Process Creation
    ev4688 = provider.lookup_event("winevent", "4688")
    assert ev4688 is not None
    assert ev4688.event_name == "Process Creation"
    assert ev4688.event_family == "process_creation"
    assert ev4688.category == "process"
    assert "NewProcessName" in ev4688.fields
    assert ev4688.fields["NewProcessName"].concept == "process"


# ============================================================================
# 2. Known Sysmon Event Tests
# ============================================================================

def test_ossem_sysmon_event_lookup() -> None:
    """Test lookup of Microsoft Sysmon events (Event 1 Process Create, Event 3 Network Connection)."""
    provider = OssemKnowledgeProvider()

    # 1. Sysmon Event 1
    sys1 = provider.lookup_event("microsoft_sysmon", 1)
    assert sys1 is not None
    assert sys1.event_name == "Process Create"
    assert sys1.event_family == "process_creation"
    assert sys1.category == "process"
    assert "Image" in sys1.fields
    assert sys1.fields["Image"].concept == "process"
    assert "CommandLine" in sys1.fields

    # 2. Sysmon Event 3 Network Connection
    sys3 = provider.lookup_event("sysmon", "3")
    assert sys3 is not None
    assert sys3.event_name == "Network Connection"
    assert sys3.event_family == "network_connection"
    assert sys3.category == "network"
    assert "SourceIp" in sys3.fields
    assert sys3.fields["SourceIp"].concept == "source_ip"
    assert "DestinationPort" in sys3.fields
    assert sys3.fields["DestinationPort"].concept == "destination_port"


# ============================================================================
# 3. Known Linux Event Tests
# ============================================================================

def test_ossem_linux_event_lookup() -> None:
    """Test lookup of Linux Auditd and SSHD security events."""
    provider = OssemKnowledgeProvider()

    # 1. Linux Auditd USER_LOGIN
    audit_login = provider.lookup_event("linux_auditd", "USER_LOGIN")
    assert audit_login is not None
    assert audit_login.event_name == "User Login"
    assert audit_login.event_family == "logon"
    assert "acct" in audit_login.fields
    assert audit_login.fields["acct"].concept == "username"
    assert "addr" in audit_login.fields
    assert audit_login.fields["addr"].concept == "source_ip"

    # 2. Linux Syslog SSHD_AUTH
    sshd = provider.lookup_event("auditd", "SSHD_AUTH")
    assert sshd is not None
    assert sshd.event_name == "OpenSSH Authentication"
    assert "auth_method" in sshd.fields
    assert sshd.fields["auth_method"].concept == "authentication"


# ============================================================================
# 4. Unknown Source & Event Handling (Non-Mandatory / Graceful Fallback)
# ============================================================================

def test_ossem_unknown_source_and_unknown_event_id() -> None:
    """Test graceful handling of unknown sources and unmatched event IDs."""
    provider = OssemKnowledgeProvider()

    # Non-existent event ID
    res_bad_id = provider.lookup_event("windows_security", 99999)
    assert res_bad_id is None

    # Non-existent source
    res_bad_src = provider.lookup_event("unknown_proprietary_app", 123)
    assert res_bad_src is None

    # None source or event ID
    assert provider.lookup_event(None, None) is None
    assert provider.lookup_field("non_existent_field_xyz") is None


# ============================================================================
# 5. Offline Operation & Common Data Model Dictionary Tests
# ============================================================================

def test_ossem_offline_cdm_dictionary_lookups() -> None:
    """Test CDM dictionary field definitions, data types, and aliases."""
    provider = OssemKnowledgeProvider()

    f_src_ip = provider.lookup_field("src_ip")
    assert f_src_ip is not None
    assert f_src_ip.name == "src_ip"
    assert f_src_ip.data_type == "ip"
    assert f_src_ip.semantic_concept == "source_ip"

    # Alias lookup
    f_alias = provider.lookup_field("sourceAddress")
    assert f_alias is not None
    assert f_alias.name == "src_ip"

    # Event families query
    families = provider.get_event_families()
    assert "logon" in families
    assert "process_creation" in families
    assert "network_connection" in families


# ============================================================================
# 6. Semantic Engine Enrichment and Provenance Tracking
# ============================================================================

def test_semantic_engine_uses_ossem_and_records_provenance() -> None:
    """Test that SemanticEngine uses OSSEM suggestions and records OSSEM provenance."""
    provider = OssemKnowledgeProvider()
    engine = SemanticEngine(ossem_provider=provider)

    # Windows 4624 Parsed Event
    parsed = ParsedEvent(
        raw_event_id="raw-1",
        payload_hash="hash1",
        parser_name="xml_parser",
        extracted_fields={
            "EventID": 4624,
            "TargetUserName": "Administrator",
            "IpAddress": "10.0.0.99",
            "IpPort": "50123",
            "LogonType": "10",
        },
        metadata={"source_id": "windows_security", "event_id": 4624},
    )

    semantic = engine.normalize(parsed)
    assert semantic.attributes["username"] == "Administrator"
    assert semantic.attributes["source_ip"] == "10.0.0.99"
    assert semantic.attributes["source_port"] == 50123

    # Check provenance
    prov = semantic.metadata.get("mapping_provenance", {})
    assert "username" in prov
    assert "ossem" in prov["username"]["provenance"].lower()
    assert "windows_security" in prov["username"]["provenance"].lower()
    assert "ossem" in prov["source_ip"]["provenance"].lower()


# ============================================================================
# 7. End-to-End Pipeline Workflow with OSSEM Knowledge
# ============================================================================

def test_pipeline_end_to_end_with_ossem_enrichment() -> None:
    """Test full active pipeline execution on Windows Security event log with OSSEM enrichment."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()
    pipeline = ULPFPipeline(storage=db)

    result = pipeline.process(WINDOWS_EVENT_4624_XML)
    assert result.status == "success"
    assert result.semantic_event_id is not None
    assert result.normalized_event_id is not None

    # Verify OCSF mapped event in DuckDB
    stored_norm = db.get_normalized_event(result.normalized_event_id)
    assert stored_norm is not None
    assert stored_norm.ocsf_class_uid == 3002  # Authentication
    assert stored_norm.ocsf_event["user"]["name"] == "secadmin"
    assert stored_norm.ocsf_event["src_endpoint"]["ip"] == "192.168.100.25"
    assert stored_norm.ocsf_event["src_endpoint"]["port"] == 51234

    db.close()
