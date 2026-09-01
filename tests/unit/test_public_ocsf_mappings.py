"""Unit tests for public OCSF mappings catalog (windows, sysmon, linux, zeek, suricata, cloud) and mapping adapters."""

import pytest
from ulpf.mapping.adapters.public_files import PublicFileMappingAdapter
from ulpf.mapping.adapters.ossem import OssemMappingAdapter
from ulpf.mapping.adapters.deterministic import DeterministicMappingAdapter
from ulpf.mapping.registry import MappingRegistry
from ulpf.mapping.models import ApprovalStatus


# ============================================================================
# 1. Public Mappings Catalog Loading & Sources Coverage
# ============================================================================

def test_public_file_adapter_loads_all_source_catalogs() -> None:
    """Test PublicFileMappingAdapter loads windows, sysmon, linux, zeek, suricata, and cloud catalogs."""
    adapter = PublicFileMappingAdapter()
    mappings = adapter.load_mappings()

    assert len(mappings) >= 30

    sources = adapter.supported_sources
    assert "windows_security" in sources
    assert "microsoft_sysmon" in sources
    assert "linux_auditd" in sources
    assert "zeek_conn" in sources
    assert "suricata_eve" in sources
    assert "aws_cloudtrail" in sources
    assert "gcp_audit" in sources
    assert "azure_activity" in sources


# ============================================================================
# 2. Metadata, Upstream Source, Version, License & Provenance Verification
# ============================================================================

def test_public_mappings_have_valid_upstream_attribution_and_license() -> None:
    """Test that all imported public mappings contain upstream source, version, license, and provenance."""
    adapter = PublicFileMappingAdapter()
    mappings = adapter.load_mappings()

    for rec in mappings:
        assert rec.source != ""
        assert rec.vendor != ""
        assert rec.source_field != ""
        assert rec.semantic_concept != ""
        assert rec.ocsf_target != ""
        assert rec.version == "1.1.0"
        assert rec.provenance != ""
        assert rec.approval_status == ApprovalStatus.APPROVED

        # Metadata checks
        meta = rec.metadata
        assert "upstream_source" in meta
        assert meta["upstream_source"].startswith("http")
        assert "license" in meta
        assert meta["license"] in ("Apache-2.0", "MIT", "BSD-3-Clause", "GPL-2.0-or-later", "GPL-3.0", "Proprietary", "Custom")
        assert "catalog_file" in meta


# ============================================================================
# 3. OCSF v1.1.0 Compatibility Validation
# ============================================================================

def test_public_mappings_ocsf_schema_compatibility() -> None:
    """Test validating public mappings against pinned OCSF v1.1.0 class definitions."""
    adapter = PublicFileMappingAdapter()
    report = adapter.validate_compatibility()

    assert report["is_valid"] is True
    assert report["error_count"] == 0
    assert report["total_mappings"] >= 30
    assert len(report["sources"]) >= 8


# ============================================================================
# 4. Zeek & Suricata Network Mappings
# ============================================================================

def test_zeek_and_suricata_network_mappings() -> None:
    """Test Zeek and Suricata network field mappings to OCSF 4001 Network Activity."""
    registry = MappingRegistry()

    # 1. Zeek conn.log
    zeek_src = registry.lookup("zeek_conn", "id.orig_h")
    assert zeek_src is not None
    assert zeek_src.semantic_concept == "source_ip"
    assert zeek_src.ocsf_target == "src_endpoint.ip"

    zeek_dst_port = registry.lookup("zeek_conn", "id.resp_p")
    assert zeek_dst_port is not None
    assert zeek_dst_port.semantic_concept == "destination_port"
    assert zeek_dst_port.ocsf_target == "dst_endpoint.port"

    # 2. Suricata EVE JSON
    suri_dest = registry.lookup("suricata_eve", "dest_ip")
    assert suri_dest is not None
    assert suri_dest.semantic_concept == "destination_ip"
    assert suri_dest.ocsf_target == "dst_endpoint.ip"

    suri_proto = registry.lookup("suricata_eve", "proto")
    assert suri_proto is not None
    assert suri_proto.ocsf_target == "connection_info.protocol_name"


# ============================================================================
# 5. Cloud Platform Mappings (AWS, GCP, Azure)
# ============================================================================

def test_cloud_platform_mappings() -> None:
    """Test AWS CloudTrail, GCP Audit, and Azure Activity mappings."""
    registry = MappingRegistry()

    # AWS CloudTrail
    aws_user = registry.lookup("aws_cloudtrail", "userIdentity.userName")
    assert aws_user is not None
    assert aws_user.semantic_concept == "username"
    assert aws_user.ocsf_target == "user.name"

    # GCP Audit
    gcp_ip = registry.lookup("gcp_audit", "protoPayload.requestMetadata.callerIp")
    assert gcp_ip is not None
    assert gcp_ip.semantic_concept == "source_ip"
    assert gcp_ip.ocsf_target == "src_endpoint.ip"

    # Azure Activity
    azure_caller = registry.lookup("azure_activity", "caller")
    assert azure_caller is not None
    assert azure_caller.semantic_concept == "username"
    assert azure_caller.ocsf_target == "user.name"


# ============================================================================
# 6. Adapter Pluggability & Registry Multi-Adapter Validation
# ============================================================================

def test_mapping_registry_adapter_registration_and_validation() -> None:
    """Test registering adapters and validating all adapters through MappingRegistry."""
    registry = MappingRegistry()

    adapters = registry.list_adapters()
    assert "public_file_mapping_adapter" in adapters
    assert "ossem_mapping_adapter" in adapters
    assert "deterministic_mapping_adapter" in adapters

    val_summary = registry.validate_all_adapters()
    assert val_summary["is_valid"] is True
    assert val_summary["total_adapters"] == 3
    assert val_summary["total_mappings"] > 40
