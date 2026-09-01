"""Unit tests for ULPF Mapping Registry (Source Field -> Semantic Concept -> OCSF Target)."""

import pytest
from ulpf.core.exceptions import MappingError
from ulpf.mapping.models import (
    ApprovalStatus,
    FieldMappingRecord,
    FieldMappingSuggestion,
    MappingAuditEvent,
)
from ulpf.mapping.registry import MappingRegistry, CONCEPT_TO_OCSF_DEFAULT


# ============================================================================
# 1. Lookup Tests
# ============================================================================

def test_mapping_registry_lookup_approved_mapping() -> None:
    """Test lookup of preloaded approved public mappings."""
    registry = MappingRegistry()

    # Palo Alto PAN-OS src -> source_ip -> src_endpoint.ip
    rec_src = registry.lookup("paloalto_panos", "src")
    assert rec_src is not None
    assert rec_src.source == "paloalto_panos"
    assert rec_src.source_field == "src"
    assert rec_src.semantic_concept == "source_ip"
    assert rec_src.ocsf_target == "src_endpoint.ip"
    assert rec_src.approval_status == ApprovalStatus.APPROVED

    # AWS CloudTrail userName -> username -> user.name
    rec_user = registry.lookup("aws_cloudtrail", "userIdentity.userName")
    assert rec_user is not None
    assert rec_user.semantic_concept == "username"
    assert rec_user.ocsf_target == "user.name"

    # Non-existent field returns None
    assert registry.lookup("unknown_source", "non_existent_field_123") is None


# ============================================================================
# 2. Search Tests
# ============================================================================

def test_mapping_registry_search_and_filter() -> None:
    """Test searching mappings by query, source, vendor, concept, and status."""
    registry = MappingRegistry()

    # Search by vendor
    palo_results = registry.search(vendor="Palo Alto Networks")
    assert len(palo_results) >= 5
    assert all(r.vendor == "Palo Alto Networks" for r in palo_results)

    # Search by semantic concept
    ip_results = registry.search(semantic_concept="source_ip")
    assert len(ip_results) >= 2
    assert all(r.semantic_concept == "source_ip" for r in ip_results)

    # Search by generic query substring
    user_results = registry.search(query="username")
    assert len(user_results) >= 1
    assert any(r.semantic_concept == "username" for r in user_results)


# ============================================================================
# 3. Multi-Provider Suggestions Tests
# ============================================================================

def test_mapping_registry_suggest_across_providers() -> None:
    """Test suggestion engine querying approved, OSSEM, deterministic, and public tiers."""
    registry = MappingRegistry()

    # 1. Test suggestion for Windows Security TargetUserName
    suggs_win = registry.suggest("windows_security", "TargetUserName")
    assert len(suggs_win) >= 1
    top_sugg = suggs_win[0]
    assert top_sugg.semantic_concept == "username"
    assert top_sugg.ocsf_target == "user.name"

    # 2. Test suggestion for generic syslog/firewall field 'spt'
    suggs_spt = registry.suggest("generic_firewall", "spt")
    assert len(suggs_spt) >= 1
    assert any(s.semantic_concept == "source_port" for s in suggs_spt)

    # 3. Test suggestion for OSSEM known field 'Image' (Sysmon Process Path)
    suggs_img = registry.suggest("microsoft_sysmon", "Image")
    assert len(suggs_img) >= 1
    assert any(s.provider in ("previously_approved", "ossem", "deterministic", "public_template") for s in suggs_img)


# ============================================================================
# 4. Lifecycle: Create -> Approve -> Reject Tests
# ============================================================================

def test_mapping_registry_lifecycle_create_approve_reject() -> None:
    """Test lifecycle transitions from draft to approved and rejected with audit trail."""
    registry = MappingRegistry()

    # 1. Create a draft mapping
    draft = registry.create(
        {
            "source": "crowdstrike_falcon",
            "vendor": "CrowdStrike",
            "source_field": "AgentIdString",
            "semantic_concept": "device",
            "ocsf_target": "device.hostname",
            "method": "manual_entry",
            "confidence": 0.9,
            "provenance": "analyst_review_batch1",
        },
        actor="analyst_alice",
    )
    assert draft.approval_status == ApprovalStatus.DRAFT
    assert len(draft.audit_trail) == 1
    assert draft.audit_trail[0].action == "create"
    assert draft.audit_trail[0].actor == "analyst_alice"

    # 2. Approve the mapping
    approved = registry.approve(draft.mapping_id, actor="lead_admin", note="Verified with CrowdStrike API docs")
    assert approved.approval_status == ApprovalStatus.APPROVED
    assert len(approved.audit_trail) == 2
    assert approved.audit_trail[1].action == "approve"
    assert approved.audit_trail[1].actor == "lead_admin"

    # Lookup finds the newly approved mapping
    looked_up = registry.lookup("crowdstrike_falcon", "AgentIdString")
    assert looked_up is not None
    assert looked_up.mapping_id == draft.mapping_id

    # 3. Create another draft and reject it
    draft2 = registry.create(
        {
            "source": "custom_app",
            "source_field": "bad_field",
            "semantic_concept": "username",
            "ocsf_target": "user.name",
        },
        actor="system",
    )
    rejected = registry.reject(draft2.mapping_id, actor="lead_admin", reason="Incorrect field semantics")
    assert rejected.approval_status == ApprovalStatus.REJECTED
    assert rejected.audit_trail[-1].action == "reject"
    assert "Incorrect field" in rejected.audit_trail[-1].note

    # Lookup does NOT return rejected mapping by default
    assert registry.lookup("custom_app", "bad_field") is None


# ============================================================================
# 5. Guard Against Silent Overwrite Tests
# ============================================================================

def test_mapping_registry_prevents_silent_overwrite_of_approved_mappings() -> None:
    """Test that creating a duplicate approved mapping or silently updating critical fields raises MappingError."""
    registry = MappingRegistry()

    # 1. Attempting to create an existing approved mapping raises error
    with pytest.raises(MappingError, match="Active approved mapping already exists"):
        registry.create(
            {
                "source": "paloalto_panos",
                "source_field": "src",
                "semantic_concept": "source_ip",
                "ocsf_target": "src_endpoint.ip",
                "approval_status": ApprovalStatus.APPROVED,
            }
        )

    # 2. Attempting to modify critical fields on approved mapping without versioning raises error
    approved = registry.lookup("paloalto_panos", "src")
    assert approved is not None

    with pytest.raises(MappingError, match="Cannot silently modify approved mapping"):
        registry.update(
            approved.mapping_id,
            {"semantic_concept": "destination_ip"},  # critical field change
            actor="attacker",
        )


# ============================================================================
# 6. Versioning and Lineage Tests
# ============================================================================

def test_mapping_registry_versioning_creates_new_revision() -> None:
    """Test versioning an approved mapping creates a new version, deprecating the old."""
    registry = MappingRegistry()

    # Create & approve base mapping v1.0.0
    rec = registry.create(
        {
            "source": "fortinet_fortigate",
            "vendor": "Fortinet",
            "source_field": "srcip",
            "semantic_concept": "source_ip",
            "ocsf_target": "src_endpoint.ip",
            "version": "1.0.0",
        }
    )
    registry.approve(rec.mapping_id, actor="admin")

    # Create new version v1.1.0 with updated confidence and target
    new_v = registry.version(
        mapping_id=rec.mapping_id,
        new_version="1.1.0",
        updates={"confidence": 0.99, "metadata": {"refined_by": "qa_team"}},
        actor="analyst_bob",
        deprecate_old=True,
    )

    assert new_v.version == "1.1.0"
    assert new_v.confidence == 0.99
    assert new_v.approval_status == ApprovalStatus.DRAFT
    assert new_v.metadata["previous_mapping_id"] == rec.mapping_id
    assert new_v.metadata["previous_version"] == "1.0.0"

    # Old mapping is deprecated
    old_rec = registry._mappings[rec.mapping_id]
    assert old_rec.approval_status == ApprovalStatus.DEPRECATED
    assert old_rec.is_active is False

    # Check audit events
    audits = new_v.audit_trail
    assert any(a.action == "version" for a in audits)


# ============================================================================
# 7. Comprehensive Audit Trail Tests
# ============================================================================

def test_mapping_registry_global_and_record_audit_trails() -> None:
    """Test that every lifecycle operation logs an audit event with state snapshot."""
    registry = MappingRegistry()

    rec = registry.create(
        {
            "source": "cisco_asa",
            "vendor": "Cisco",
            "source_field": "src_ip_addr",
            "semantic_concept": "source_ip",
            "ocsf_target": "src_endpoint.ip",
        },
        actor="system",
    )
    registry.approve(rec.mapping_id, actor="admin_alice", note="Initial compliance sign-off")
    registry.update(rec.mapping_id, {"metadata": {"reviewed": True}}, actor="admin_alice", allow_approved_mutation=True)

    # Check mapping audit trail
    mapping_audits = registry.get_audit_trail(rec.mapping_id)
    assert len(mapping_audits) == 3
    actions = [a.action for a in mapping_audits]
    assert actions == ["create", "approve", "update"]
    assert mapping_audits[1].actor == "admin_alice"
    assert mapping_audits[1].note == "Initial compliance sign-off"

    # Check global audit trail
    global_audits = registry.get_audit_trail()
    assert len(global_audits) >= 3
