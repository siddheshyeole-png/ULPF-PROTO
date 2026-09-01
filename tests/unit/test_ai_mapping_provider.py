"""Unit tests for optional AI-assisted mapping provider, OCSF schema validation guard, and caching."""

import json
from pathlib import Path
import pytest

from ulpf.mapping.ai.models import (
    AIMappingAlternative,
    AIMappingFieldSuggestion,
    AIMappingInput,
    AIMappingResult,
)
from ulpf.mapping.ai.provider import LocalAIProvider, MappingAIProvider, MockAIProvider
from ulpf.mapping.models import ApprovalStatus
from ulpf.mapping.registry import MappingRegistry
from ulpf.onboarding.engine import OnboardingEngine
from ulpf.onboarding.models import OnboardingState


# ============================================================================
# 1. MockAIProvider Semantic Inference, Evidence & Alternatives
# ============================================================================

def test_mock_ai_provider_generates_meanings_evidence_and_alternatives() -> None:
    """Test MockAIProvider generates semantic explanations, OCSF targets, evidence, warnings, and alternatives."""
    provider = MockAIProvider()
    assert provider.is_available() is True
    assert provider.provider_name == "mock_ai_provider"

    input_payload = AIMappingInput(
        source="custom_firewall",
        vendor="CyberVendor",
        raw_sample="time=2026-08-31T12:00:00Z src_ip=192.168.1.100 spt=54321 user=admin$ exe=powershell.exe custom_tag=vpn_traffic",
        extracted_fields={
            "src_ip": "192.168.1.100",
            "spt": "54321",
            "user": "admin$",
            "exe": "powershell.exe",
            "custom_tag": "vpn_traffic",
        },
    )

    result = provider.suggest_mappings(input_payload)

    assert isinstance(result, AIMappingResult)
    assert result.source == "custom_firewall"
    assert len(result.suggestions) == 5
    assert result.overall_confidence > 0.7
    assert "Inferred" in result.summary

    # 1. Check IP suggestion
    sugg_ip = next(s for s in result.suggestions if s.source_field == "src_ip")
    assert sugg_ip.semantic_concept == "source_ip"
    assert sugg_ip.proposed_ocsf_target == "src_endpoint.ip"
    assert len(sugg_ip.evidence) >= 1
    assert len(sugg_ip.alternatives) >= 1
    assert sugg_ip.is_validated is True

    # 2. Check Port suggestion with high port warning
    sugg_port = next(s for s in result.suggestions if s.source_field == "spt")
    assert sugg_port.semantic_concept == "source_port"
    assert sugg_port.proposed_ocsf_target == "src_endpoint.port"
    assert any("dynamic" in w.lower() or "ephemeral" in w.lower() for w in sugg_port.warnings)

    # 3. Check Username suggestion with machine account warning
    sugg_user = next(s for s in result.suggestions if s.source_field == "user")
    assert sugg_user.semantic_concept == "username"
    assert sugg_user.proposed_ocsf_target == "user.name"
    assert any("machine" in w.lower() or "$" in w for w in sugg_user.warnings)
    assert any(a.ocsf_target == "actor.user.name" for a in sugg_user.alternatives)

    # 4. Check Process suggestion
    sugg_exe = next(s for s in result.suggestions if s.source_field == "exe")
    assert sugg_exe.semantic_concept == "process"
    assert sugg_exe.proposed_ocsf_target == "process.name"


# ============================================================================
# 2. LocalAIProvider Stub & Offline Liveness
# ============================================================================

def test_local_ai_provider_stub_behavior() -> None:
    """Test LocalAIProvider stub configuration, offline liveness check, and fallback inference."""
    local_provider = LocalAIProvider(
        endpoint_url="http://localhost:11434",
        model_name="llama3:latest",
    )

    assert "llama3" in local_provider.provider_name
    # Default offline check returns False without active local server
    assert local_provider.is_available() is False

    # Calling suggest_mappings falls back gracefully without raising exceptions
    input_payload = AIMappingInput(
        source="local_test",
        raw_sample="src_addr=10.0.0.1 user=alice",
        extracted_fields={"src_addr": "10.0.0.1", "user": "alice"},
    )
    result = local_provider.suggest_mappings(input_payload)
    assert result.source == "local_test"
    assert len(result.suggestions) == 2
    assert "llama3" in result.summary


# ============================================================================
# 3. OCSF Schema Validation Guard
# ============================================================================

def test_ai_suggestion_ocsf_schema_validation_guard() -> None:
    """Test that validation flags hallucinated or invalid OCSF targets."""
    provider = MockAIProvider()

    # Create a result with a valid and a hallucinated OCSF target
    res = AIMappingResult(
        source="test_validation",
        provider_name="mock_ai_provider",
        suggestions=[
            AIMappingFieldSuggestion(
                source_field="valid_ip",
                semantic_concept="source_ip",
                proposed_ocsf_target="src_endpoint.ip",
                confidence=0.9,
            ),
            AIMappingFieldSuggestion(
                source_field="hallucinated_field",
                semantic_concept="unknown_concept",
                proposed_ocsf_target="non_existent_root_object.invalid_subpath",
                confidence=0.9,
            ),
        ],
    )

    validated_res = provider.validate_suggestions(res)

    # Valid field
    assert validated_res.suggestions[0].is_validated is True
    assert validated_res.suggestions[0].validation_error is None

    # Hallucinated field
    assert validated_res.suggestions[1].is_validated is False
    assert "Unknown OCSF root attribute" in (validated_res.suggestions[1].validation_error or "")
    assert validated_res.suggestions[1].confidence < 0.9  # Confidence penalized
    assert len(validated_res.suggestions[1].warnings) >= 1


# ============================================================================
# 4. Human Review Enforcement & Caching for Future Events
# ============================================================================

def test_ai_workflow_human_approval_and_registry_caching(tmp_path: Path) -> None:
    """Test full workflow: AI suggests -> Human approves -> Registered & Cached for future events."""
    ai_provider = MockAIProvider()
    engine = OnboardingEngine(ai_provider=ai_provider, sources_dir=tmp_path / "sources")

    sample_log = json.dumps({
        "client_host_ip": "172.16.0.4",
        "service_port": 8443,
        "auth_user": "sec_operator",
    })

    # Step 1: AI generates suggestions
    ai_input = AIMappingInput(
        source="vpn_concentrator",
        raw_sample=sample_log,
        extracted_fields={
            "client_host_ip": "172.16.0.4",
            "service_port": 8443,
            "auth_user": "sec_operator",
        },
    )
    ai_result = ai_provider.suggest_mappings(ai_input)
    assert len(ai_result.suggestions) == 3

    # Step 2: Ingest into onboarding engine in REVIEW state (AI has NOT auto-committed)
    session = engine.analyze_sample(source="vpn_concentrator", sample_input=sample_log)
    assert session.state == OnboardingState.REVIEW

    # Unapproved in registry prior to human approval
    assert engine.mapping_registry.lookup("vpn_concentrator", "client_host_ip") is None

    # Step 3: Human signs off and approves the session
    approved_session = engine.approve_session(session, actor="sec_engineer", auto_save=True)
    assert approved_session.state == OnboardingState.ACTIVE

    # Step 4: Verify MappingRegistry now has approved mappings CACHED
    cached_ip = engine.mapping_registry.lookup("vpn_concentrator", "client_host_ip")
    assert cached_ip is not None
    assert cached_ip.approval_status == ApprovalStatus.APPROVED
    assert cached_ip.semantic_concept == "source_ip"
    assert cached_ip.ocsf_target == "src_endpoint.ip"

    # Step 5: Future log events reuse cached mapping deterministically WITHOUT AI
    cached_lookup = engine.mapping_registry.lookup("vpn_concentrator", "auth_user")
    assert cached_lookup is not None
    assert cached_lookup.semantic_concept == "username"
    assert cached_lookup.ocsf_target == "user.name"


# ============================================================================
# 5. Zero-AI Offline Operation Verification
# ============================================================================

def test_framework_operates_cleanly_without_ai() -> None:
    """Verify that all pipeline and onboarding capabilities work 100% offline without AI."""
    engine = OnboardingEngine()
    sample = json.dumps({"src": "10.0.0.1", "dst": "10.0.0.2", "act": "drop"})

    # Engine analyzes purely deterministically
    session = engine.analyze_sample(source="fw_no_ai", sample_input=sample)
    assert session.state == OnboardingState.REVIEW
    assert session.detected_format == "json"

    approved = engine.approve_session(session, auto_save=False)
    assert approved.state == OnboardingState.ACTIVE
    assert engine.mapping_registry.lookup("fw_no_ai", "src") is not None
