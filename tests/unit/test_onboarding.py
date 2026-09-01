"""Unit tests for ULPF Unknown Source Onboarding subsystem and CLI command."""

import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from ulpf.cli.main import app
from ulpf.onboarding.engine import OnboardingEngine
from ulpf.onboarding.models import OnboardingSession, OnboardingState


# ============================================================================
# 1. State Machine & Lifecycle Transitions Tests
# ============================================================================

def test_onboarding_lifecycle_discovered_analyzing_review_approved_active(tmp_path: Path) -> None:
    """Test standard onboarding state lifecycle transitions to ACTIVE."""
    engine = OnboardingEngine(sources_dir=tmp_path / "sources")

    sample = json.dumps({
        "timestamp": "2026-08-31T12:00:00Z",
        "src_ip": "10.0.0.5",
        "dst_ip": "10.0.0.100",
        "username": "sec_analyst",
        "action": "ALLOW",
    })

    # Step 1: Analyze sample (DISCOVERED -> ANALYZING -> REVIEW)
    session = engine.analyze_sample(source="corp_vpn", sample_input=sample)
    assert session.state == OnboardingState.REVIEW
    assert session.detected_format == "json"
    assert session.format_confidence > 0.8
    assert len(session.candidate_mappings) >= 4

    # Step 2: Approve session (REVIEW -> APPROVED -> ACTIVE)
    approved_session = engine.approve_session(session, actor="sec_lead", auto_save=True)
    assert approved_session.state == OnboardingState.ACTIVE
    assert approved_session.saved_config_path is not None
    assert Path(approved_session.saved_config_path).is_file()

    # Step 3: Verify future events can lookup approved mappings in registry
    rec_ip = engine.mapping_registry.lookup("corp_vpn", "src_ip")
    assert rec_ip is not None
    assert rec_ip.semantic_concept == "source_ip"
    assert rec_ip.ocsf_target == "src_endpoint.ip"


def test_onboarding_lifecycle_rejection() -> None:
    """Test rejecting an onboarding session during human review."""
    engine = OnboardingEngine()
    sample = json.dumps({"garbage_field": "val123"})

    session = engine.analyze_sample(source="bad_source", sample_input=sample)
    assert session.state == OnboardingState.REVIEW

    rejected = engine.reject_session(session, reason="Unparseable noise telemetry")
    assert rejected.state == OnboardingState.REJECTED
    assert "Unparseable" in (rejected.error_message or "")


def test_onboarding_empty_sample_fails() -> None:
    """Test that onboarding empty sample raises error."""
    engine = OnboardingEngine()
    with pytest.raises(Exception):
        engine.analyze_sample(source="empty_source", sample_input="")


# ============================================================================
# 2. Structured Log Onboarding (JSON, Syslog, CEF)
# ============================================================================

def test_onboarding_structured_cef_log(tmp_path: Path) -> None:
    """Test onboarding structured CEF log with native parser selection and candidate ranking."""
    engine = OnboardingEngine(sources_dir=tmp_path / "sources")

    cef_sample = (
        "CEF:0|PaloAlto|PAN-OS|10.0.0|TRAFFIC|traffic allow|3|"
        "src=192.168.1.50 dst=8.8.8.8 spt=54321 dpt=53 proto=udp act=allow"
    )

    session = engine.analyze_sample(source="edge_firewall", sample_input=cef_sample)
    assert session.state == OnboardingState.REVIEW
    assert session.detected_format == "cef"
    assert session.is_unstructured is False

    # Check candidate mappings
    field_names = [c.source_field for c in session.candidate_mappings]
    assert "src" in field_names
    assert "dst" in field_names
    assert "dpt" in field_names

    # Check top candidate for 'src'
    src_cand = next(c for c in session.candidate_mappings if c.source_field == "src")
    assert src_cand.semantic_concept == "source_ip"
    assert src_cand.ocsf_target == "src_endpoint.ip"


# ============================================================================
# 3. Unstructured Log Onboarding (Drain3 Template Mining)
# ============================================================================

def test_onboarding_unstructured_plain_text_with_drain3(tmp_path: Path) -> None:
    """Test onboarding unstructured plain text using Drain3 template mining."""
    engine = OnboardingEngine(sources_dir=tmp_path / "sources")

    plain_log = "Node server-01 kernel: Out of memory: Kill process 1234 (python) score 950 or sacrifice child"

    session = engine.analyze_sample(source="linux_kernel", sample_input=plain_log)
    assert session.state == OnboardingState.REVIEW
    assert session.is_unstructured is True
    assert session.selected_parser == "drain3"
    assert session.drain3_template is not None
    assert len(session.drain3_template) > 0


# ============================================================================
# 4. Reusable Configuration Persistence
# ============================================================================

def test_onboarding_saves_reusable_json_configuration(tmp_path: Path) -> None:
    """Test persisting approved onboarding session to a reusable JSON catalog."""
    config_dir = tmp_path / "configs"
    engine = OnboardingEngine(sources_dir=config_dir)

    sample = json.dumps({
        "userName": "alice_w",
        "src_ip": "192.168.10.5",
        "dst_port": 443,
    })

    session = engine.analyze_sample(source="auth_gateway", sample_input=sample)
    approved = engine.approve_session(session, auto_save=True)

    saved_file = Path(approved.saved_config_path)
    assert saved_file.is_file()

    with open(saved_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data["source"] == "auth_gateway"
    assert data["detected_format"] == "json"
    assert "mappings" in data
    assert len(data["mappings"]) >= 1


# ============================================================================
# 5. CLI Onboard Command Tests
# ============================================================================

def test_cli_onboard_command_auto_approve(tmp_path: Path) -> None:
    """Test invoking 'ulpf onboard' CLI command with --auto-approve."""
    runner = CliRunner()
    sample_file = tmp_path / "sample.json"
    sample_file.write_text(
        json.dumps({"src_ip": "1.1.1.1", "username": "bob", "action": "login"}),
        encoding="utf-8",
    )
    output_cfg = tmp_path / "custom_out.json"

    result = runner.invoke(
        app,
        [
            "onboard",
            "--source",
            "cli_test_source",
            "--sample",
            str(sample_file),
            "--auto-approve",
            "--output",
            str(output_cfg),
        ],
    )

    assert result.exit_code == 0
    assert "ULPF Unknown Source Onboarding Engine" in result.output
    assert "Status: ACTIVE" in result.output
    assert output_cfg.is_file()
