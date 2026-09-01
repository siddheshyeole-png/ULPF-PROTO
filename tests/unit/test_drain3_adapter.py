"""Unit tests for LOGPAI Drain3 template mining integration."""

from pathlib import Path
import pytest
from ulpf.core.interfaces.parser import ParseStatus
from ulpf.core.models.event import RawEvent, ParsedEvent
from ulpf.core.pipeline import ULPFPipeline
from ulpf.parsing.drain3.adapter import Drain3ParserAdapter
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def drain3_adapter() -> Drain3ParserAdapter:
    """Provide a fresh in-memory Drain3 parser adapter."""
    return Drain3ParserAdapter()


# ============================================================================
# 1. New Template & Cluster Creation
# ============================================================================

def test_drain3_creates_new_template_and_cluster(drain3_adapter: Drain3ParserAdapter) -> None:
    """Test mining a new log message creates a cluster with initial template."""
    log = "User admin logged in from 192.168.1.50 port 22"
    raw = RawEvent(raw_payload=log, source_id="auth-log")

    result = drain3_adapter.parse(raw)

    assert result.status == ParseStatus.SUCCESS
    assert result.event is not None
    assert isinstance(result.event, ParsedEvent)
    assert result.event.parser_name == "drain3_parser"

    fields = result.event.extracted_fields
    assert fields["cluster_id"] == 1
    assert fields["cluster_size"] == 1
    assert "User admin logged in from <IP> port 22" in fields["template"]
    assert fields["raw_message"] == log


# ============================================================================
# 2. Existing Template & Cluster Size Increment
# ============================================================================

def test_drain3_matches_existing_template(drain3_adapter: Drain3ParserAdapter) -> None:
    """Test subsequent matching log message increments cluster size."""
    log1 = "User admin logged in from 192.168.1.50 port 22"
    log2 = "User admin logged in from 192.168.1.51 port 22"

    res1 = drain3_adapter.parse(RawEvent(raw_payload=log1))
    res2 = drain3_adapter.parse(RawEvent(raw_payload=log2))

    assert res1.event.extracted_fields["cluster_id"] == res2.event.extracted_fields["cluster_id"]
    assert res2.event.extracted_fields["cluster_size"] == 2


# ============================================================================
# 3. Parameter Change & Generalization
# ============================================================================

def test_drain3_generalizes_template_and_extracts_parameters(drain3_adapter: Drain3ParserAdapter) -> None:
    """Test variable tokens are replaced with <*> and extracted as parameters."""
    log1 = "Accepted publickey for secops from 10.0.0.1 port 22"
    log2 = "Accepted publickey for devops from 10.0.0.2 port 22"
    log3 = "Accepted publickey for root from 10.0.0.3 port 22"

    drain3_adapter.parse(RawEvent(raw_payload=log1))
    drain3_adapter.parse(RawEvent(raw_payload=log2))
    res3 = drain3_adapter.parse(RawEvent(raw_payload=log3))

    fields = res3.event.extracted_fields
    assert "<*>" in fields["template"]
    assert fields["cluster_size"] == 3
    # Extracted parameter should contain the username
    assert len(fields["parameters"]) >= 1
    assert "root" in fields["parameters"]


# ============================================================================
# 4. Persistence & Restart
# ============================================================================

def test_drain3_persistence_and_restart(tmp_path: Path) -> None:
    """Test saving snapshot to disk and reloading in a new adapter instance."""
    persist_file = tmp_path / "drain3_state.bin"

    # Instance 1: Learn templates and save
    adapter1 = Drain3ParserAdapter(persistence_path=persist_file)
    adapter1.parse(RawEvent(raw_payload="Connection closed by 192.168.1.100 port 5432"))
    adapter1.parse(RawEvent(raw_payload="Connection closed by 192.168.1.101 port 5432"))
    adapter1.save_state()

    assert persist_file.exists()

    # Instance 2: Reload state from file
    adapter2 = Drain3ParserAdapter(persistence_path=persist_file)
    adapter2.load_state()

    clusters = adapter2.get_clusters()
    assert len(clusters) >= 1
    assert clusters[0]["size"] == 2
    assert "Connection closed by <IP> port" in clusters[0]["template"]


# ============================================================================
# 5. Inference Mode
# ============================================================================

def test_drain3_inference_mode() -> None:
    """Test inference mode matches existing templates without altering cluster size."""
    adapter = Drain3ParserAdapter(mode="learning")
    adapter.parse(RawEvent(raw_payload="Disk usage on /dev/sda1 is 85 percent"))
    adapter.parse(RawEvent(raw_payload="Disk usage on /dev/sda2 is 85 percent"))

    # Switch to inference mode
    adapter.set_mode("inference")
    assert adapter.mode == "inference"

    # Matching message in inference mode
    infer_res = adapter.parse(RawEvent(raw_payload="Disk usage on /dev/sda3 is 85 percent"))
    assert infer_res.status == ParseStatus.SUCCESS
    assert infer_res.event.metadata["miner_mode"] == "inference"

    # Cluster size must NOT increase in inference mode
    cluster = adapter.get_cluster(infer_res.event.extracted_fields["cluster_id"])
    assert cluster is not None
    assert cluster["size"] == 2

    # Completely unmatched message in inference mode returns failed status
    unmatched_res = adapter.parse(RawEvent(raw_payload="Completely different kernel panic occurred"))
    assert unmatched_res.status == ParseStatus.FAILED


# ============================================================================
# 6. Masking & Cluster Limits
# ============================================================================

def test_drain3_token_masking(drain3_adapter: Drain3ParserAdapter) -> None:
    """Test automatic regex masking of IP addresses and UUIDs."""
    log = "Transaction 12345678-1234-5678-1234-567812345678 from 10.10.10.10 failed"
    result = drain3_adapter.parse(RawEvent(raw_payload=log))

    template = result.event.extracted_fields["template"]
    assert "<IP>" in template
    assert "<UUID>" in template


def test_drain3_max_clusters_limit() -> None:
    """Test configuring max cluster limit."""
    adapter = Drain3ParserAdapter(max_clusters=2, sim_th=0.99)
    adapter.parse(RawEvent(raw_payload="Alpha beta gamma"))
    adapter.parse(RawEvent(raw_payload="Delta epsilon zeta"))
    adapter.parse(RawEvent(raw_payload="Eta theta iota"))

    clusters = adapter.get_clusters()
    assert len(clusters) <= 2


# ============================================================================
# 7. Pipeline Integration: Known Format -> Native vs Unstructured -> Drain3
# ============================================================================

def test_pipeline_routes_unstructured_to_drain3_and_structured_to_native() -> None:
    """Test pipeline sends structured formats to native parsers and unstructured to Drain3."""
    db = DuckDBStorage(db_path=":memory:")
    db.initialize()
    pipeline = ULPFPipeline(storage=db)

    # 1. Structured CEF log -> Should use cef_parser
    cef_log = "CEF:0|Vendor|Product|1.0|100|Event|5|src=10.0.0.1 dst=10.0.0.2"
    cef_result = pipeline.process(cef_log)
    assert cef_result.status == "success"
    assert cef_result.stage_results["parse"].output_summary["parser_name"] == "cef_parser"

    # 2. Unstructured plain text log -> Should use drain3_parser
    plain_log = "Application worker thread 42 timed out waiting for database lock"
    drain_result = pipeline.process(plain_log)
    assert drain_result.status == "success"
    assert drain_result.stage_results["parse"].output_summary["parser_name"] == "drain3_parser"

    # Verify Drain3 ParsedEvent stored in DuckDB
    stored_drain_event = db.get_parsed_event(drain_result.parsed_event_id)
    assert stored_drain_event is not None
    assert stored_drain_event.parser_name == "drain3_parser"
    assert "template" in stored_drain_event.extracted_fields
    assert "cluster_id" in stored_drain_event.extracted_fields

    db.close()
