"""Integration test suite for ULPF Operator Console and FastAPI endpoints."""

import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.services.api.server import create_app
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def test_app():
    """Create isolated in-memory FastAPI instance for test suite."""
    storage = DuckDBStorage(db_path=":memory:")
    pipeline = ULPFPipeline(storage=storage)
    app = create_app(pipeline=pipeline, storage=storage, serve_static=True)
    return TestClient(app), storage, pipeline


def test_api_health(test_app):
    client, _, _ = test_app
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert data["service"] in ("ulpf-api", "ulpf-ingestion-api")


def test_api_doctor(test_app):
    client, _, _ = test_app
    res = client.get("/api/v1/doctor")
    assert res.status_code == 200
    data = res.json()
    assert data["framework_name"] == "ULPF"
    assert data["is_ready"] is True
    assert len(data["items"]) >= 4


def test_api_status(test_app):
    client, _, _ = test_app
    res = client.get("/api/v1/status")
    assert res.status_code == 200
    data = res.json()
    assert data["framework_name"] == "ULPF"
    assert "storage" in data
    assert "counts" in data["storage"]
    assert "schemas" in data


def test_api_sources(test_app):
    client, _, _ = test_app
    res = client.get("/api/v1/sources")
    assert res.status_code == 200
    data = res.json()
    assert isinstance(data, list)
    assert len(data) >= 5
    source_ids = [s["source_id"] for s in data]
    assert "linux" in source_ids
    assert "openssh" in source_ids
    assert "apache" in source_ids
    assert "windows" in source_ids


def test_api_onboard_analyze(test_app):
    client, _, _ = test_app
    sample_log = "2026-08-31 22:30:15 [VENDOR-X] src_ip=10.1.2.50 user=jdoe action=DENY"
    res = client.post(
        "/api/v1/onboard/analyze",
        json={"source_name": "vendor-test", "sample_text": sample_log},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["source_name"] == "vendor-test"
    assert "candidate_mappings" in data
    assert "detected_format" in data


def test_api_onboard_approve(test_app, tmp_path):
    client, _, _ = test_app
    res = client.post(
        "/api/v1/onboard/approve",
        json={
            "source_name": "test-approved",
            "approved_mappings": [
                {
                    "source_field": "src_ip",
                    "semantic_concept": "source_ip",
                    "ocsf_target": "src_endpoint.ip",
                    "confidence": 0.95,
                }
            ],
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["source_name"] == "test-approved"

    # Cleanup temporary test source schema
    temp_file = Path("src/ulpf/schemas/mappings/sources/test-approved.json")
    if temp_file.exists():
        temp_file.unlink()


def test_api_events_process_and_list(test_app):
    client, _, _ = test_app
    # 1. Process ad-hoc log
    log_line = "Jun 14 15:16:01 combo sshd[24580]: Accepted password for root from 192.168.1.50 port 54321 ssh2"
    res_proc = client.post(
        "/api/v1/events/process",
        json={"log_text": log_line, "source": "openssh"},
    )
    assert res_proc.status_code == 200
    data_proc = res_proc.json()
    assert data_proc["status"] in ("success", "partial")
    assert "raw_event_id" in data_proc
    assert "payload_hash" in data_proc

    raw_id = data_proc["raw_event_id"]

    # 2. Query event list
    res_list = client.get("/api/v1/events")
    assert res_list.status_code == 200
    data_list = res_list.json()
    assert data_list["total"] >= 1
    assert any(e["raw_id"] == raw_id for e in data_list["events"])

    # 3. Query comparison
    res_comp = client.get(f"/api/v1/events/{raw_id}/comparison")
    assert res_comp.status_code == 200
    data_comp = res_comp.json()
    assert data_comp["raw_event_id"] == raw_id
    assert data_comp["integrity_verified"] is True

    # 4. Query lineage
    res_lin = client.get(f"/api/v1/lineage/{raw_id}")
    assert res_lin.status_code == 200
    data_lin = res_lin.json()
    assert data_lin["raw_event_id"] == raw_id
    assert data_lin["integrity_verified"] is True
    assert len(data_lin["steps"]) >= 4


def test_api_mappings(test_app):
    client, _, _ = test_app
    # List mappings
    res_list = client.get("/api/v1/mappings")
    assert res_list.status_code == 200
    data_list = res_list.json()
    assert isinstance(data_list, list)
    assert len(data_list) > 0

    # Stats
    res_stats = client.get("/api/v1/mappings/stats")
    assert res_stats.status_code == 200
    data_stats = res_stats.json()
    assert data_stats["total_mappings"] > 0

    # Create mapping
    res_create = client.post(
        "/api/v1/mappings",
        json={
            "source": "custom_app",
            "source_field": "remote_host",
            "semantic_concept": "source_ip",
            "ocsf_target": "src_endpoint.ip",
            "confidence": 0.95,
        },
    )
    assert res_create.status_code == 200
    assert res_create.json()["status"] == "success"


def test_api_benchmarks(test_app):
    client, _, _ = test_app
    # Manifest
    res_man = client.get("/api/v1/benchmarks")
    assert res_man.status_code == 200
    data_man = res_man.json()
    assert "datasets" in data_man
    assert len(data_man["datasets"]) >= 5

    # Run openssh benchmark
    res_run = client.post(
        "/api/v1/benchmarks/run",
        json={"dataset_id": "openssh"},
    )
    assert res_run.status_code == 200
    data_run = res_run.json()
    assert data_run["dataset_id"] == "openssh"
    assert data_run["event_count"] > 0
    assert data_run["throughput_eps"] > 0


def test_api_audit_logs(test_app):
    client, _, _ = test_app
    res = client.get("/api/v1/audit/logs")
    assert res.status_code == 200
    data = res.json()
    assert isinstance(data, list)


def test_api_static_console_serving(test_app):
    client, _, _ = test_app
    res = client.get("/")
    assert res.status_code == 200
    assert "<!doctype html>" in res.text.lower() or "ulpf" in res.text.lower()
