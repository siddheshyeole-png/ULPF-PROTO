"""End-to-End integration tests for Fluent Bit collection, HTTP Ingest API, OCSF normalization, and DuckDB storage."""

import asyncio
import json
from pathlib import Path
from typing import Any
import pytest

from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.services.api.server import create_app, extract_raw_log_items
from ulpf.storage.duckdb.adapter import DuckDBStorage


class ASGIClient:
    """Lightweight ASGI test client that invokes FastAPI apps directly without external dependencies."""

    def __init__(self, app: Any) -> None:
        self.app = app

    def get(self, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        return asyncio.run(self._request("GET", path, headers=headers))

    def post(
        self, path: str, json_data: Any = None, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        return asyncio.run(self._request("POST", path, json_data=json_data, headers=headers))

    async def _request(
        self,
        method: str,
        path: str,
        json_data: Any = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        body_bytes = json.dumps(json_data, ensure_ascii=False).encode("utf-8") if json_data is not None else b""
        req_headers = [(b"content-type", b"application/json")]
        if headers:
            for k, v in headers.items():
                req_headers.append((k.lower().encode("utf-8"), v.encode("utf-8")))

        response_status = [None]
        response_body: list[bytes] = []

        scope = {
            "type": "http",
            "method": method.upper(),
            "path": path,
            "raw_path": path.encode("utf-8"),
            "query_string": b"",
            "headers": req_headers,
        }

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        async def send(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                response_status[0] = message["status"]
            elif message["type"] == "http.response.body":
                response_body.append(message.get("body", b""))

        await self.app(scope, receive, send)

        status_code = response_status[0] or 500
        raw_out = b"".join(response_body).decode("utf-8", errors="ignore")
        try:
            parsed_json = json.loads(raw_out) if raw_out else {}
        except Exception:
            parsed_json = {"raw_text": raw_out}

        return status_code, parsed_json


# ============================================================================
# 1. Fluent Bit Payload Unpacking Unit Tests
# ============================================================================

def test_extract_fluent_bit_timestamped_pairs() -> None:
    """Test unpacking Fluent Bit standard timestamp-record array: [[ts, dict], ...]."""
    payload = [
        [1725105600.123, {"log": '{"timestamp": "2026-08-31T12:00:00Z", "action": "logon", "user": "alice", "status": "success"}'}],
        [1725105601.456, {"message": "Aug 31 12:00:01 srv sshd[10]: Accepted publickey for bob"}],
    ]
    items = extract_raw_log_items(payload)
    assert len(items) == 2
    assert "alice" in items[0][0]
    assert items[0][1]["fluent_bit_time"] == 1725105600.123
    assert "bob" in items[1][0]


def test_extract_fluent_bit_json_objects_list() -> None:
    """Test unpacking list of JSON objects."""
    payload = [
        {"timestamp": "2026-08-31T12:00:00Z", "src_ip": "10.0.0.1", "action": "allow"},
        {"timestamp": "2026-08-31T12:00:01Z", "src_ip": "10.0.0.2", "action": "deny"},
    ]
    items = extract_raw_log_items(payload)
    assert len(items) == 2
    rec1 = json.loads(items[0][0])
    assert rec1["src_ip"] == "10.0.0.1"


def test_extract_raw_string_lines() -> None:
    """Test unpacking multi-line raw log text."""
    raw_text = "Aug 31 12:00:00 srv sshd[1]: Line 1\nAug 31 12:00:01 srv sshd[2]: Line 2\n"
    items = extract_raw_log_items(raw_text)
    assert len(items) == 2
    assert "Line 1" in items[0][0]
    assert "Line 2" in items[1][0]


# ============================================================================
# 2. FastAPI Ingest Server End-to-End Tests
# ============================================================================

def test_api_health_check(tmp_path: Path) -> None:
    """Test /health endpoint returns healthy status and DuckDB diagnostics."""
    db_file = tmp_path / "api_test.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    app = create_app(storage=storage)
    client = ASGIClient(app)

    status_code, data = client.get("/health")
    assert status_code == 200
    assert data["status"] == "healthy"
    assert data["service"] == "ulpf-ingestion-api"


def test_fluent_bit_http_ingest_and_ocsf_normalization(tmp_path: Path) -> None:
    """Test Fluent Bit HTTP POST to /api/v1/ingest processes logs to OCSF and saves in DuckDB."""
    db_file = tmp_path / "fluent_bit_ingest.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    pipeline = ULPFPipeline(storage=storage)
    app = create_app(pipeline=pipeline, storage=storage)
    client = ASGIClient(app)

    # Emulate Fluent Bit batch HTTP output
    fluent_bit_payload = [
        [
            1725105600.0,
            {
                "log": json.dumps({
                    "timestamp": "2026-08-31T12:00:00Z",
                    "src_ip": "192.168.1.50",
                    "src_port": 51234,
                    "dst_ip": "10.0.0.1",
                    "dst_port": 443,
                    "username": "alice",
                    "action": "logon",
                    "status": "success",
                })
            },
        ],
        [
            1725105605.0,
            {
                "log": json.dumps({
                    "timestamp": "2026-08-31T12:00:05Z",
                    "src_ip": "203.0.113.15",
                    "src_port": 41200,
                    "dst_ip": "10.0.0.1",
                    "dst_port": 443,
                    "username": "attacker",
                    "action": "logon",
                    "status": "failure",
                })
            },
        ],
    ]

    status_code, res_data = client.post(
        "/api/v1/ingest",
        json_data=fluent_bit_payload,
        headers={"X-Source-Collector": "fluent-bit-tail-auth"},
    )

    assert status_code == 200
    assert res_data["status"] == "success"
    assert res_data["processed_count"] == 2
    assert len(res_data["event_ids"]) == 2

    # Verify events are normalized into DuckDB
    for raw_id in res_data["event_ids"]:
        norm_events = storage.get_normalized_events_by_raw_id(raw_id)
        assert len(norm_events) >= 1
        norm_event = norm_events[0]
        assert norm_event.class_uid == 3002
        assert norm_event.schema_version == "1.1.0"
        assert norm_event.target_schema == "ocsf"

        # Verify lineage
        lineage = storage.get_lineage(raw_id)
        assert lineage is not None
        stages = [s.stage for s in lineage.steps]
        assert "RAW" in stages
        assert "DETECTION" in stages
        assert "PARSER" in stages
        assert "SEMANTIC_EVENT" in stages
        assert "OCSF" in stages
        assert "VALIDATION" in stages
        assert "STORAGE" in stages


def test_api_get_event_and_lineage_endpoints(tmp_path: Path) -> None:
    """Test /api/v1/events/{id} and /api/v1/lineage/{id} endpoints."""
    db_file = tmp_path / "api_query.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    pipeline = ULPFPipeline(storage=storage)
    app = create_app(pipeline=pipeline, storage=storage)
    client = ASGIClient(app)

    raw_event = RawEvent(
        raw_payload=json.dumps({
            "timestamp": "2026-08-31T12:00:00Z",
            "src_ip": "10.0.0.5",
            "src_port": 54321,
            "dst_ip": "10.0.0.1",
            "dst_port": 443,
            "username": "sec_admin",
            "action": "logon",
            "status": "success",
        }),
        source_id="unit_test_api",
    )
    pipeline.process(raw_event)

    # Test event retrieval endpoint
    status_event, event_data = client.get(f"/api/v1/events/{raw_event.event_id}")
    assert status_event == 200
    assert event_data["class_uid"] == 3002

    # Test lineage retrieval endpoint
    status_lineage, lineage_data = client.get(f"/api/v1/lineage/{raw_event.event_id}")
    assert status_lineage == 200
    assert lineage_data["raw_sha256"] == raw_event.payload_hash


# ============================================================================
# 3. Demonstration: file -> Fluent Bit payload -> ULPF -> OCSF -> DuckDB
# ============================================================================

def test_demonstration_demo_log_file_pipeline(tmp_path: Path) -> None:
    """Demonstrate end-to-end processing of integration demo log files to OCSF in DuckDB."""
    demo_auth_file = Path(__file__).resolve().parent.parent.parent / "integrations" / "fluent-bit" / "demo-logs" / "auth.log"
    assert demo_auth_file.exists(), f"Demo log file not found at {demo_auth_file}"

    db_file = tmp_path / "demo_pipeline.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    pipeline = ULPFPipeline(storage=storage)
    app = create_app(pipeline=pipeline, storage=storage)
    client = ASGIClient(app)

    # Read demo log lines as Fluent Bit tail plugin would read them
    lines = [ln.strip() for ln in demo_auth_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) >= 2

    fluent_bit_records = [[1725105600.0 + idx, {"log": line}] for idx, line in enumerate(lines)]

    status_code, res = client.post(
        "/api/v1/ingest",
        json_data=fluent_bit_records,
        headers={"X-Source-Collector": "fluent-bit-demo-auth"},
    )

    assert status_code == 200
    assert res["status"] == "success"
    assert res["processed_count"] == len(lines)

    # Verify all normalized events in DuckDB
    norm_events = storage.list_normalized_events(limit=50)
    assert len(norm_events) >= 2


# ============================================================================
# 4. Fluent Bit Configuration Files Verification
# ============================================================================

def test_fluent_bit_configuration_files_exist() -> None:
    """Verify that integrations/fluent-bit contains valid configuration files and demo logs."""
    fb_dir = Path(__file__).resolve().parent.parent.parent / "integrations" / "fluent-bit"
    assert fb_dir.exists()

    conf_file = fb_dir / "fluent-bit.conf"
    assert conf_file.exists()
    conf_text = conf_file.read_text(encoding="utf-8")
    assert "[SERVICE]" in conf_text
    assert "[INPUT]" in conf_text
    assert "[OUTPUT]" in conf_text
    assert "/api/v1/ingest" in conf_text

    yaml_file = fb_dir / "fluent-bit.yaml"
    assert yaml_file.exists()
    yaml_text = yaml_file.read_text(encoding="utf-8")
    assert "pipeline:" in yaml_text
    assert "inputs:" in yaml_text
    assert "outputs:" in yaml_text

    parsers_file = fb_dir / "parsers.conf"
    assert parsers_file.exists()

    readme_file = fb_dir / "README.md"
    assert readme_file.exists()
    assert "Fluent Bit Integration for ULPF" in readme_file.read_text(encoding="utf-8")

    demo_dir = fb_dir / "demo-logs"
    assert (demo_dir / "auth.log").exists()
    assert (demo_dir / "network.log").exists()
    assert (demo_dir / "system.log").exists()
