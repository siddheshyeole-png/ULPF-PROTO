"""Comprehensive integration tests for ULPF single-command unified process CLI and API workflow."""

import json
from pathlib import Path
import pytest
from typer.testing import CliRunner
from fastapi.testclient import TestClient

from ulpf.cli.main import app as cli_app
from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.core.pipeline.processor import ProcessingPipelineEngine
from ulpf.services.api.server import create_app
from ulpf.storage.duckdb.adapter import DuckDBStorage

runner = CliRunner()


@pytest.fixture
def test_demo_dir(tmp_path: Path):
    """Create temporary demo directory with varied log formats."""
    demo = tmp_path / "demo"
    demo.mkdir()

    # 1. JSON
    (demo / "application.json").write_text(
        '{"timestamp": "2026-08-31T20:15:30Z", "src_ip": "10.0.0.1", "action": "LOGIN", "status": "SUCCESS"}\n'
        '{"timestamp": "2026-08-31T20:15:35Z", "src_ip": "10.0.0.2", "action": "EXPORT", "status": "SUCCESS"}\n',
        encoding="utf-8",
    )

    # 2. Syslog
    (demo / "auth_syslog.log").write_text(
        "Jun 14 15:16:01 combo sshd[24580]: Accepted password for root from 192.168.1.50 port 54321 ssh2\n"
        "Jun 14 15:16:02 combo sshd[24581]: Failed password for invalid user admin from 10.0.0.99 port 54322 ssh2\n",
        encoding="utf-8",
    )

    # 3. CEF
    (demo / "firewall_cef.log").write_text(
        "CEF:0|CheckPoint|VPN-1|1.0|Logon|User Logon Succeeded|3|src=192.168.1.100 dst=10.0.0.1 spt=49152 dpt=443 act=allow\n",
        encoding="utf-8",
    )

    # 4. Apache
    (demo / "web_access.log").write_text(
        '198.51.100.1 - jsmith [23/Jun/2026:14:32:10 +0000] "GET /index.html HTTP/1.1" 200 4523 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )

    # 5. Unknown
    (demo / "unknown.log").write_text(
        "~~~UNKNOWN_SYS_FORMAT~~~ HEX:0x99482711 ALPHA:992019 STATE:UNSET_BLOCK\n",
        encoding="utf-8",
    )

    return demo


def test_cli_process_single_json(test_demo_dir: Path):
    file_p = test_demo_dir / "application.json"
    result = runner.invoke(cli_app, ["process", str(file_p)])
    assert result.exit_code == 0
    assert "ULPF Processing" in result.output
    assert "Detecting format" in result.output
    assert "PROCESSING COMPLETE" in result.output
    assert "SUCCESS" in result.output


def test_cli_process_single_syslog(test_demo_dir: Path):
    file_p = test_demo_dir / "auth_syslog.log"
    result = runner.invoke(cli_app, ["process", str(file_p)])
    assert result.exit_code == 0
    assert "Detected: Syslog" in result.output
    assert "Normalized events  : 2" in result.output
    assert "SUCCESS" in result.output


def test_cli_process_single_cef(test_demo_dir: Path):
    file_p = test_demo_dir / "firewall_cef.log"
    result = runner.invoke(cli_app, ["process", str(file_p)])
    assert result.exit_code == 0
    assert "Detected: Cef" in result.output
    assert "Normalized events  : 1" in result.output


def test_cli_process_single_apache(test_demo_dir: Path):
    file_p = test_demo_dir / "web_access.log"
    result = runner.invoke(cli_app, ["process", str(file_p)])
    assert result.exit_code == 0
    assert "Detected: Apache" in result.output
    assert "Normalized events  : 1" in result.output


def test_cli_process_batch_directory(test_demo_dir: Path):
    result = runner.invoke(cli_app, ["process", str(test_demo_dir)])
    assert result.exit_code == 0
    assert "ULPF Batch Processing" in result.output
    assert "TOTAL" in result.output
    assert "Files processed : 5" in result.output
    assert "Events           : 7" in result.output


def test_cli_process_json_output(test_demo_dir: Path):
    file_p = test_demo_dir / "application.json"
    result = runner.invoke(cli_app, ["process", str(file_p), "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["success"] is True
    assert data["detected_format"] == "json"
    assert data["events_received"] == 2
    assert data["events_normalized"] == 2
    assert "sample_event" in data


def test_cli_process_dry_run(test_demo_dir: Path):
    file_p = test_demo_dir / "application.json"
    result = runner.invoke(cli_app, ["process", str(file_p), "--dry-run"])
    assert result.exit_code == 0
    assert "Dry-run (transient)" in result.output
    assert "SUCCESS" in result.output


def test_cli_process_verbose(test_demo_dir: Path):
    file_p = test_demo_dir / "application.json"
    result = runner.invoke(cli_app, ["process", str(file_p), "--verbose"])
    assert result.exit_code == 0
    assert "VERBOSE STAGE DIAGNOSTICS" in result.output
    assert "Throughput" in result.output


def test_cli_process_output_export(test_demo_dir: Path, tmp_path: Path):
    file_p = test_demo_dir / "application.json"
    out_file = tmp_path / "exported.json"
    result = runner.invoke(cli_app, ["process", str(file_p), "--output", str(out_file)])
    assert result.exit_code == 0
    assert out_file.exists()
    assert out_file.stat().st_size > 0


def test_cli_process_missing_file():
    result = runner.invoke(cli_app, ["process", "non_existent_file.log"])
    assert result.exit_code == 1
    assert "does not exist" in result.output


def test_api_process_endpoint():
    storage = DuckDBStorage(":memory:")
    pipeline = ULPFPipeline(storage=storage)
    app = create_app(pipeline=pipeline, storage=storage)
    client = TestClient(app)

    # 1. Test POST /api/v1/process with log line
    res = client.post(
        "/api/v1/process",
        json={
            "input": '{"timestamp": "2026-08-31T20:15:30Z", "src_ip": "10.0.0.1", "action": "LOGIN", "status": "SUCCESS"}',
            "source": "api_test",
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["success"] is True
    assert data["detected_format"] == "json"
    assert data["events_normalized"] == 1

    # 2. Test /api/v1/events/{id}/lineage endpoint
    event_id = data["sample_event"]["metadata"]["product"]["name"]
    res_list = client.get("/api/v1/events")
    assert res_list.status_code == 200
    events = res_list.json()["events"]
    assert len(events) >= 1
    raw_id = events[0]["raw_id"]

    res_lin = client.get(f"/api/v1/events/{raw_id}/lineage")
    assert res_lin.status_code == 200
    data_lin = res_lin.json()
    assert data_lin["raw_event_id"] == raw_id
    assert data_lin["integrity_verified"] is True
