"""Unit tests for OutputAdapter architecture, retries, dead-letter records, and CLI export command."""

import hashlib
import hmac
import io
import json
from pathlib import Path
from typing import Any
import pytest
from typer.testing import CliRunner

from ulpf.cli.main import app
from ulpf.core.models.event import NormalizedEvent, RawEvent
from ulpf.output import (
    DeadLetterRecord,
    DeliveryResult,
    DeliveryStatus,
    DuckDBOutputAdapter,
    HTTPOutputAdapter,
    JSONFileOutputAdapter,
    NDJSONOutputAdapter,
    WebhookOutputAdapter,
    get_output_adapter,
)
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def sample_normalized_event() -> NormalizedEvent:
    """Fixture providing a standard normalized OCSF v1.1.0 Authentication event."""
    return NormalizedEvent(
        raw_event_id="raw_12345",
        semantic_id="sem_12345",
        payload_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        target_schema="ocsf",
        schema_version="1.1.0",
        class_uid=3002,
        class_name="Authentication",
        category_uid=3,
        normalized_data={
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "severity_id": 1,
            "type_uid": 300201,
            "time": 1725105600,
            "metadata": {"version": "1.1.0", "product": {"name": "ULPF"}},
            "user": {"name": "alice", "type": "Admin"},
            "src_endpoint": {"ip": "192.168.1.50", "port": 51234},
            "dst_endpoint": {"ip": "10.0.0.1", "port": 443},
            "status": "Success",
            "status_id": 1,
        },
    )


# ============================================================================
# 1. DuckDB Output Adapter Tests
# ============================================================================

def test_duckdb_output_adapter_emission(tmp_path: Path, sample_normalized_event: NormalizedEvent) -> None:
    """Test DuckDBOutputAdapter persists normalized event into DuckDB table."""
    db_file = tmp_path / "output_test.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    adapter = DuckDBOutputAdapter(storage=storage)

    result = adapter.emit(sample_normalized_event)

    assert result.status == DeliveryStatus.DELIVERED
    assert result.attempts == 1
    assert result.adapter_name == "duckdb_output_adapter"
    assert result.response_code == 200

    # Verify event stored in database
    retrieved = storage.get_normalized_event(sample_normalized_event.normalized_id)
    assert retrieved is not None
    assert retrieved.class_uid == 3002
    assert retrieved.normalized_data["user"]["name"] == "alice"


# ============================================================================
# 2. NDJSON Output Adapter Tests
# ============================================================================

def test_ndjson_output_adapter_file(tmp_path: Path, sample_normalized_event: NormalizedEvent) -> None:
    """Test NDJSONOutputAdapter writes newline-delimited JSON entries to file."""
    ndjson_file = tmp_path / "events.ndjson"
    adapter = NDJSONOutputAdapter(file_path=ndjson_file)

    res1 = adapter.emit(sample_normalized_event)
    assert res1.status == DeliveryStatus.DELIVERED

    # Write a second event
    second_event = sample_normalized_event.model_copy(update={"normalized_id": "norm_2"})
    second_event.normalized_data["user"]["name"] = "bob"
    res2 = adapter.emit(second_event)
    assert res2.status == DeliveryStatus.DELIVERED

    # Verify file content
    lines = [ln.strip() for ln in ndjson_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) == 2

    row1 = json.loads(lines[0])
    row2 = json.loads(lines[1])
    assert row1["class_uid"] == 3002
    assert row1["user"]["name"] == "alice"
    assert row2["user"]["name"] == "bob"


def test_ndjson_output_adapter_stream(sample_normalized_event: NormalizedEvent) -> None:
    """Test NDJSONOutputAdapter writes directly into an in-memory stream buffer."""
    buf = io.StringIO()
    adapter = NDJSONOutputAdapter(stream=buf)

    adapter.emit(sample_normalized_event)
    output = buf.getvalue()

    assert output.endswith("\n")
    data = json.loads(output.strip())
    assert data["class_uid"] == 3002
    assert data["src_endpoint"]["ip"] == "192.168.1.50"


# ============================================================================
# 3. JSON File Output Adapter Tests
# ============================================================================

def test_json_file_output_adapter_single(tmp_path: Path, sample_normalized_event: NormalizedEvent) -> None:
    """Test JSONFileOutputAdapter exports formatted single JSON object."""
    target_file = tmp_path / "single_event.json"
    adapter = JSONFileOutputAdapter(file_path=target_file, indent=2)

    result = adapter.emit(sample_normalized_event)
    assert result.status == DeliveryStatus.DELIVERED

    content = json.loads(target_file.read_text(encoding="utf-8"))
    assert content["class_uid"] == 3002
    assert content["time"] == 1725105600


def test_json_file_output_adapter_array_append(tmp_path: Path, sample_normalized_event: NormalizedEvent) -> None:
    """Test JSONFileOutputAdapter appends events into a structured JSON array."""
    target_file = tmp_path / "array_events.json"
    adapter = JSONFileOutputAdapter(file_path=target_file, append_as_array=True, indent=2)

    adapter.emit(sample_normalized_event)
    adapter.emit(sample_normalized_event)

    content = json.loads(target_file.read_text(encoding="utf-8"))
    assert isinstance(content, list)
    assert len(content) == 2


# ============================================================================
# 4. HTTP Output Adapter Tests (with Retries and DLQ)
# ============================================================================

def test_http_output_adapter_success(sample_normalized_event: NormalizedEvent) -> None:
    """Test HTTPOutputAdapter delivers payload with custom headers and 200 response."""
    captured_requests: list[dict[str, Any]] = []

    def mock_transport(req: Any, timeout: float) -> tuple[int, bytes]:
        captured_requests.append({
            "url": req.full_url,
            "headers": dict(req.headers),
            "body": json.loads(req.data.decode("utf-8")),
        })
        return 200, b'{"status":"received"}'

    adapter = HTTPOutputAdapter(
        endpoint_url="https://siem-collector.local/api/v1/ocsf",
        headers={"Authorization": "Bearer test-token-123"},
        transport=mock_transport,
    )

    result = adapter.emit(sample_normalized_event)

    assert result.status == DeliveryStatus.DELIVERED
    assert result.attempts == 1
    assert result.response_code == 200
    assert len(captured_requests) == 1
    assert captured_requests[0]["headers"]["Authorization"] == "Bearer test-token-123"
    assert captured_requests[0]["body"]["class_uid"] == 3002


def test_http_output_adapter_retry_and_recover(sample_normalized_event: NormalizedEvent) -> None:
    """Test HTTPOutputAdapter retries upon transient 503 error and succeeds on attempt 2."""
    attempts = 0

    def transient_fail_transport(req: Any, timeout: float) -> tuple[int, bytes]:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return 503, b'{"error":"Service Unavailable"}'
        return 200, b'{"status":"ok"}'

    adapter = HTTPOutputAdapter(
        endpoint_url="https://api.gateway.local/logs",
        max_retries=2,
        initial_backoff_seconds=0.01,
        transport=transient_fail_transport,
    )

    result = adapter.emit(sample_normalized_event)

    assert result.status == DeliveryStatus.DELIVERED
    assert result.attempts == 2
    assert result.response_code == 200
    assert attempts == 2


def test_http_output_adapter_exhaust_retries_dead_letters(sample_normalized_event: NormalizedEvent) -> None:
    """Test HTTPOutputAdapter dead-letters event when retries are completely exhausted."""
    dlq_records: list[DeadLetterRecord] = []

    def always_fail_transport(req: Any, timeout: float) -> tuple[int, bytes]:
        return 500, b'{"error":"Internal Server Error"}'

    adapter = HTTPOutputAdapter(
        endpoint_url="https://api.gateway.local/logs",
        max_retries=2,
        initial_backoff_seconds=0.01,
        transport=always_fail_transport,
        dlq_callback=lambda dlq: dlq_records.append(dlq),
    )

    result = adapter.emit(sample_normalized_event)

    assert result.status == DeliveryStatus.DEAD_LETTERED
    assert result.attempts == 3  # Initial + 2 retries
    assert "HTTP 500 Error" in result.error_message

    assert len(adapter.dead_letters) == 1
    assert len(dlq_records) == 1
    assert dlq_records[0].event_id == sample_normalized_event.event_id
    assert dlq_records[0].payload["class_uid"] == 3002


# ============================================================================
# 5. Webhook Output Adapter Tests
# ============================================================================

def test_webhook_output_adapter_signature_and_headers(sample_normalized_event: NormalizedEvent) -> None:
    """Test WebhookOutputAdapter generates valid HMAC-SHA256 signature header."""
    captured_headers: dict[str, str] = {}
    captured_body_bytes: bytes = b""
    secret_key = "super_secret_webhook_key"

    def mock_webhook_transport(req: Any, timeout: float) -> tuple[int, bytes]:
        nonlocal captured_headers, captured_body_bytes
        captured_headers = dict(req.headers)
        captured_body_bytes = req.data
        return 202, b'{"accepted":true}'

    adapter = WebhookOutputAdapter(
        webhook_url="https://webhook.receiver.internal/events",
        secret=secret_key,
        signature_header="X-ULPF-Signature",
        transport=mock_webhook_transport,
    )

    result = adapter.emit(sample_normalized_event)

    assert result.status == DeliveryStatus.DELIVERED
    assert result.response_code == 202
    assert "X-ulpf-signature" in captured_headers or "X-ULPF-Signature" in captured_headers

    sig_header = captured_headers.get("X-ulpf-signature") or captured_headers.get("X-ULPF-Signature")
    assert sig_header is not None
    assert sig_header.startswith("sha256=")

    # Verify HMAC calculation matches
    expected_hash = hmac.new(
        key=secret_key.encode("utf-8"),
        msg=captured_body_bytes,
        digestmod=hashlib.sha256,
    ).hexdigest()
    assert sig_header == f"sha256={expected_hash}"


# ============================================================================
# 6. Adapter Registry & Factory Tests
# ============================================================================

def test_get_output_adapter_factory(tmp_path: Path) -> None:
    """Test get_output_adapter instantiates correct adapter classes."""
    db_adapter = get_output_adapter("duckdb", db_path=str(tmp_path / "a.duckdb"))
    assert isinstance(db_adapter, DuckDBOutputAdapter)

    ndjson_adapter = get_output_adapter("ndjson", file_path=tmp_path / "b.ndjson")
    assert isinstance(ndjson_adapter, NDJSONOutputAdapter)

    json_adapter = get_output_adapter("json", file_path=tmp_path / "c.json")
    assert isinstance(json_adapter, JSONFileOutputAdapter)

    http_adapter = get_output_adapter("http", endpoint_url="https://localhost:8080")
    assert isinstance(http_adapter, HTTPOutputAdapter)

    webhook_adapter = get_output_adapter("webhook", webhook_url="https://localhost:8080")
    assert isinstance(webhook_adapter, WebhookOutputAdapter)

    with pytest.raises(ValueError, match="Unsupported output format"):
        get_output_adapter("unsupported_format_name")


# ============================================================================
# 7. CLI Export Command Tests
# ============================================================================

def test_cli_export_command_ndjson(tmp_path: Path, sample_normalized_event: NormalizedEvent) -> None:
    """Test CLI command 'ulpf export <event_id> --format ndjson' writes valid NDJSON."""
    db_file = tmp_path / "cli_export.duckdb"
    storage = DuckDBStorage(db_path=str(db_file))
    storage.store_normalized_event(sample_normalized_event)
    storage.close()

    out_file = tmp_path / "exported.ndjson"
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["export", sample_normalized_event.normalized_id, "--format", "ndjson", "--output", str(out_file), "--db", str(db_file)],
    )

    assert result.exit_code == 0
    assert "Event Export Delivery" in result.output
    assert "DELIVERED" in result.output
    assert out_file.exists()

    content = json.loads(out_file.read_text(encoding="utf-8").strip())
    assert content["class_uid"] == 3002
    assert content["user"]["name"] == "alice"


def test_cli_export_command_not_found(tmp_path: Path) -> None:
    """Test CLI command 'ulpf export' exits with code 1 if event is not found."""
    db_file = tmp_path / "empty_export.duckdb"
    runner = CliRunner()
    result = runner.invoke(app, ["export", "non_existent_event_id", "--db", str(db_file)])

    assert result.exit_code == 1
    assert "No normalized OCSF event found" in result.output
