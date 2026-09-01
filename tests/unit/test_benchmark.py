"""Unit tests for LogHub benchmark evaluation runner, metrics computation, and CLI command."""

import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from ulpf.benchmark.models import BenchmarkMetric, BenchmarkReport
from ulpf.benchmark.runner import BenchmarkRunner
from ulpf.cli.main import app
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def manifest_path() -> Path:
    """Fixture providing path to datasets/manifest.json."""
    path = Path(__file__).resolve().parent.parent.parent / "datasets" / "manifest.json"
    assert path.exists(), f"Manifest file does not exist at {path}"
    return path


# ============================================================================
# 1. Manifest Structure & Integrity Tests
# ============================================================================

def test_manifest_structure_and_datasets(manifest_path: Path) -> None:
    """Verify manifest.json contains valid schemas and references existing sample files."""
    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert data["manifest_version"] == "1.0.0"
    assert "https://github.com/logpai/loghub" in data["source_repository"]
    assert len(data["datasets"]) >= 6

    base_dir = manifest_path.parent.parent
    for d in data["datasets"]:
        assert "dataset_id" in d
        assert "name" in d
        assert "sample_file" in d
        sample_p = base_dir / d["sample_file"]
        assert sample_p.exists(), f"Sample file missing: {sample_p}"
        assert sample_p.stat().st_size > 0


# ============================================================================
# 2. Benchmark Runner Empirical Metrics Computation Tests
# ============================================================================

def test_benchmark_runner_single_dataset(manifest_path: Path) -> None:
    """Test running benchmark on single dataset produces accurate empirical metrics."""
    storage = DuckDBStorage(":memory:")
    runner = BenchmarkRunner(manifest_path=manifest_path, storage=storage)

    metric = runner.run_dataset(
        {
            "dataset_id": "openssh",
            "name": "OpenSSH",
            "sample_file": "datasets/samples/openssh.log",
            "format_hint": "syslog",
        },
        base_dir=manifest_path.parent.parent,
    )

    assert isinstance(metric, BenchmarkMetric)
    assert metric.dataset_id == "openssh"
    assert metric.event_count > 0
    assert metric.parsing_success_rate > 0.0
    assert metric.traceability_rate == 100.0
    assert metric.processing_time_ms > 0.0
    assert metric.throughput_eps > 0.0
    assert metric.unique_templates >= 1


def test_benchmark_runner_run_all(manifest_path: Path) -> None:
    """Test running benchmark on all datasets compiles complete BenchmarkReport."""
    storage = DuckDBStorage(":memory:")
    runner = BenchmarkRunner(manifest_path=manifest_path, storage=storage)

    report = runner.run_all()

    assert isinstance(report, BenchmarkReport)
    assert report.total_events > 0
    assert len(report.dataset_metrics) >= 6
    assert report.overall_throughput_eps > 0.0
    assert report.overall_traceability_rate == 100.0
    assert report.environment_info["duckdb_version"] == "1.5.5"


# ============================================================================
# 3. CLI Benchmark Command Tests
# ============================================================================

def test_cli_benchmark_command_all(tmp_path: Path, manifest_path: Path) -> None:
    """Test CLI command 'ulpf benchmark' executes successfully and saves results."""
    out_file = tmp_path / "test_benchmark_results.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["benchmark", "--manifest", str(manifest_path), "--output", str(out_file)],
    )

    assert result.exit_code == 0
    assert "ULPF LOGPAI LogHub Benchmark Evaluation" in result.output
    assert "Empirical Evaluation Measurements" in result.output
    assert "Saved actual benchmark measurements to" in result.output

    assert out_file.exists()
    content = json.loads(out_file.read_text(encoding="utf-8"))
    assert content["total_events"] > 0
    assert content["overall_throughput_eps"] > 0
    assert len(content["dataset_metrics"]) >= 6
    names = [d["name"] for d in content["dataset_metrics"]]
    assert "OpenSSH" in names
    assert "Linux" in names
    assert "Apache" in names


def test_cli_benchmark_command_single_dataset_filter(tmp_path: Path, manifest_path: Path) -> None:
    """Test CLI command 'ulpf benchmark --dataset windows' runs only selected dataset."""
    out_file = tmp_path / "windows_benchmark_results.json"
    runner = CliRunner()
    result = runner.invoke(
        app,
        ["benchmark", "--manifest", str(manifest_path), "--output", str(out_file), "--dataset", "windows"],
    )

    assert result.exit_code == 0
    assert "ULPF LOGPAI LogHub Benchmark Evaluation" in result.output
    assert "Saved actual benchmark measurements to" in result.output

    content = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(content["dataset_metrics"]) == 1
    assert content["dataset_metrics"][0]["dataset_id"] == "windows"
    assert content["dataset_metrics"][0]["name"] == "Windows"
