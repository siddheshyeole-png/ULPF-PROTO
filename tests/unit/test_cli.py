"""Unit tests for ULPF command-line interface."""

import json
from pathlib import Path
from typer.testing import CliRunner
from ulpf import __framework_name__, __version__
from ulpf.cli.main import app

runner = CliRunner()


def test_cli_help() -> None:
    """Test `ulpf --help` outputs description and subcommands."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert __framework_name__ in result.output
    assert "version" in result.output
    assert "doctor" in result.output


def test_cli_no_args_shows_help() -> None:
    """Test invoking `ulpf` without arguments displays help."""
    result = runner.invoke(app, [])
    # Typer no_args_is_help=True returns code 0 or 2 depending on version
    assert "Usage:" in result.output or "ulpf" in result.output


def test_cli_version() -> None:
    """Test `ulpf version` command output."""
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert __version__ in result.output
    assert __framework_name__ in result.output


def test_cli_version_json() -> None:
    """Test `ulpf version --json` produces valid JSON."""
    result = runner.invoke(app, ["version", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["name"] == __framework_name__
    assert data["version"] == __version__
    assert "python_version" in data


def test_cli_doctor() -> None:
    """Test `ulpf doctor` runs and prints diagnostic table."""
    result = runner.invoke(app, ["doctor"])
    assert result.exit_code == 0
    assert "ULPF System Diagnostics" in result.output
    assert "Python Runtime" in result.output
    assert "DuckDB Engine" in result.output


def test_cli_doctor_json() -> None:
    """Test `ulpf doctor --json` outputs valid structured report."""
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["framework_name"] == __framework_name__
    assert data["framework_version"] == __version__
    assert isinstance(data["items"], list)
    assert any(item["name"] == "Python Runtime" for item in data["items"])
    assert any(item["name"] == "DuckDB Engine" for item in data["items"])


def test_cli_sources() -> None:
    """Test `ulpf sources` displays sources and mappings catalog."""
    result = runner.invoke(app, ["sources"])
    assert result.exit_code == 0
    assert "ULPF Log Sources & Mappings Catalog" in result.output
    assert "Windows" in result.output
    assert "Linux" in result.output


def test_cli_detect_file() -> None:
    """Test `ulpf detect` on an existing sample log file."""
    result = runner.invoke(app, ["detect", "datasets/samples/openssh.log"])
    assert result.exit_code == 0
    assert "ULPF Format Detection Analysis" in result.output
    assert "SYSLOG" in result.output


def test_cli_detect_missing_file() -> None:
    """Test `ulpf detect` on a non-existent log file."""
    result = runner.invoke(app, ["detect", "non_existent_sample.log"])
    assert result.exit_code == 1
    assert "does not exist" in result.output


def test_cli_parse_file() -> None:
    """Test `ulpf parse` executes pipeline on sample log file."""
    result = runner.invoke(app, ["parse", "linux.log"])
    assert result.exit_code == 0
    assert "ULPF Structured Parsing & OCSF Normalization" in result.output
    assert "Extracted Fields" in result.output
    assert "Normalized OCSF Event" in result.output


def test_cli_parse_json() -> None:
    """Test `ulpf parse --json` outputs structured JSON."""
    result = runner.invoke(app, ["parse", "openssh.log", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["status"] == "success"
    assert "extracted_fields" in data
    assert "ocsf_event" in data


def test_cli_sources_json() -> None:
    """Test `ulpf sources --json` outputs structured sources catalog."""
    result = runner.invoke(app, ["sources", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "builtin_sources" in data
    assert any(s["source"] == "linux" for s in data["builtin_sources"])


def test_cli_process_file(tmp_path: Path) -> None:
    """Test `ulpf process` ingests full file into DuckDB."""
    db_file = tmp_path / "test_proc.duckdb"
    result = runner.invoke(app, ["process", "linux.log", "--db-path", str(db_file)])
    assert result.exit_code == 0
    assert "ULPF Processing" in result.output
    assert "PROCESSING COMPLETE" in result.output
    assert db_file.exists()


def test_cli_process_json(tmp_path: Path) -> None:
    """Test `ulpf process --json` outputs complete 8-stage breakdown."""
    db_file = tmp_path / "test_proc_json.duckdb"
    result = runner.invoke(app, ["process", "windows.log", "--db-path", str(db_file), "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["status"] in ("completed", "success")
    assert data["total_events"] > 0
    assert "stages" in data
    for stage_name in [
        "input_ingest",
        "detection",
        "parser",
        "semantic_mapping",
        "ocsf_normalization",
        "validation",
        "storage",
        "lineage",
    ]:
        assert stage_name in data["stages"]
        assert data["stages"][stage_name]["rate"] == 1.0


def test_cli_process_with_export(tmp_path: Path) -> None:
    """Test `ulpf process` with --output export."""
    out_file = tmp_path / "exported.json"
    result = runner.invoke(
        app,
        ["process", "windows.log", "--db-path", ":memory:", "--output", str(out_file)],
    )
    assert result.exit_code == 0
    assert "Exported" in result.output
    assert out_file.exists()
    assert out_file.stat().st_size > 0


def test_cli_onboard(tmp_path: Path) -> None:
    """Test `ulpf onboard` with auto-approval and custom output."""
    cfg_file = tmp_path / "test_onboard_cfg.json"
    result = runner.invoke(
        app,
        [
            "onboard",
            "--source",
            "cli_test_device",
            "--sample",
            "datasets/samples/unknown.log",
            "--auto-approve",
            "--output",
            str(cfg_file),
        ],
    )
    assert result.exit_code == 0
    assert "Onboarding Complete" in result.output
    assert cfg_file.exists()


def test_cli_onboard_json() -> None:
    """Test `ulpf onboard --json` outputs session JSON."""
    result = runner.invoke(
        app,
        [
            "onboard",
            "--source",
            "cli_test_json_device",
            "--sample",
            "datasets/samples/unknown.log",
            "--auto-approve",
            "--json",
        ],
    )
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert data["source_name"] == "cli_test_json_device"
    assert data["state"] == "ACTIVE"


def test_cli_lineage(tmp_path: Path) -> None:
    """Test `ulpf lineage` traces transformation chain."""
    db_file = tmp_path / "test_lineage.duckdb"
    # First ingest an event
    proc_res = runner.invoke(app, ["process", "linux.log", "--limit", "1", "--db-path", str(db_file)])
    assert proc_res.exit_code == 0

    # Then trace lineage
    lin_res = runner.invoke(app, ["lineage", "latest", "--db", str(db_file)])
    assert lin_res.exit_code == 0
    assert "ULPF End-to-End Event Transformation Lineage" in lin_res.output
    assert "Transformation Chain" in lin_res.output
    assert "RAW" in lin_res.output


def test_cli_lineage_json(tmp_path: Path) -> None:
    """Test `ulpf lineage --json` outputs structured lineage audit."""
    db_file = tmp_path / "test_lineage_json.duckdb"
    # Ingest event
    runner.invoke(app, ["process", "linux.log", "--limit", "1", "--db-path", str(db_file)])

    # Query lineage as JSON
    lin_res = runner.invoke(app, ["lineage", "latest", "--db", str(db_file), "--json"])
    assert lin_res.exit_code == 0
    data = json.loads(lin_res.output)
    assert data["status"] == "success"
    assert "raw_sha256" in data
    assert "steps" in data
    assert len(data["steps"]) >= 4


def test_cli_benchmark_dataset() -> None:
    """Test `ulpf benchmark -d openssh` empirical measurement."""
    result = runner.invoke(app, ["benchmark", "-d", "openssh"])
    assert result.exit_code == 0
    assert "Empirical Evaluation Measurements" in result.output
    assert "openssh" in result.output


def test_cli_benchmark_json() -> None:
    """Test `ulpf benchmark -d openssh --json` outputs report."""
    result = runner.invoke(app, ["benchmark", "-d", "openssh", "--json"])
    assert result.exit_code == 0
    data = json.loads(result.output)
    assert "total_events" in data
    assert "dataset_metrics" in data
    assert data["overall_parsing_rate"] > 0

