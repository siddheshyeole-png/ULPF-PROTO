"""Unit tests for SystemDoctor diagnostics service."""

from pathlib import Path
from ulpf.core.config.settings import ULPFSettings
from ulpf.services.doctor import SystemDoctor, DoctorReport, DiagnosticItem


def test_doctor_python_check() -> None:
    """Test Python diagnostic check."""
    doctor = SystemDoctor()
    item = doctor.check_python()
    assert item.name == "Python Runtime"
    assert item.status in ("available", "warning")
    assert item.version is not None
    assert "platform" in item.details


def test_doctor_duckdb_check() -> None:
    """Test DuckDB diagnostic check."""
    doctor = SystemDoctor()
    item = doctor.check_duckdb()
    assert item.name == "DuckDB Engine"
    assert item.status == "available"
    assert item.version is not None
    assert item.details.get("in_memory_test") == "passed"


def test_doctor_drain3_check() -> None:
    """Test Drain3 diagnostic check."""
    doctor = SystemDoctor()
    item = doctor.check_drain3()
    assert item.name == "Drain3 (Template Mining)"
    assert item.status in ("available", "missing")


def test_doctor_ocsf_schema_missing_and_present(tmp_path: Path) -> None:
    """Test OCSF schema check when missing and when initialized."""
    missing_dir = tmp_path / "nonexistent_ocsf"
    settings = ULPFSettings(ocsf_schema_dir=missing_dir)
    doctor = SystemDoctor(settings)

    item_missing = doctor.check_ocsf_schema()
    assert item_missing.status == "missing"

    # Now create directory with dummy schema file
    missing_dir.mkdir(parents=True)
    (missing_dir / "base_event.json").write_text("{}", encoding="utf-8")
    (missing_dir / "version.json").write_text("1.1.0", encoding="utf-8")

    item_present = doctor.check_ocsf_schema()
    assert item_present.status == "available"
    assert item_present.version == "1.1.0"
    assert item_present.details.get("json_file_count", 0) >= 1


def test_doctor_ossem_missing_and_present(tmp_path: Path) -> None:
    """Test OSSEM data check when missing and when initialized."""
    missing_dir = tmp_path / "nonexistent_ossem"
    settings = ULPFSettings(ossem_data_dir=missing_dir)
    doctor = SystemDoctor(settings)

    item_missing = doctor.check_ossem_data()
    assert item_missing.status == "missing"

    # Now create directory with dummy definition file
    missing_dir.mkdir(parents=True)
    (missing_dir / "authentication.yml").write_text("name: auth", encoding="utf-8")

    item_present = doctor.check_ossem_data()
    assert item_present.status == "available"
    assert item_present.details.get("yaml_file_count", 0) >= 1


def test_doctor_check_all() -> None:
    """Test aggregate check_all produces valid DoctorReport."""
    doctor = SystemDoctor()
    report = doctor.check_all()
    assert isinstance(report, DoctorReport)
    assert report.is_ready is True
    assert len(report.items) == 5
    names = [item.name for item in report.items]
    assert "Python Runtime" in names
    assert "DuckDB Engine" in names
    assert "Drain3 (Template Mining)" in names
    assert "OCSF Local Schema" in names
    assert "OSSEM Knowledge Base" in names
