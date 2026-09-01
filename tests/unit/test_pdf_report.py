"""Unit tests for ULPF PDF report generation."""

import pypdf
import pytest
from pathlib import Path
from ulpf.core.pipeline.processor import ProcessingPipelineEngine
from ulpf.reporting.pdf import generate_verification_pdf
from ulpf.storage.duckdb.adapter import DuckDBStorage


@pytest.fixture
def memory_engine() -> ProcessingPipelineEngine:
    return ProcessingPipelineEngine(storage=DuckDBStorage(":memory:"))


def test_generate_verification_pdf_selectorwindow(memory_engine: ProcessingPipelineEngine, tmp_path: Path):
    sample_file = Path("datasets/samples/selectorwindow.log.1")
    report = memory_engine.process_file(sample_file, dry_run=True)
    assert report.is_success
    assert report.events_normalized == 22

    pdf_out = tmp_path / "selectorwindow_report.pdf"
    res_path = generate_verification_pdf(report, output_path=pdf_out, verify_mode=True)
    assert res_path.exists()
    assert res_path.stat().st_size > 5000

    reader = pypdf.PdfReader(str(res_path))
    assert len(reader.pages) > 1

    all_text = "".join(page.extract_text() for page in reader.pages)
    assert "ULPF NORMALIZATION REPORT" in all_text
    assert "ULPF PROCESSING SUMMARY" in all_text
    assert "EVENT #1 of 22" in all_text
    assert "EVENT #22 of 22" in all_text


def test_generate_verification_pdf_windows(memory_engine: ProcessingPipelineEngine, tmp_path: Path):
    sample_file = Path("datasets/samples/windows.log")
    report = memory_engine.process_file(sample_file, dry_run=True)
    assert report.is_success
    assert report.events_normalized == 4

    pdf_out = tmp_path / "windows_report.pdf"
    res_path = generate_verification_pdf(report, output_path=pdf_out)
    assert res_path.exists()

    reader = pypdf.PdfReader(str(res_path))
    all_text = "".join(page.extract_text() for page in reader.pages)
    assert "EVENT #1 of 4" in all_text
    assert "EVENT #4 of 4" in all_text
