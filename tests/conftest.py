"""Test fixtures for ULPF framework test suite."""

from pathlib import Path
from typing import Iterator
import pytest

from ulpf.core.config.settings import ULPFSettings, reset_settings
from ulpf.core.models.event import RawLogRecord
from ulpf.storage.duckdb.adapter import DuckDBStorageAdapter


@pytest.fixture(autouse=True)
def clean_settings() -> Iterator[None]:
    """Reset cached settings before and after each test."""
    reset_settings()
    yield
    reset_settings()


@pytest.fixture
def test_settings(tmp_path: Path) -> ULPFSettings:
    """Provide isolated test settings with temporary directory paths."""
    return ULPFSettings(
        environment="testing",
        storage_dir=tmp_path / "data",
        duckdb_path=tmp_path / "data" / "test.duckdb",
        ocsf_schema_dir=tmp_path / "schemas" / "ocsf",
        ossem_data_dir=tmp_path / "schemas" / "ossem",
        log_level="DEBUG",
        in_memory_storage=True,
    )


@pytest.fixture
def memory_duckdb() -> Iterator[DuckDBStorageAdapter]:
    """Provide an initialized in-memory DuckDB storage adapter."""
    adapter = DuckDBStorageAdapter(db_path=":memory:")
    adapter.initialize()
    yield adapter
    adapter.close()


@pytest.fixture
def sample_raw_record() -> RawLogRecord:
    """Provide a sample raw log record."""
    return RawLogRecord(
        raw_content="Aug 31 20:00:00 auth-srv sshd[1234]: Accepted publickey for admin from 192.168.1.50 port 54321 ssh2",
        source_uri="/var/log/auth.log",
        metadata={"host": "auth-srv", "facility": "auth"},
    )
