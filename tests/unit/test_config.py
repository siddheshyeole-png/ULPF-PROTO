"""Unit tests for configuration management."""

import os
from pathlib import Path
from ulpf.core.config.settings import ULPFSettings, get_settings, reset_settings


def test_default_settings() -> None:
    """Test default configuration values."""
    settings = ULPFSettings()
    assert settings.app_name == "ULPF"
    assert settings.version == "0.1.0"
    assert settings.environment == "development"
    assert settings.log_level == "INFO"
    assert settings.duckdb_path == Path(".ulpf/data/ulpf.duckdb")


def test_env_var_override(monkeypatch) -> None:
    """Test environment variable overrides using ULPF_ prefix."""
    monkeypatch.setenv("ULPF_ENVIRONMENT", "production")
    monkeypatch.setenv("ULPF_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("ULPF_DUCKDB_PATH", "/tmp/custom.duckdb")

    settings = ULPFSettings()
    assert settings.environment == "production"
    assert settings.log_level == "DEBUG"
    assert settings.duckdb_path == Path("/tmp/custom.duckdb")


def test_get_settings_cached() -> None:
    """Test get_settings caching and reset_settings."""
    s1 = get_settings()
    s2 = get_settings()
    assert s1 is s2

    reset_settings()
    s3 = get_settings()
    assert s3 is not s1


def test_ensure_directories(tmp_path: Path) -> None:
    """Test directory creation helper."""
    storage_dir = tmp_path / "custom_data"
    settings = ULPFSettings(storage_dir=storage_dir, in_memory_storage=False)
    assert not storage_dir.exists()
    settings.ensure_directories()
    assert storage_dir.exists()
