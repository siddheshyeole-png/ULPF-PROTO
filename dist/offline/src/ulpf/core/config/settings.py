"""Configuration management for ULPF framework using Pydantic Settings."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class ULPFSettings(BaseSettings):
    """Global configuration settings for ULPF framework."""

    app_name: str = Field(default="ULPF", description="Application name")
    version: str = Field(default="0.1.0", description="Framework version")
    environment: Literal["development", "testing", "production"] = Field(
        default="development", description="Runtime environment"
    )

    # Logging
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO", description="Log level"
    )
    log_format: Literal["standard", "json", "rich"] = Field(
        default="standard", description="Log format output"
    )

    # Storage paths
    storage_dir: Path = Field(
        default=Path(".ulpf/data"), description="Directory for persistent data"
    )
    duckdb_path: Path = Field(
        default=Path(".ulpf/data/ulpf.duckdb"), description="DuckDB database file path"
    )
    in_memory_storage: bool = Field(
        default=False, description="Use in-memory storage (e.g. for testing)"
    )

    # Schema and Reference Knowledge paths
    ocsf_schema_dir: Path = Field(
        default=Path(".ulpf/schemas/ocsf"),
        description="Local directory containing pinned OCSF schema definitions",
    )
    ossem_data_dir: Path = Field(
        default=Path(".ulpf/schemas/ossem"),
        description="Local directory containing OSSEM security event knowledge base",
    )

    model_config = SettingsConfigDict(
        env_prefix="ULPF_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    def ensure_directories(self) -> None:
        """Create necessary directories if they do not exist."""
        if not self.in_memory_storage:
            self.storage_dir.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> ULPFSettings:
    """Retrieve cached global settings instance."""
    return ULPFSettings()


def reset_settings() -> None:
    """Clear cached settings instance."""
    get_settings.cache_clear()
