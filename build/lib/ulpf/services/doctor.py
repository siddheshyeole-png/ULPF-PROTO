"""System diagnostic service for ULPF framework environment checks."""

import importlib.metadata
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal
from pydantic import BaseModel, Field

from ulpf.core.config.settings import ULPFSettings, get_settings


class DiagnosticItem(BaseModel):
    """Result of a single component diagnostic check."""

    name: str = Field(..., description="Component or dependency name")
    status: Literal["available", "missing", "degraded", "warning"] = Field(
        ..., description="Availability status"
    )
    version: str | None = Field(
        default=None, description="Component version string if detected"
    )
    path: str | None = Field(
        default=None, description="Filesystem location or module path"
    )
    details: dict[str, Any] = Field(
        default_factory=dict, description="Additional diagnostic context"
    )
    message: str = Field(
        default="", description="Human-readable status summary or recommendation"
    )


class DoctorReport(BaseModel):
    """Aggregate system environment diagnostics report."""

    framework_name: str = "ULPF"
    framework_version: str = "0.1.0"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    is_ready: bool = Field(..., description="Whether core mandatory components are available")
    items: list[DiagnosticItem] = Field(default_factory=list, description="Diagnostic items")


class SystemDoctor:
    """Performs environment and dependency diagnostics for ULPF."""

    def __init__(self, settings: ULPFSettings | None = None) -> None:
        self.settings = settings or get_settings()

    def check_all(self) -> DoctorReport:
        """Run all diagnostic checks and generate report."""
        items: list[DiagnosticItem] = [
            self.check_python(),
            self.check_duckdb(),
            self.check_drain3(),
            self.check_ocsf_schema(),
            self.check_ossem_data(),
        ]

        # Mandatory components are Python and DuckDB
        core_ready = all(
            item.status == "available"
            for item in items
            if item.name in ("Python Runtime", "DuckDB Engine")
        )

        return DoctorReport(
            framework_name=self.settings.app_name,
            framework_version=self.settings.version,
            is_ready=core_ready,
            items=items,
        )

    def check_python(self) -> DiagnosticItem:
        """Check Python version and execution environment."""
        py_version = sys.version.split()[0]
        major, minor = sys.version_info.major, sys.version_info.minor
        is_supported = (major, minor) >= (3, 12)

        return DiagnosticItem(
            name="Python Runtime",
            status="available" if is_supported else "warning",
            version=py_version,
            path=sys.executable,
            details={
                "major": major,
                "minor": minor,
                "micro": sys.version_info.micro,
                "platform": platform.platform(),
                "architecture": platform.architecture()[0],
                "implementation": platform.python_implementation(),
            },
            message="Python runtime is compatible (>= 3.12)"
            if is_supported
            else f"Python {py_version} is detected; ULPF recommends Python >= 3.12",
        )

    def check_duckdb(self) -> DiagnosticItem:
        """Check DuckDB installation and basic query execution."""
        try:
            import duckdb
            version = getattr(duckdb, "__version__", None)
            if not version:
                try:
                    version = importlib.metadata.version("duckdb")
                except Exception:
                    version = "installed (version unknown)"

            # Verify in-memory engine connection
            conn = duckdb.connect(":memory:")
            test_val = conn.execute("SELECT 1;").fetchone()
            conn.close()

            if test_val and test_val[0] == 1:
                return DiagnosticItem(
                    name="DuckDB Engine",
                    status="available",
                    version=str(version),
                    path=getattr(duckdb, "__file__", None),
                    details={"in_memory_test": "passed", "configured_path": str(self.settings.duckdb_path)},
                    message=f"DuckDB {version} is available and responsive",
                )
            else:
                return DiagnosticItem(
                    name="DuckDB Engine",
                    status="degraded",
                    version=str(version),
                    message="DuckDB imported but engine test query returned unexpected result",
                )
        except ImportError:
            return DiagnosticItem(
                name="DuckDB Engine",
                status="missing",
                version=None,
                message="DuckDB is not installed. Install with 'pip install duckdb'",
            )
        except Exception as exc:
            return DiagnosticItem(
                name="DuckDB Engine",
                status="degraded",
                message=f"DuckDB check encountered error: {exc}",
            )

    def check_drain3(self) -> DiagnosticItem:
        """Check Drain3 optional dependency for template mining."""
        try:
            import drain3
            try:
                version = importlib.metadata.version("drain3")
            except Exception:
                version = getattr(drain3, "__version__", "installed")

            return DiagnosticItem(
                name="Drain3 (Template Mining)",
                status="available",
                version=str(version),
                path=getattr(drain3, "__file__", None),
                details={"role": "unstructured log template mining adapter"},
                message=f"Drain3 {version} is available for unstructured log template mining",
            )
        except ImportError:
            return DiagnosticItem(
                name="Drain3 (Template Mining)",
                status="missing",
                version=None,
                details={"role": "unstructured log template mining adapter (optional in Phase 1)"},
                message="Drain3 is not installed (optional template mining adapter)",
            )

    def check_ocsf_schema(self) -> DiagnosticItem:
        """Check presence of local pinned OCSF schema repository."""
        from ulpf.ocsf.loader import DEFAULT_SCHEMA_DIR, OCSFSchemaLoader

        schema_path = Path(self.settings.ocsf_schema_dir)
        # If explicitly custom configured path exists, use it
        if schema_path.exists() and schema_path.is_dir():
            target_path = schema_path
        elif str(schema_path).replace("\\", "/") in (".ulpf/schemas/ocsf", "schemas/ocsf") and DEFAULT_SCHEMA_DIR.exists():
            target_path = DEFAULT_SCHEMA_DIR
        else:
            return DiagnosticItem(
                name="OCSF Local Schema",
                status="missing",
                version=None,
                path=str(schema_path),
                details={"configured_dir": str(schema_path)},
                message=f"Local OCSF schema directory not found at '{schema_path}'",
            )

        try:
            if (target_path / "schema_info.json").exists():
                loader = OCSFSchemaLoader(schema_dir=target_path)
                info = loader.load_schema_info()
                ver_str = info.get("version", "1.1.0")
                classes = loader.list_classes()

                return DiagnosticItem(
                    name="OCSF Local Schema",
                    status="available",
                    version=ver_str,
                    path=str(target_path.resolve()),
                    details={"classes_indexed": len(classes), "offline": True},
                    message=f"Local OCSF schema v{ver_str} present ({len(classes)} classes indexed, 100% offline)",
                )
            else:
                json_files = list(target_path.glob("**/*.json"))
                version_file = target_path / "version.json"
                ver_str = "1.1.0"
                if version_file.exists():
                    try:
                        ver_str = version_file.read_text(encoding="utf-8").strip()
                    except Exception:
                        pass

                return DiagnosticItem(
                    name="OCSF Local Schema",
                    status="available" if json_files else "missing",
                    version=ver_str if json_files else None,
                    path=str(target_path.resolve()),
                    details={"json_file_count": len(json_files)},
                    message=f"Local OCSF schema repository present ({len(json_files)} schema files)",
                )
        except Exception as exc:
            return DiagnosticItem(
                name="OCSF Local Schema",
                status="degraded",
                version=None,
                path=str(target_path.resolve()),
                message=f"Error reading local OCSF schema: {exc}",
            )

    def check_ossem_data(self) -> DiagnosticItem:
        """Check presence of local OSSEM security event knowledge base."""
        from ulpf.ossem.provider import DEFAULT_OSSEM_DIR, OssemKnowledgeProvider

        ossem_path = Path(self.settings.ossem_data_dir)
        if ossem_path.exists() and ossem_path.is_dir():
            target_path = ossem_path
        elif str(ossem_path).replace("\\", "/") in (".ulpf/schemas/ossem", "schemas/ossem") and DEFAULT_OSSEM_DIR.exists():
            target_path = DEFAULT_OSSEM_DIR
        else:
            return DiagnosticItem(
                name="OSSEM Knowledge Base",
                status="missing",
                version=None,
                path=str(ossem_path),
                details={"configured_dir": str(ossem_path)},
                message=f"Local OSSEM knowledge directory not found at '{ossem_path}'",
            )

        try:
            if (target_path / "common_fields.json").exists():
                provider = OssemKnowledgeProvider(data_dir=target_path)
                provider._ensure_loaded()
                families = provider.get_event_families()
                total_events = len(provider._events_index)
                total_cdm = len(provider._common_fields)

                return DiagnosticItem(
                    name="OSSEM Knowledge Base",
                    status="available",
                    version="1.0.0",
                    path=str(target_path.resolve()),
                    details={
                        "event_definitions": total_events,
                        "cdm_fields": total_cdm,
                        "event_families": len(families),
                        "offline": True,
                    },
                    message=f"Local OSSEM reference data present ({total_events} events, {total_cdm} CDM fields, 100% offline)",
                )
            else:
                files = list(target_path.glob("**/*.yaml")) + list(target_path.glob("**/*.yml")) + list(target_path.glob("**/*.json"))
                yaml_count = len(list(target_path.glob("**/*.yaml")) + list(target_path.glob("**/*.yml")))
                return DiagnosticItem(
                    name="OSSEM Knowledge Base",
                    status="available" if files else "missing",
                    version="local" if files else None,
                    path=str(target_path.resolve()),
                    details={"yaml_file_count": yaml_count, "file_count": len(files)},
                    message=f"Local OSSEM reference data present ({len(files)} definition files)",
                )
        except Exception as exc:
            return DiagnosticItem(
                name="OSSEM Knowledge Base",
                status="degraded",
                version=None,
                path=str(target_path.resolve()),
                message=f"Error reading local OSSEM reference data: {exc}",
            )
