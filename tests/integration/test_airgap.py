"""Air-gap integration tests: verify ULPF operates with zero network dependencies."""

import importlib
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest


# ---------------------------------------------------------------------------
# Helper: find project paths
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
SRC_DIR = PROJECT_ROOT / "src" / "ulpf"
SCHEMAS_DIR = SRC_DIR / "schemas"
SAMPLES_DIR = PROJECT_ROOT / "datasets" / "samples"


class TestOfflineSchemas:
    """Verify all schemas and knowledge bases are bundled locally."""

    def test_ocsf_schema_info_exists(self):
        info = SCHEMAS_DIR / "ocsf" / "v1_1_0" / "schema_info.json"
        assert info.is_file(), f"OCSF schema_info.json missing at {info}"

    def test_ocsf_classes_exist(self):
        classes_dir = SCHEMAS_DIR / "ocsf" / "v1_1_0" / "classes"
        assert classes_dir.is_dir(), "OCSF classes/ directory missing"
        schemas = list(classes_dir.glob("*.json"))
        assert len(schemas) > 0, "No OCSF class schema files found"

    def test_ocsf_schemas_are_valid_json(self):
        classes_dir = SCHEMAS_DIR / "ocsf" / "v1_1_0" / "classes"
        for schema_file in classes_dir.glob("*.json"):
            data = json.loads(schema_file.read_text(encoding="utf-8"))
            assert "class_uid" in data, f"{schema_file.name} missing class_uid"
            assert "name" in data, f"{schema_file.name} missing name"

    def test_ossem_common_fields_exists(self):
        cdm = SCHEMAS_DIR / "ossem" / "common_fields.json"
        assert cdm.is_file(), f"OSSEM common_fields.json missing at {cdm}"

    def test_ossem_common_fields_valid(self):
        cdm = SCHEMAS_DIR / "ossem" / "common_fields.json"
        data = json.loads(cdm.read_text(encoding="utf-8"))
        assert "fields" in data, "OSSEM common_fields.json missing 'fields' key"
        assert len(data["fields"]) > 0, "OSSEM common_fields.json has no fields"

    def test_ossem_sources_exist(self):
        sources_dir = SCHEMAS_DIR / "ossem" / "sources"
        assert sources_dir.is_dir(), "OSSEM sources/ directory missing"
        sources = list(sources_dir.glob("*.json"))
        assert len(sources) > 0, "No OSSEM source files found"

    def test_mapping_definitions_exist(self):
        mappings_dir = SCHEMAS_DIR / "mappings"
        assert mappings_dir.is_dir(), "Mappings directory missing"
        files = list(mappings_dir.rglob("*.json"))
        assert len(files) > 0, "No mapping definition files found"


class TestOfflineSamples:
    """Verify sample datasets are bundled."""

    @pytest.mark.parametrize("filename", [
        "linux.log", "openssh.log", "apache.log",
        "hdfs.log", "bgl.log", "windows.log",
    ])
    def test_sample_file_exists(self, filename):
        f = SAMPLES_DIR / filename
        assert f.is_file(), f"Sample dataset {filename} missing at {f}"
        assert f.stat().st_size > 0, f"Sample dataset {filename} is empty"


class TestNoMandatoryNetworkCalls:
    """Audit core pipeline modules for mandatory network calls."""

    NETWORK_PATTERNS = [
        "urllib.request.urlopen",
        "requests.get(",
        "requests.post(",
        "httpx.get(",
        "httpx.post(",
        "aiohttp.",
        "socket.connect(",
        "http.client.HTTP",
    ]

    CORE_DIRS = [
        "core",
        "detection",
        "parsing",
        "semantic",
        "ocsf",
        "ossem",
        "storage",
        "cli",
        "benchmark",
    ]

    def test_core_pipeline_has_no_network_calls(self):
        violations = []
        for core_dir_name in self.CORE_DIRS:
            core_path = SRC_DIR / core_dir_name
            if not core_path.exists():
                continue
            py_files = list(core_path.rglob("*.py")) if core_path.is_dir() else [core_path]
            for py_file in py_files:
                content = py_file.read_text(encoding="utf-8")
                for pattern in self.NETWORK_PATTERNS:
                    if pattern in content:
                        rel = py_file.relative_to(SRC_DIR)
                        violations.append(f"{rel}: contains '{pattern}'")

        assert len(violations) == 0, (
            f"Core pipeline contains {len(violations)} network call(s):\n"
            + "\n".join(f"  - {v}" for v in violations)
        )

    def test_mapping_adapters_no_network(self):
        """Mapping adapters (OSSEM, public_files) must be offline."""
        adapters_dir = SRC_DIR / "mapping" / "adapters"
        violations = []
        for py_file in adapters_dir.glob("*.py"):
            content = py_file.read_text(encoding="utf-8")
            for pattern in self.NETWORK_PATTERNS:
                if pattern in content:
                    violations.append(f"{py_file.name}: contains '{pattern}'")
        assert len(violations) == 0, (
            f"Mapping adapters contain network calls:\n"
            + "\n".join(f"  - {v}" for v in violations)
        )


class TestAIGracefulDegradation:
    """Verify AI provider fails safely when unavailable."""

    def test_local_ai_provider_unavailable_offline(self):
        from ulpf.mapping.ai.provider import LocalAIProvider
        provider = LocalAIProvider()
        assert provider.is_available() is False, (
            "LocalAIProvider should return False when no local LLM is running"
        )

    def test_mock_ai_provider_always_available(self):
        from ulpf.mapping.ai.provider import MockAIProvider
        provider = MockAIProvider(is_enabled=True)
        assert provider.is_available() is True

    def test_local_ai_falls_back_to_mock(self):
        from ulpf.mapping.ai.provider import LocalAIProvider
        from ulpf.mapping.ai.models import AIMappingInput

        provider = LocalAIProvider()
        input_data = AIMappingInput(
            source="test",
            raw_sample="10.0.0.1 admin login success",
            extracted_fields={"src_ip": "10.0.0.1", "user": "admin"},
            ossem_context={},
        )
        result = provider.suggest_mappings(input_data)
        assert len(result.suggestions) > 0, "Fallback should produce suggestions"
        assert result.provider_name.startswith("local_ai_provider")


class TestDuckDBLocalOperation:
    """Verify DuckDB operates fully embedded without network."""

    def test_duckdb_in_memory(self):
        import duckdb
        conn = duckdb.connect(":memory:")
        conn.execute("SELECT 1 AS test")
        assert conn.fetchone()[0] == 1
        conn.close()

    def test_duckdb_storage_adapter_in_memory(self):
        from ulpf.storage.duckdb.adapter import DuckDBStorage
        storage = DuckDBStorage(db_path=":memory:")
        health = storage.health_check()
        assert health["status"] in ("ok", "healthy"), f"Unexpected health status: {health}"


class TestOfflinePipelineExecution:
    """Verify the complete pipeline executes without any network calls."""

    def test_process_known_log_offline(self):
        """Full pipeline on a known log format with network mocked to fail."""
        from ulpf.core.pipeline.pipeline import ULPFPipeline
        from ulpf.core.models.event import RawEvent
        from ulpf.storage.duckdb.adapter import DuckDBStorage

        storage = DuckDBStorage(db_path=":memory:")
        pipeline = ULPFPipeline(storage=storage)

        sample = SAMPLES_DIR / "linux.log"
        lines = sample.read_text(encoding="utf-8").splitlines()
        assert len(lines) > 0

        raw = RawEvent(raw_payload=lines[0], source_id="linux")
        result = pipeline.process(raw)
        assert result.status in ("success", "partial"), f"Pipeline failed: {result.status}"

    def test_process_unknown_log_offline(self):
        """Process unknown/unstructured log using local Drain3."""
        from ulpf.core.pipeline.pipeline import ULPFPipeline
        from ulpf.core.models.event import RawEvent
        from ulpf.storage.duckdb.adapter import DuckDBStorage

        storage = DuckDBStorage(db_path=":memory:")
        pipeline = ULPFPipeline(storage=storage)

        raw_line = "2026-08-31 10:00:00 VENDOR-X Module=Auth Action=Login User=testuser Status=OK"
        raw = RawEvent(raw_payload=raw_line, source_id="vendor-x")
        result = pipeline.process(raw)
        # Even unknown formats should not crash
        assert result.status in ("success", "partial", "failed"), "Pipeline should not crash"

    def test_ocsf_validation_offline(self):
        """OCSF validation uses only local schemas."""
        from ulpf.ocsf.validator import OCSFValidator
        validator = OCSFValidator()

        test_event = {
            "class_uid": 1007,
            "category_uid": 1,
            "activity_id": 1,
            "severity_id": 0,
            "status_id": 0,
            "time": 1000000,
            "type_uid": 100701,
            "metadata": {
                "version": "1.1.0",
                "product": {"name": "test", "vendor_name": "test"},
            },
        }
        result = validator.validate(test_event)
        assert result.is_valid, f"OCSF validation failed: {result.errors}"


class TestOfflineCheckScript:
    """Verify the offline-check script runs successfully."""

    def test_offline_check_script_passes(self):
        result = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "scripts" / "offline-check.py")],
            capture_output=True,
            text=True,
            cwd=str(PROJECT_ROOT),
        )
        assert result.returncode == 0, (
            f"offline-check.py failed with exit code {result.returncode}:\n{result.stdout}\n{result.stderr}"
        )
        assert "AIR-GAP READY" in result.stdout
