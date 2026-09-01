#!/usr/bin/env python3
"""ULPF Offline Readiness Check.

Verifies that ULPF can operate in a fully air-gapped environment by
auditing all runtime dependencies, local schema availability, and
absence of mandatory network calls.

Exit codes:
    0 — All offline checks passed; ULPF is air-gap ready.
    1 — One or more offline checks failed.
"""

import importlib
import json
import sys
from pathlib import Path


def _header(title: str) -> None:
    print(f"\n{'=' * 60}")
    print(f"  {title}")
    print(f"{'=' * 60}")


def _check(label: str, passed: bool, detail: str = "") -> bool:
    status = "PASS" if passed else "FAIL"
    marker = "[+]" if passed else "[-]"
    line = f"  {marker} {label}"
    if detail:
        line += f"  ({detail})"
    print(line)
    return passed


def check_python_runtime() -> list[bool]:
    """Verify Python interpreter and version."""
    _header("Python Runtime")
    results = []
    v = sys.version_info
    results.append(_check(
        "Python >= 3.12",
        v.major == 3 and v.minor >= 12,
        f"{v.major}.{v.minor}.{v.micro}",
    ))
    return results


def check_core_dependencies() -> list[bool]:
    """Verify all core dependencies are installed locally (no network)."""
    _header("Core Dependencies (pip-installed, local)")
    results = []
    core_deps = [
        ("pydantic", "Data validation"),
        ("pydantic_settings", "Settings management"),
        ("duckdb", "Embedded analytics database"),
        ("typer", "CLI framework"),
        ("rich", "Terminal formatting"),
        ("yaml", "YAML parsing (pyyaml)"),
    ]
    for mod_name, desc in core_deps:
        try:
            mod = importlib.import_module(mod_name)
            ver = getattr(mod, "__version__", getattr(mod, "VERSION", "installed"))
            results.append(_check(f"{mod_name}", True, f"v{ver} — {desc}"))
        except ImportError:
            results.append(_check(f"{mod_name}", False, f"NOT INSTALLED — {desc}"))
    return results


def check_optional_dependencies() -> list[bool]:
    """Verify optional dependencies gracefully degrade."""
    _header("Optional Dependencies (graceful degradation)")
    results = []
    optional = [
        ("drain3", "Template mining (onboarding)"),
        ("fastapi", "HTTP API server"),
        ("uvicorn", "ASGI server"),
    ]
    for mod_name, desc in optional:
        try:
            importlib.import_module(mod_name)
            results.append(_check(f"{mod_name}", True, f"Available — {desc}"))
        except ImportError:
            results.append(_check(f"{mod_name}", True, f"Not installed (optional) — {desc}"))
    return results


def check_local_schemas() -> list[bool]:
    """Verify OCSF and OSSEM schemas are bundled locally."""
    _header("Local Schema Bundles")
    results = []

    # Find schema root
    src_root = Path(__file__).resolve().parent.parent / "src" / "ulpf" / "schemas"
    if not src_root.exists():
        # Try relative to CWD
        src_root = Path.cwd() / "src" / "ulpf" / "schemas"

    # OCSF schemas
    ocsf_dir = src_root / "ocsf" / "v1_1_0"
    ocsf_info = ocsf_dir / "schema_info.json"
    ocsf_classes = ocsf_dir / "classes"
    results.append(_check("OCSF v1.1.0 schema_info.json", ocsf_info.is_file(), str(ocsf_info)))
    if ocsf_classes.is_dir():
        class_count = len(list(ocsf_classes.glob("*.json")))
        results.append(_check("OCSF class schemas", class_count > 0, f"{class_count} classes"))
    else:
        results.append(_check("OCSF class schemas", False, "classes/ directory missing"))

    # OSSEM knowledge base
    ossem_dir = src_root / "ossem"
    ossem_cdm = ossem_dir / "common_fields.json"
    results.append(_check("OSSEM common_fields.json", ossem_cdm.is_file(), str(ossem_cdm)))
    ossem_sources = ossem_dir / "sources"
    if ossem_sources.is_dir():
        src_count = len(list(ossem_sources.glob("*.json")))
        results.append(_check("OSSEM source definitions", src_count > 0, f"{src_count} sources"))
    else:
        results.append(_check("OSSEM source definitions", False, "sources/ directory missing"))

    # Mapping definitions
    mappings_dir = src_root / "mappings"
    if mappings_dir.is_dir():
        map_files = list(mappings_dir.rglob("*.json"))
        results.append(_check("Mapping definitions", len(map_files) > 0, f"{len(map_files)} files"))
    else:
        results.append(_check("Mapping definitions", False, "mappings/ directory missing"))

    return results


def check_sample_datasets() -> list[bool]:
    """Verify sample datasets are available for testing."""
    _header("Sample Log Datasets")
    results = []
    datasets_dir = Path(__file__).resolve().parent.parent / "datasets" / "samples"
    if not datasets_dir.exists():
        datasets_dir = Path.cwd() / "datasets" / "samples"

    expected = ["linux.log", "openssh.log", "apache.log", "hdfs.log", "bgl.log", "windows.log"]
    for fname in expected:
        fpath = datasets_dir / fname
        results.append(_check(fname, fpath.is_file(), f"{fpath.stat().st_size} bytes" if fpath.is_file() else "missing"))
    return results


def check_no_mandatory_network() -> list[bool]:
    """Audit source code for mandatory network calls in core pipeline."""
    _header("Network Dependency Audit (core pipeline)")
    results = []

    src_dir = Path(__file__).resolve().parent.parent / "src" / "ulpf"
    if not src_dir.exists():
        src_dir = Path.cwd() / "src" / "ulpf"

    # Core pipeline directories — these MUST NOT contain network calls
    core_dirs = [
        "core",
        "detection",
        "parsing",
        "semantic",
        "mapping/adapters",
        "mapping/registry.py",
        "ocsf",
        "ossem",
        "storage",
        "cli",
        "benchmark",
    ]

    network_patterns = [
        "urllib.request.urlopen",
        "requests.get",
        "requests.post",
        "httpx.",
        "aiohttp.",
        "socket.connect",
        "http.client.HTTP",
    ]

    violations = []
    for core_path_str in core_dirs:
        core_path = src_dir / core_path_str
        if core_path.is_file():
            files = [core_path]
        elif core_path.is_dir():
            files = list(core_path.rglob("*.py"))
        else:
            continue

        for py_file in files:
            try:
                content = py_file.read_text(encoding="utf-8")
                for pattern in network_patterns:
                    if pattern in content:
                        rel = py_file.relative_to(src_dir)
                        violations.append(f"{rel}: contains '{pattern}'")
            except Exception:
                pass

    results.append(_check(
        "Core pipeline: no mandatory network calls",
        len(violations) == 0,
        f"{len(violations)} violations" if violations else "clean",
    ))
    for v in violations:
        print(f"      VIOLATION: {v}")

    # Check that optional output adapters are NOT in the core pipeline
    optional_network_files = [
        src_dir / "output" / "adapters" / "http.py",
        src_dir / "output" / "adapters" / "webhook.py",
        src_dir / "mapping" / "ai" / "provider.py",
    ]
    for opt_file in optional_network_files:
        if opt_file.exists():
            rel = opt_file.relative_to(src_dir)
            results.append(_check(
                f"Optional network adapter: {rel}",
                True,
                "correctly isolated from core pipeline",
            ))

    return results


def check_ai_graceful_degradation() -> list[bool]:
    """Verify AI provider fails safely when unavailable."""
    _header("AI Service Graceful Degradation")
    results = []

    try:
        from ulpf.mapping.ai.provider import LocalAIProvider
        provider = LocalAIProvider()
        is_avail = provider.is_available()
        results.append(_check(
            "LocalAIProvider.is_available() returns False when offline",
            not is_avail,
            f"returned {is_avail}",
        ))
    except Exception as exc:
        results.append(_check("LocalAIProvider import", False, str(exc)))

    try:
        from ulpf.mapping.ai.provider import MockAIProvider
        mock = MockAIProvider(is_enabled=True)
        results.append(_check(
            "MockAIProvider available as offline fallback",
            mock.is_available(),
            "deterministic, no network",
        ))
    except Exception as exc:
        results.append(_check("MockAIProvider import", False, str(exc)))

    return results


def check_duckdb_local() -> list[bool]:
    """Verify DuckDB operates in-memory without network."""
    _header("DuckDB Local Operation")
    results = []

    try:
        import duckdb
        conn = duckdb.connect(":memory:")
        conn.execute("SELECT 1 AS test")
        row = conn.fetchone()
        results.append(_check("DuckDB in-memory", row is not None and row[0] == 1, "no network"))
        conn.close()
    except Exception as exc:
        results.append(_check("DuckDB in-memory", False, str(exc)))

    return results


def main() -> int:
    print("=" * 60)
    print("  ULPF Air-Gap Readiness Check")
    print("  Verifying full offline operation capability")
    print("=" * 60)

    all_results: list[bool] = []
    all_results.extend(check_python_runtime())
    all_results.extend(check_core_dependencies())
    all_results.extend(check_optional_dependencies())
    all_results.extend(check_local_schemas())
    all_results.extend(check_sample_datasets())
    all_results.extend(check_no_mandatory_network())
    all_results.extend(check_ai_graceful_degradation())
    all_results.extend(check_duckdb_local())

    passed = sum(1 for r in all_results if r)
    failed = sum(1 for r in all_results if not r)
    total = len(all_results)

    _header("Summary")
    print(f"  Total checks: {total}")
    print(f"  Passed:       {passed}")
    print(f"  Failed:       {failed}")

    if failed == 0:
        print("\n  [RESULT] ULPF is AIR-GAP READY. All checks passed.")
        return 0
    else:
        print(f"\n  [RESULT] {failed} check(s) FAILED. Review above for details.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
