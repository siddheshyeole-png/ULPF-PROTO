# ULPF — Universal Log Pre-processing Framework

[![Python Version](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

ULPF is a modular, high-performance cybersecurity log pre-processing framework designed to ingest, classify, parse, normalize, and validate heterogeneous security logs into structured OCSF (Open Cybersecurity Schema Framework) events with lossless raw preservation and full transformation lineage.

---

## Core Principles

1. **The Framework is the Product**: Core functionality is accessible directly via Python SDK, CLI, and REST APIs without requiring a web browser.
2. **Offline & Air-gapped Execution**: Operates with local embedded storage (DuckDB) and local schema/knowledge repositories without internet dependencies.
3. **Lossless Raw Preservation & Integrity**: Raw log payloads are cryptographically hashed (SHA-256) and preserved alongside transformation lineage.
4. **Target Schema Alignment**: Aligns with the OCSF security schema and OSSEM knowledge baseline.

---

## Architecture Flow

```
Input Adapter
    │
    ▼
Format Detector
    │
    ▼
Parser Registry ──► Parser
    │
    ▼
Semantic Event Model
    │
    ▼
Mapping Engine ──► OCSF Schema
    │
    ▼
Validation
    │
    ├─► Raw Storage (DuckDB / Lossless & SHA-256)
    ├─► Normalized Storage (DuckDB / OCSF Events)
    ├─► Lineage & Audit Trail
    │
    ▼
Output Adapter
```

---

## Quick Start

### Installation

```bash
# Clone the repository
git clone <repo-url>
cd ULPF-FRAMEWORK

# Install in editable mode
pip install -e .
```

### CLI Commands

```bash
# Display CLI help
ulpf --help

# Display version information
ulpf version

# Run system environment & dependency diagnostics
ulpf doctor

# Run doctor with JSON output
ulpf doctor --json
```

---

## Running Tests

```bash
python -m pytest tests/ -v
```
