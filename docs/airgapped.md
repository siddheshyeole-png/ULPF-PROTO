# Air-Gapped Deployment Guide

ULPF is designed for **fully air-gapped operation**. The entire core runtime — parsing, detection, semantic mapping, OCSF normalization, validation, storage, and lineage — operates with **zero network dependencies**.

## Architecture: Offline by Design

```
┌─────────────────────────────────────────────────────────────┐
│                  ULPF Core Runtime (Offline)                 │
│                                                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐ │
│  │ Detection │  │ Parsing  │  │ Semantic │  │ OCSF v1.1.0│ │
│  │ (regex)   │  │ (native) │  │ Mapping  │  │ (local)    │ │
│  └──────────┘  └──────────┘  └──────────┘  └────────────┘ │
│                                                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐ │
│  │ OSSEM KB │  │ DuckDB   │  │ Lineage  │  │ Drain3     │ │
│  │ (local)  │  │ (embed)  │  │ (SHA-256)│  │ (local)    │ │
│  └──────────┘  └──────────┘  └──────────┘  └────────────┘ │
│                                                             │
│                   NO INTERNET REQUIRED                      │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│             Optional Services (Network-Capable)              │
│                                                             │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
│  │ HTTP Output   │  │ Webhook      │  │ Local LLM        │  │
│  │ (optional)    │  │ (optional)   │  │ (Ollama, etc.)   │  │
│  └──────────────┘  └──────────────┘  └──────────────────┘  │
│                                                             │
│           Fails safely if unavailable                        │
└─────────────────────────────────────────────────────────────┘
```

## What Is Bundled Locally

| Component | Location | Network Required |
| :--- | :--- | :---: |
| OCSF v1.1.0 schemas | `src/ulpf/schemas/ocsf/v1_1_0/` | No |
| OSSEM knowledge base | `src/ulpf/schemas/ossem/` | No |
| Field mapping definitions | `src/ulpf/schemas/mappings/` | No |
| Native log parsers | `src/ulpf/parsing/native/` | No |
| Format detection engine | `src/ulpf/detection/` | No |
| Semantic normalization | `src/ulpf/semantic/` | No |
| DuckDB embedded storage | In-process (no server) | No |
| Drain3 template mining | pip-installed, local | No |
| Sample log datasets | `datasets/samples/` | No |

## What Is Optional (Network-Capable)

These components are **strictly optional** and **never invoked** during core pipeline processing:

| Component | Purpose | Behavior When Offline |
| :--- | :--- | :--- |
| HTTP Output Adapter | Forward events to SIEM | Fails with error, does not crash pipeline |
| Webhook Output Adapter | Push signed webhooks | Fails with error, does not crash pipeline |
| LocalAIProvider | Optional LLM suggestions | `is_available()` returns `False`, falls back to MockAIProvider |
| FastAPI Ingestion API | Receive Fluent Bit logs | Only active when `ulpf serve` is run |

## Verification

### Quick Check

```bash
python scripts/offline-check.py
```

This script audits:
- Python runtime version
- Core dependencies installed locally
- OCSF schemas bundled
- OSSEM knowledge base bundled
- Mapping definitions present
- Sample datasets available
- No mandatory network calls in core pipeline
- AI provider graceful degradation
- DuckDB local operation

### Full Air-Gap Test Procedure

#### Step 1: Prepare Environment

```bash
# Install ULPF with all dependencies
pip install -e ".[api,drain]"

# Verify baseline
ulpf doctor
```

#### Step 2: Disable Network

```bash
# Windows (PowerShell as Administrator)
Disable-NetAdapter -Name "*" -Confirm:$false

# Linux
sudo ip link set eth0 down
# or
sudo iptables -A OUTPUT -j DROP

# macOS
sudo ifconfig en0 down
```

#### Step 3: Verify ULPF Doctor

```bash
ulpf doctor
# Expected: All checks pass (Python, DuckDB, Drain3, OCSF, OSSEM)
```

#### Step 4: Process a Known Log

```bash
ulpf process datasets/samples/linux.log
# Expected: Full 8-stage pipeline completes successfully
```

#### Step 5: Process an Unknown Log

```bash
ulpf onboard --source test-offline --sample datasets/samples/unknown.log --auto-approve
# Expected: Drain3 template mining runs locally, mappings generated
```

#### Step 6: Validate OCSF

```bash
ulpf process datasets/samples/linux.log --json | python -c "
import json, sys
data = json.load(sys.stdin)
assert data['status'] == 'success'
assert data['stages']['ocsf_normalization']['rate'] == 1.0
assert data['stages']['validation']['rate'] == 1.0
print('OCSF validation: PASSED')
"
```

#### Step 7: Retrieve Lineage

```bash
ulpf lineage latest
# Expected: Full 8-stage transformation chain with SHA-256 verification
```

#### Step 8: Verify Raw Integrity

```bash
ulpf lineage latest --json | python -c "
import json, sys
data = json.load(sys.stdin)
print(f'Immutable: {data.get(\"immutable_verified\", False)}')
assert data.get('immutable_verified', False), 'Raw integrity check failed'
print('Raw integrity: VERIFIED')
"
```

#### Step 9: Re-enable Network

```bash
# Windows
Enable-NetAdapter -Name "*" -Confirm:$false

# Linux
sudo ip link set eth0 up

# macOS
sudo ifconfig en0 up
```

## Offline Packaging

Create a self-contained package for transfer to an air-gapped system:

```bash
python scripts/package-offline.py --output-dir dist/offline
```

This creates:
```
dist/offline/
├── wheels/          # ULPF wheel
├── deps/            # Pre-downloaded dependency wheels
├── schemas/         # OCSF + OSSEM schemas
├── datasets/        # Sample log files
├── src/             # Full source code
├── pyproject.toml
├── install.py       # Run on target system
└── manifest.json    # Package manifest
```

### Install on Air-Gapped System

```bash
# Transfer dist/offline/ to the target system, then:
cd offline/
python install.py
ulpf doctor
```

## Network Dependency Audit Results

### Core Pipeline (ZERO network calls)

| Module | Files Audited | Network Calls | Status |
| :--- | :---: | :---: | :---: |
| `core/` | Models, interfaces, pipeline | 0 | ✅ Clean |
| `detection/` | Format detectors | 0 | ✅ Clean |
| `parsing/` | Native parsers | 0 | ✅ Clean |
| `semantic/` | Semantic normalization | 0 | ✅ Clean |
| `mapping/adapters/` | OSSEM, public file adapters | 0 | ✅ Clean |
| `ocsf/` | Schema loader, validator, registry | 0 | ✅ Clean |
| `ossem/` | Knowledge provider | 0 | ✅ Clean |
| `storage/` | DuckDB adapter | 0 | ✅ Clean |
| `cli/` | All CLI commands | 0 | ✅ Clean |
| `benchmark/` | Performance evaluation | 0 | ✅ Clean |

### Optional Adapters (isolated, not in core path)

| Module | Network Calls | Behavior When Offline |
| :--- | :---: | :--- |
| `output/adapters/http.py` | `urllib.request.urlopen` | Raises `RuntimeError`, never crashes pipeline |
| `output/adapters/webhook.py` | `urllib.request.urlopen` | Raises `RuntimeError`, never crashes pipeline |
| `mapping/ai/provider.py` | `LocalAIProvider` stub | Returns `is_available() = False`, falls back to `MockAIProvider` |

### URLs in Source Code (metadata only, not fetched)

| URL | Purpose | Fetched at Runtime? |
| :--- | :--- | :---: |
| `https://github.com/ocsf/ocsf-schema` | Provenance metadata string | No |
| `https://github.com/OTRF/OSSEM` | Provenance metadata string | No |
| `https://ulpf.local/sources/...` | Local reference URI | No |
| `http://localhost:11434` | LocalAIProvider default endpoint | Only if explicitly enabled |

## Security Considerations

- **No phone-home**: ULPF never contacts external servers during core operation
- **No telemetry**: No usage analytics, crash reporting, or update checks
- **No cloud LLM**: AI mapping uses local `MockAIProvider` (deterministic, rule-based)
- **No online schema lookup**: OCSF v1.1.0 schemas are pinned and bundled
- **No online OSSEM**: OSSEM knowledge base is a local JSON bundle
- **SHA-256 integrity**: Raw event immutability verified cryptographically
- **DuckDB embedded**: No database server, no network listener
