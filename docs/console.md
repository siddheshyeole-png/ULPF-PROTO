# ULPF Operator Console

The **ULPF Operator Console** is an optional web-based mission control interface for framework operations, source management, pipeline diagnostics, semantic mappings, and audit verification.

> [!IMPORTANT]
> **Architectural Guarantee**: The web UI is strictly a presentation layer. It does not perform parsing, extraction, or normalization in JavaScript. Instead, it calls the existing ULPF REST API endpoints backed directly by the Python runtime and DuckDB embedded database. All operations remain 100% executable through the CLI and Python SDK without a browser.

---

## 1. Quick Start

### Start API & Operator Console
```bash
ulpf serve --port 8000
```

Open your browser at:
**`http://127.0.0.1:8000/`**

### Development Mode (Vite Hot-Reload)
```bash
# Terminal 1: Start backend API
ulpf serve --port 8000

# Terminal 2: Start frontend dev server
cd web
npm run dev
```
Open **`http://localhost:5173/`** (automatically proxies API requests to `http://127.0.0.1:8000`).

---

## 2. Console Pages & Capabilities

### 1. Framework Status (`/status`)
- Live environment diagnostics (`DoctorService` integration: Python 3.13, DuckDB 1.5.5, Drain3 0.9.11, OCSF v1.1.0 offline, OSSEM Knowledge Base).
- Real-time event persistence counters from DuckDB (raw, parsed, semantic, normalized, lineage).
- One-click live diagnostics probe.

### 2. Sources Catalog (`/sources`)
- Catalog of supported built-in log formats (Windows, Linux, OpenSSH, Apache, HDFS, BGL, Zeek, Suricata, CloudTrail, CEF, LEEF).
- Dynamic list of custom-onboarded enterprise sources.
- Ingestion metrics per source, target OCSF classes, and recommended parsers.

### 3. Onboarding Studio (`/onboarding`)
- Interactive unknown-log tester: paste raw logs or load presets.
- Format detection & Drain3 variable clustering with visual template mining preview.
- Interactive candidate mapping review table: edit semantic concepts and OCSF target paths.
- One-click configuration approval saving directly to `src/ulpf/schemas/mappings/sources/<name>.json`.

### 4. Event Explorer (`/events`)
- Searchable, filterable query grid of ingested logs from DuckDB.
- Interactive "Process Ad-Hoc Log" runner executing all 8 pipeline stages in real time.
- JSON modal viewer for OCSF v1.1.0 normalized structures.

### 5. Mapping Registry (`/mappings`)
- Central catalog of field extraction rules, OSSEM Common Data Model mappings, and OCSF targets.
- Mapping distribution statistics by method (OSSEM DDM, OSSEM CDM, Public, Manual, Drain3).
- Interactive "Register Custom Mapping" tool.

### 6. Raw vs Normalized Diff (`/comparison`)
- Dual-pane side-by-side inspector: Raw Log Payload & byte size vs Normalized OCSF v1.1.0 JSON.
- Cryptographic SHA-256 integrity verification badge.

### 7. Lineage DAG Inspector (`/lineage`)
- Visual transformation DAG tracing stages: `RAW` $\to$ `DETECTION` $\to$ `PARSER` $\to$ `SEMANTIC` $\to$ `OCSF` $\to$ `VALIDATION` $\to$ `STORAGE` $\to$ `LINEAGE`.
- Execution duration per stage in milliseconds, component versions, and input/output references.
- Cryptographic SHA-256 immutability confirmation (`[VERIFIED IMMUTABLE]`).

### 8. Benchmark Runner (`/benchmarks`)
- Interactive test suite covering standard LOGPAI LogHub datasets (OpenSSH, Linux, Apache, HDFS, BGL, Windows).
- Live throughput measurement (Events Per Second - EPS), parsing accuracy %, semantic mapping %, and OCSF compliance %.

### 9. Security & Audit Trail (`/audit`)
- Immutable raw event audit records directly from DuckDB.
- Interactive cryptographic SHA-256 tamper-detection tool.

---

## 3. Technology Stack & Design Principles

- **Frontend**: React 19, TypeScript, Vite, Vanilla CSS, Lucide Icons.
- **Backend**: FastAPI, DuckDB, ULPF Core Pipeline.
- **Design Philosophy**: High-density engineering mission control (deep obsidian slate `#070b12`, cyan telemetry `#06b6d4`, phosphor green `#10b981`, monospaced metric badges, responsive tables, zero generic SaaS templates).
