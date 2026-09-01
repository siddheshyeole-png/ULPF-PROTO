# ULPF Security Architecture and Hardening Guide

The Universal Log Pre-processing Framework (ULPF) is architected with a **Defense-in-Depth** security model designed to safely ingest, parse, normalize, and export untrusted security and system event streams without compromising system integrity or confidentiality.

---

## 1. Threat Model & Security Principles

```
                  ┌────────────────────────────────────────────────────────┐
                  │                 Untrusted Log Stream                   │
                  │   (Corrupted bytes, XXE, CSV formulas, SQL payloads)   │
                  └──────────────────────────┬─────────────────────────────┘
                                             │
                                             ▼
                  ┌────────────────────────────────────────────────────────┐
                  │            Layer 1: Security Boundaries                │
                  │  - Payload size validation (10 MB limit)               │
                  │  - NUL byte & control char sanitization                │
                  │  - Secret detection & redaction                        │
                  └──────────────────────────┬─────────────────────────────┘
                                             │
                                             ▼
                  ┌────────────────────────────────────────────────────────┐
                  │            Layer 2: Lossless Immutability              │
                  │  - Cryptographic SHA-256 hash locked at ingestion      │
                  │  - Immutable RawEvent preservation                     │
                  │  - 8-stage audit trail & lineage verification          │
                  └──────────────────────────┬─────────────────────────────┘
                                             │
                                             ▼
                  ┌────────────────────────────────────────────────────────┐
                  │            Layer 3: Safe Parsing Engines               │
                  │  - XXE & DTD entity defusing (XML)                     │
                  │  - Formula injection escaping (CSV / TSV)              │
                  │  - Recursion depth limit (JSON / objects)              │
                  │  - Isolated error boundaries (No crashes)              │
                  └──────────────────────────┬─────────────────────────────┘
                                             │
                                             ▼
                  ┌────────────────────────────────────────────────────────┐
                  │            Layer 4: Storage & Output Security          │
                  │  - 100% Parameterized DuckDB queries (No SQLi)         │
                  │  - Path traversal defense & filename sanitization      │
                  │  - HMAC-SHA256 webhook signatures                      │
                  │  - 100% Offline execution (Zero outbound leaks)        │
                  └────────────────────────────────────────────────────────┘
```

---

## 2. Core Security Mitigations

### 2.1 Input Validation & Payload Size Limits
- **Maximum Payload Size**: Configured at `10 MB` (`DEFAULT_MAX_PAYLOAD_BYTES`) per individual log record. Inputs exceeding this limit are safely rejected with `SecurityLimitExceededError` before regex execution or memory allocation.
- **NUL Byte Defense**: String inputs containing `\x00` bytes are stripped or rejected to prevent C-level string termination vulnerabilities.
- **Recursion Depth Limit**: Nested JSON and hierarchical structures are bounded to a maximum depth of `32` levels (`DEFAULT_MAX_NESTING_DEPTH`) to prevent stack overflow or CPU exhaustion.

### 2.2 XML External Entity (XXE) & Billion Laughs Mitigation
- [`src/ulpf/core/security/sanitize.py`](file:///d:/ULPF-FRAMEWORK/src/ulpf/core/security/sanitize.py) inspects all incoming XML streams.
- External entity declarations (`SYSTEM` or `PUBLIC`) are strictly rejected.
- Internal DTD entity definitions (`<!ENTITY ...>`) are defused prior to tree parsing, mitigating billion-laughs expansion and SSRF / local file reading attempts.

### 2.3 CSV Formula / DDE Injection Defense
- [`sanitize_csv_cell`](file:///d:/ULPF-FRAMEWORK/src/ulpf/core/security/sanitize.py) sanitizes all cell values in CSV/TSV parsers and exports.
- Any cell beginning with formula trigger prefixes (`=`, `+`, `-`, `@`, `|`, `%`, `\t`, `\r`) is automatically neutralized with a leading single-quote (`'`), preventing malicious code execution in spreadsheet applications.

### 2.4 Path Traversal & Filename Sanitization
- [`safe_resolve_path`](file:///d:/ULPF-FRAMEWORK/src/ulpf/core/security/path.py) validates all file paths across output adapters (`JSONFileOutputAdapter`, `NDJSONOutputAdapter`), benchmark runners, and CLI commands.
- Directory traversal sequences (`../`, `..\`), UNC paths, and NUL bytes are rejected.
- File names are sanitized with [`sanitize_filename`](file:///d:/ULPF-FRAMEWORK/src/ulpf/core/security/path.py) to prevent accidental directory overwrites.

### 2.5 SQL Injection Prevention
- DuckDB persistent and in-memory storage queries strictly use parameterized SQL statements with `?` positional bindings.
- Zero raw string formatting or concatenation is used for user-supplied identifiers, filters, or payloads.

### 2.6 Secret Detection & Redaction
- [`src/ulpf/core/security/secrets.py`](file:///d:/ULPF-FRAMEWORK/src/ulpf/core/security/secrets.py) scans and masks sensitive credentials:
  - Private Keys (`-----BEGIN ... PRIVATE KEY-----`)
  - AWS Access Keys (`AKIA...`)
  - Bearer & JWT Tokens
  - Generic API keys and passwords (`password=...`, `api_key=...`)
- Redaction is applied automatically before writing audit logs and diagnostic traces.

### 2.7 Raw Event Immutability & Traceability
- **Lossless Ingestion**: The raw log string is ingested as an immutable [`RawEvent`](file:///d:/ULPF-FRAMEWORK/src/ulpf/core/models/event.py) and permanently bound to its SHA-256 payload hash.
- **Cryptographic Verification**: `LineageRecord.verify_integrity(raw_payload)` validates that the payload has not undergone even a 1-bit alteration throughout the transformation pipeline.

### 2.8 Offline Runtime Guarantee (No Unnecessary Network Calls)
- The entire ULPF pipeline, OCSF schema validator, OSSEM reference data, Drain3 miner, and DuckDB storage execute 100% offline.
- No external cloud services (e.g. OpenAI, AWS, telemetry) are contacted unless the user explicitly configures an outbound `HTTPOutputAdapter` or `WebhookOutputAdapter`.

---

## 3. Security Hardening Checklist

| Security Control | Implementation Location | Status |
| :--- | :--- | :--- |
| **Payload Size Limits (10MB)** | `src/ulpf/core/security/limits.py` | Verified |
| **Nesting Depth Bounding (32)** | `src/ulpf/core/security/limits.py` | Verified |
| **XXE / DTD Injection Defense** | `src/ulpf/core/security/sanitize.py` & `xml_parser.py` | Verified |
| **CSV Formula Injection Defense** | `src/ulpf/core/security/sanitize.py` & `csv_parser.py` | Verified |
| **Path Traversal Protection** | `src/ulpf/core/security/path.py` | Verified |
| **Parameterized SQL (DuckDB)** | `src/ulpf/storage/duckdb/adapter.py` | Verified |
| **Secret Masking & Redaction** | `src/ulpf/core/security/secrets.py` | Verified |
| **SHA-256 Raw Immutability** | `src/ulpf/core/models/lineage.py` & `RawEvent` | Verified |
| **HMAC-SHA256 Webhook Signatures** | `src/ulpf/output/adapters/webhook.py` | Verified |
| **Offline Runtime Guarantee** | Core Framework Design | Verified |
| **Safe Error Handling** | Pipeline Error Isolation & CLI Messages | Verified |
