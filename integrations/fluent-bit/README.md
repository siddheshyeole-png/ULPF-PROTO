# Fluent Bit Integration for ULPF

This integration connects the official [Fluent Bit](https://github.com/fluent/fluent-bit) log forwarder as an external collection and transport layer for the Universal Log Pre-processing Framework (ULPF).

---

## 1. Architecture Overview

```
 ┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐       ┌─────────────────┐
 │   Log Files     │       │   Fluent Bit    │       │   ULPF Server   │       │     DuckDB      │
 │  (tail plugin)  │ ────> │  (http output)  │ ────> │ (/api/v1/ingest)│ ────> │ (OCSF + Lineage)│
 └─────────────────┘       └─────────────────┘       └─────────────────┘       └─────────────────┘
```

- **Collection**: Fluent Bit tails local log files, Kubernetes logs, syslog sockets, or event streams.
- **Transport**: Fluent Bit forwards batched log lines via HTTP POST to the ULPF ingestion endpoint (`http://127.0.0.1:8000/api/v1/ingest`).
- **Processing**: ULPF executes format detection, parsing (native or Drain3), OSSEM enrichment, semantic normalization, and OCSF v1.1.0 schema mapping.
- **Persistence**: Validated OCSF events and complete 8-stage lineage are stored in DuckDB.
- **Decoupling**: ULPF core remains fully functional standalone without requiring Fluent Bit.

---

## 2. Quickstart & Demonstration

### Step 1: Start ULPF Ingestion Server
```powershell
# From the project root
ulpf serve --host 127.0.0.1 --port 8000
```

### Step 2: Run Fluent Bit

#### Using Fluent Bit binary:
```powershell
cd integrations/fluent-bit
fluent-bit -c fluent-bit.conf
```

#### Using Docker:
```bash
docker run --rm -it --network host \
  -v $(pwd)/integrations/fluent-bit:/fluent-bit/etc \
  fluent/fluent-bit:latest \
  /fluent-bit/bin/fluent-bit -c /fluent-bit/etc/fluent-bit.conf
```

---

## 3. Demo Log Files Included

| File | Description | Processing Flow |
| :--- | :--- | :--- |
| [`demo-logs/auth.log`](file:///d:/ULPF-FRAMEWORK/integrations/fluent-bit/demo-logs/auth.log) | JSON & Syslog SSH authentication logs | Normalizes to OCSF `Authentication` (`3002`) |
| [`demo-logs/network.log`](file:///d:/ULPF-FRAMEWORK/integrations/fluent-bit/demo-logs/network.log) | JSON & CEF network flow and DNS logs | Normalizes to OCSF `Network Activity` (`4001`) |
| [`demo-logs/system.log`](file:///d:/ULPF-FRAMEWORK/integrations/fluent-bit/demo-logs/system.log) | Unstructured kernel & daemon messages | Template-mined via Drain3 adapter |

---

## 4. Verifying Normalized Events in DuckDB

Inspect the ingested events and their transformation lineage using the ULPF CLI:

```powershell
# Inspect event lineage
ulpf lineage <event_id>

# Export normalized OCSF event as NDJSON
ulpf export <event_id> --format ndjson
```
