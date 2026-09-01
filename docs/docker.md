# Docker Deployment Guide

Deploy the ULPF framework and Fluent Bit log collector as a containerized stack using Docker Compose.

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                     Docker Compose Stack                         │
│                                                                  │
│  ┌──────────────────────┐      ┌──────────────────────────────┐ │
│  │   Fluent Bit          │      │   ULPF Framework             │ │
│  │   (log collector)     │─────▶│   (API + Processing Engine)  │ │
│  │                       │ HTTP │                              │ │
│  │   Port: 2020 (health) │      │   Port: 8000 (API + health)  │ │
│  └──────────────────────┘      └──────────┬───────────────────┘ │
│                                            │                     │
│                                    ┌───────▼───────┐             │
│                                    │   /data        │             │
│                                    │   (DuckDB vol) │             │
│                                    └───────────────┘             │
└──────────────────────────────────────────────────────────────────┘
```

## Prerequisites

- [Docker Engine](https://docs.docker.com/engine/install/) ≥ 24.0
- [Docker Compose](https://docs.docker.com/compose/install/) ≥ 2.20 (included with Docker Desktop)
- No internet access required at runtime (all dependencies baked into images)

## Quick Start

### 1. Validate Configuration

```bash
docker compose config
```

### 2. Build and Start

```bash
docker compose up --build -d
```

### 3. Verify Services

```bash
# Check service health
docker compose ps

# Test ULPF health endpoint
curl http://localhost:8000/health

# View logs
docker compose logs ulpf
docker compose logs fluentbit
```

### 4. Run CLI Commands Inside the Container

```bash
# System diagnostics
docker compose exec ulpf ulpf doctor

# Process sample log through full 8-stage pipeline
docker compose exec ulpf ulpf process /samples/linux.log

# Detect log format
docker compose exec ulpf ulpf detect /samples/apache.log

# View transformation lineage
docker compose exec ulpf ulpf lineage latest

# Run benchmark
docker compose exec ulpf ulpf benchmark
```

### 5. Stop the Stack

```bash
# Stop containers (data persists)
docker compose down

# Stop and remove data volume
docker compose down -v
```

## Services

### ULPF (`ulpf`)

| Property        | Value                                    |
| :-------------- | :--------------------------------------- |
| Image           | `python:3.13-slim-bookworm` (multi-stage)|
| User            | `ulpf` (UID 1000, non-root)             |
| Port            | `127.0.0.1:8000` (localhost only)        |
| Health Check    | `GET /health` every 30s                  |
| DuckDB Storage  | `/data/ulpf_events.duckdb` (persistent)  |
| Sample Logs     | `/samples/` (read-only mount)            |

### Fluent Bit (`fluentbit`)

| Property        | Value                                    |
| :-------------- | :--------------------------------------- |
| Image           | `fluent/fluent-bit:3.2` (official)       |
| User            | Default `fluent-bit` (non-root)          |
| Health Check    | `GET /api/v1/health` on port 2020        |
| Depends On      | `ulpf` service (healthy)                 |
| Log Input       | `/fluent-bit/demo-logs/` (tailed)        |
| Log Output      | `http://ulpf:8000/api/v1/ingest` (HTTP)  |

## Persistent Storage

DuckDB data lives on the named volume `ulpf-data`, mounted at `/data` inside the ULPF container.

```bash
# Inspect the volume
docker volume inspect ulpf-data

# Data survives container restarts
docker compose down       # containers removed
docker compose up -d      # data still there

# To reset all data
docker compose down -v    # removes the volume too
```

## Security

| Measure                 | Implementation                                           |
| :---------------------- | :------------------------------------------------------- |
| Non-root execution      | ULPF runs as `ulpf:1000`, Fluent Bit runs as default user|
| No secrets in images    | No API keys, tokens, or credentials baked in             |
| Local-only networking   | Port bound to `127.0.0.1`, bridge network only           |
| Read-only mounts        | Sample datasets and demo logs mounted as `:ro`           |
| Minimal base images     | Multi-stage build, slim Debian, Alpine for Fluent Bit    |
| Health checks           | Both services monitored with automatic restarts          |
| No external calls       | Zero runtime internet dependencies                       |

## Customisation

### Use Your Own Log Files

Mount your log directory into the Fluent Bit container:

```yaml
# docker-compose.override.yml
services:
  fluentbit:
    volumes:
      - /var/log/myapp:/fluent-bit/demo-logs:ro
```

### Custom Fluent Bit Configuration

```yaml
services:
  fluentbit:
    volumes:
      - ./my-fluent-bit.conf:/fluent-bit/etc/fluent-bit.conf:ro
```

### Different DuckDB Path

```yaml
services:
  ulpf:
    command: ["serve", "--host", "0.0.0.0", "--port", "8000", "--db", "/data/custom.duckdb"]
```

## Troubleshooting

### ULPF container not starting

```bash
# Check build logs
docker compose build --no-cache ulpf

# Check container logs
docker compose logs ulpf

# Shell into the container
docker compose exec ulpf bash
```

### Fluent Bit waiting for ULPF

Fluent Bit has `depends_on: ulpf (service_healthy)`. It won't start until ULPF passes its health check. Check ULPF health first:

```bash
docker compose logs ulpf
curl http://localhost:8000/health
```

### DuckDB permission errors

Ensure the `/data` volume is owned by UID 1000:

```bash
docker compose exec ulpf ls -la /data
```

### View processed events

```bash
docker compose exec ulpf ulpf lineage latest --json
```
