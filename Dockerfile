# =============================================================================
# ULPF Framework — Multi-Stage Docker Build
# =============================================================================
# Base image: Python 3.13 slim (Debian Bookworm)
# Security:   Non-root user, no secrets, minimal attack surface
# Storage:    DuckDB on mounted volume /data
# Health:     Built-in HTTP health check on /health
# =============================================================================

# ---------------------------------------------------------------------------
# Stage 1: Builder — install build dependencies and compile wheels
# ---------------------------------------------------------------------------
FROM python:3.13-slim-bookworm AS builder

# Prevent Python from writing .pyc files and enable unbuffered stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /build

# Install build-essential for any C extensions (duckdb, etc.)
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        build-essential \
        gcc && \
    rm -rf /var/lib/apt/lists/*

# Copy only dependency metadata first (layer cache optimisation)
COPY pyproject.toml README.md ./
COPY src/ ./src/

# Build wheel with all optional dependencies for container runtime
RUN pip install --no-cache-dir --prefix=/install ".[api,drain]"

# ---------------------------------------------------------------------------
# Stage 2: Runtime — minimal image with only runtime dependencies
# ---------------------------------------------------------------------------
FROM python:3.13-slim-bookworm AS runtime

LABEL maintainer="ULPF Framework Team" \
      description="Universal Log Pre-processing Framework" \
      version="0.1.0"

# Prevent Python from writing .pyc files and enable unbuffered stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Install curl for health checks (minimal addition)
RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd --gid 1000 ulpf && \
    useradd --uid 1000 --gid ulpf --shell /bin/bash --create-home ulpf

# Copy installed Python packages from builder
COPY --from=builder /install /usr/local

# Copy application source (needed for schema files, datasets, etc.)
COPY --chown=ulpf:ulpf src/ /app/src/
COPY --chown=ulpf:ulpf pyproject.toml README.md /app/
COPY --chown=ulpf:ulpf datasets/samples/ /app/datasets/samples/
COPY --chown=ulpf:ulpf integrations/ /app/integrations/

# Install the package in the runtime image (editable-like access to schemas)
WORKDIR /app
RUN pip install --no-cache-dir --no-deps -e .

# Create persistent data directory for DuckDB
RUN mkdir -p /data && chown ulpf:ulpf /data

# Set ULPF environment
ENV ULPF_DATA_DIR=/data \
    ULPF_DB_PATH=/data/ulpf_events.duckdb

# Expose API port
EXPOSE 8000

# Health check: verify the API server responds
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Switch to non-root user
USER ulpf

# Default entrypoint: start the ULPF ingestion API server
# The --db flag points DuckDB to the persistent volume mount
ENTRYPOINT ["ulpf"]
CMD ["serve", "--host", "0.0.0.0", "--port", "8000", "--db", "/data/ulpf_events.duckdb"]
