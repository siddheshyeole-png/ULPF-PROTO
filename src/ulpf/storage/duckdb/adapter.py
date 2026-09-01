"""DuckDB concrete storage implementation for all ULPF domain models."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence
import duckdb

from ulpf.core.exceptions import DuckDBStorageError
from ulpf.core.interfaces.storage import StorageAdapter
from ulpf.core.logging import get_logger
from ulpf.core.models.source import Source
from ulpf.core.models.event import (
    RawEvent,
    ParsedEvent,
    SemanticEvent,
    NormalizedEvent,
    compute_sha256,
)
from ulpf.core.models.mapping import Mapping, MappingRule
from ulpf.core.models.lineage import TransformationStep, LineageRecord

logger = get_logger("storage.duckdb")


def _format_datetime(dt: datetime | None) -> str | None:
    """Format datetime to ISO 8601 string for DuckDB storage."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def _parse_datetime(dt_val: Any) -> datetime:
    """Parse datetime from DuckDB result column."""
    if isinstance(dt_val, datetime):
        if dt_val.tzinfo is None:
            return dt_val.replace(tzinfo=timezone.utc)
        return dt_val
    if isinstance(dt_val, str):
        parsed = datetime.fromisoformat(dt_val)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed
    return datetime.now(timezone.utc)


def _safe_json_loads(val: Any) -> dict[str, Any]:
    """Safely parse JSON string or return dictionary."""
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val:
        try:
            return json.loads(val)
        except Exception:
            return {}
    return {}


def _safe_json_dumps(val: Any) -> str:
    """Safely dump data structure to JSON string."""
    if val is None:
        return "{}"
    if isinstance(val, str):
        return val
    return json.dumps(val, default=str)


class DuckDBStorage(StorageAdapter):
    """DuckDB embedded database implementation for ULPF local storage."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        read_only: bool = False,
    ) -> None:
        """Initialize DuckDB storage adapter.

        Args:
            db_path: Path to .duckdb database file or ':memory:'
            read_only: Connect in read-only mode
        """
        self.db_path = str(db_path)
        self.read_only = read_only
        self._conn: duckdb.DuckDBPyConnection | None = None

    @property
    def engine_name(self) -> str:
        """Identifier for this storage engine."""
        return "duckdb"

    @property
    def is_in_memory(self) -> bool:
        """Check if adapter is running in in-memory mode."""
        return self.db_path == ":memory:"

    def _get_connection(self) -> duckdb.DuckDBPyConnection:
        """Get or open connection to DuckDB."""
        if self._conn is None:
            if not self.is_in_memory:
                parent_dir = Path(self.db_path).parent
                parent_dir.mkdir(parents=True, exist_ok=True)
            self._conn = duckdb.connect(
                database=self.db_path,
                read_only=self.read_only,
            )
            if not self.read_only:
                self.initialize()
        return self._conn

    def initialize(self) -> None:
        """Create tables and indexes for all ULPF domain models."""
        try:
            conn = self._get_connection()

            # 1. Sources table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sources (
                    source_id VARCHAR PRIMARY KEY,
                    name VARCHAR NOT NULL,
                    source_type VARCHAR NOT NULL,
                    location VARCHAR,
                    environment VARCHAR,
                    hostname VARCHAR,
                    is_active BOOLEAN NOT NULL,
                    metadata JSON,
                    created_at TIMESTAMP NOT NULL
                );
            """)

            # 2. Raw Events table (Immutable lossless raw storage with SHA-256 hash)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS raw_events (
                    event_id VARCHAR PRIMARY KEY,
                    source_id VARCHAR NOT NULL,
                    received_at TIMESTAMP NOT NULL,
                    raw_payload TEXT NOT NULL,
                    payload_hash VARCHAR NOT NULL,
                    metadata JSON
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_raw_events_hash ON raw_events (payload_hash);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_raw_events_source ON raw_events (source_id);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_raw_events_received ON raw_events (received_at);")

            # 3. Parsed Events table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS parsed_events (
                    parsed_id VARCHAR PRIMARY KEY,
                    raw_event_id VARCHAR NOT NULL,
                    payload_hash VARCHAR NOT NULL,
                    parser_name VARCHAR NOT NULL,
                    parser_version VARCHAR,
                    parsed_at TIMESTAMP NOT NULL,
                    extracted_fields JSON NOT NULL,
                    unextracted_data TEXT,
                    metadata JSON
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_parsed_events_raw ON parsed_events (raw_event_id);")

            # 4. Semantic Events table (Canonical vendor-neutral)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS semantic_events (
                    semantic_id VARCHAR PRIMARY KEY,
                    raw_event_id VARCHAR NOT NULL,
                    parsed_id VARCHAR,
                    payload_hash VARCHAR NOT NULL,
                    timestamp TIMESTAMP NOT NULL,
                    category VARCHAR NOT NULL,
                    action VARCHAR,
                    outcome VARCHAR,
                    severity VARCHAR,
                    actor JSON,
                    target JSON,
                    source_entity JSON,
                    attributes JSON,
                    unparsed_data TEXT,
                    metadata JSON
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_semantic_events_raw ON semantic_events (raw_event_id);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_semantic_events_cat ON semantic_events (category);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_semantic_events_ts ON semantic_events (timestamp);")

            # 5. Normalized Events table (OCSF target schema)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS normalized_events (
                    normalized_id VARCHAR PRIMARY KEY,
                    raw_event_id VARCHAR NOT NULL,
                    semantic_id VARCHAR,
                    payload_hash VARCHAR NOT NULL,
                    target_schema VARCHAR NOT NULL,
                    schema_version VARCHAR NOT NULL,
                    class_uid INTEGER,
                    class_name VARCHAR,
                    category_uid INTEGER,
                    normalized_data JSON NOT NULL,
                    unmapped_data JSON,
                    lineage JSON,
                    created_at TIMESTAMP NOT NULL
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_norm_events_raw ON normalized_events (raw_event_id);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_norm_events_schema ON normalized_events (target_schema, class_uid);")

            # 6. Mappings table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS mappings (
                    mapping_id VARCHAR PRIMARY KEY,
                    name VARCHAR NOT NULL,
                    source_format VARCHAR NOT NULL,
                    target_schema VARCHAR NOT NULL,
                    target_schema_version VARCHAR NOT NULL,
                    target_class_uid INTEGER,
                    target_class_name VARCHAR,
                    rules JSON NOT NULL,
                    confidence_score DOUBLE NOT NULL,
                    version VARCHAR NOT NULL,
                    is_active BOOLEAN NOT NULL,
                    metadata JSON,
                    created_at TIMESTAMP NOT NULL,
                    updated_at TIMESTAMP NOT NULL
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_mappings_format ON mappings (source_format, target_schema);")

            # 7. Transformation Steps table
            conn.execute("""
                CREATE TABLE IF NOT EXISTS transformation_steps (
                    step_id VARCHAR PRIMARY KEY,
                    stage VARCHAR NOT NULL,
                    step_name VARCHAR NOT NULL,
                    component VARCHAR NOT NULL,
                    component_version VARCHAR,
                    timestamp TIMESTAMP NOT NULL,
                    status VARCHAR NOT NULL,
                    input_event_id VARCHAR,
                    output_event_id VARCHAR,
                    duration_ms DOUBLE,
                    details JSON
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_steps_stage ON transformation_steps (stage);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_steps_input ON transformation_steps (input_event_id);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_steps_output ON transformation_steps (output_event_id);")

            # Compatibility table aliases for Phase 1 code
            conn.execute("""
                CREATE TABLE IF NOT EXISTS raw_logs (
                    id VARCHAR PRIMARY KEY,
                    raw_content TEXT NOT NULL,
                    source_uri VARCHAR,
                    sha256 VARCHAR NOT NULL UNIQUE,
                    ingested_at TIMESTAMP NOT NULL,
                    metadata JSON
                );
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS transformation_lineage (
                    raw_sha256 VARCHAR PRIMARY KEY,
                    raw_event_id VARCHAR,
                    event_id VARCHAR,
                    steps JSON NOT NULL,
                    created_at TIMESTAMP NOT NULL
                );
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_lineage_raw ON transformation_lineage (raw_event_id);")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_lineage_event ON transformation_lineage (event_id);")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_trail (
                    id VARCHAR PRIMARY KEY,
                    action VARCHAR NOT NULL,
                    component VARCHAR NOT NULL,
                    details JSON,
                    timestamp TIMESTAMP NOT NULL
                );
            """)

            logger.debug(f"Initialized DuckDB storage schema at {self.db_path}")
        except Exception as exc:
            msg = f"Failed to initialize DuckDB tables: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # 1. Source Storage
    # -------------------------------------------------------------------------

    def store_source(self, source: Source) -> str:
        """Store or update a source definition."""
        try:
            conn = self._get_connection()
            created_str = _format_datetime(source.created_at)
            meta_json = _safe_json_dumps(source.metadata)

            conn.execute(
                """
                INSERT OR REPLACE INTO sources
                (source_id, name, source_type, location, environment, hostname, is_active, metadata, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    source.source_id,
                    source.name,
                    source.source_type,
                    source.location,
                    source.environment,
                    source.hostname,
                    source.is_active,
                    meta_json,
                    created_str,
                ],
            )
            return source.source_id
        except Exception as exc:
            msg = f"Failed to store Source {source.source_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_source(self, source_id: str) -> Source | None:
        """Retrieve a source by source_id."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT source_id, name, source_type, location, environment, hostname, is_active, metadata, created_at
                FROM sources WHERE source_id = ?;
                """,
                [source_id],
            ).fetchone()

            if not row:
                return None

            return Source(
                source_id=row[0],
                name=row[1],
                source_type=row[2],
                location=row[3],
                environment=row[4],
                hostname=row[5],
                is_active=bool(row[6]),
                metadata=_safe_json_loads(row[7]),
                created_at=_parse_datetime(row[8]),
            )
        except Exception as exc:
            msg = f"Failed to get Source {source_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def list_sources(self, active_only: bool = False) -> list[Source]:
        """List registered sources."""
        try:
            conn = self._get_connection()
            query = "SELECT source_id, name, source_type, location, environment, hostname, is_active, metadata, created_at FROM sources"
            params: list[Any] = []
            if active_only:
                query += " WHERE is_active = true"
            query += " ORDER BY created_at ASC;"

            rows = conn.execute(query, params).fetchall()
            return [
                Source(
                    source_id=r[0],
                    name=r[1],
                    source_type=r[2],
                    location=r[3],
                    environment=r[4],
                    hostname=r[5],
                    is_active=bool(r[6]),
                    metadata=_safe_json_loads(r[7]),
                    created_at=_parse_datetime(r[8]),
                )
                for r in rows
            ]
        except Exception as exc:
            msg = f"Failed to list sources: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # 2. RawEvent Storage (Immutable & SHA-256 Integrity Enforced)
    # -------------------------------------------------------------------------

    def store_raw_event(self, event: RawEvent) -> str:
        """Store an immutable raw log event with SHA-256 integrity verification."""
        # 1. Hash mismatch detection
        if not event.verify_integrity():
            actual = compute_sha256(event.raw_payload)
            msg = f"Hash mismatch detected for event {event.event_id}: provided hash '{event.payload_hash}' does not match computed SHA-256 '{actual}'"
            logger.error(msg)
            raise DuckDBStorageError(msg)

        try:
            conn = self._get_connection()

            # 2. Immutability check: if record already exists, ensure it is not being modified
            existing = conn.execute(
                "SELECT event_id, payload_hash FROM raw_events WHERE event_id = ?;",
                [event.event_id],
            ).fetchone()

            if existing:
                if existing[1] != event.payload_hash:
                    msg = f"Cannot update immutable RawEvent '{event.event_id}': mutation is strictly prohibited"
                    logger.error(msg)
                    raise DuckDBStorageError(msg)
                return event.event_id  # Idempotent re-insert of identical record

            received_str = _format_datetime(event.received_at)
            meta_json = _safe_json_dumps(event.metadata)

            conn.execute(
                """
                INSERT INTO raw_events (event_id, source_id, received_at, raw_payload, payload_hash, metadata)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                [
                    event.event_id,
                    event.source_id,
                    received_str,
                    event.raw_payload,
                    event.payload_hash,
                    meta_json,
                ],
            )

            # Also maintain compatibility raw_logs table
            conn.execute(
                """
                INSERT OR IGNORE INTO raw_logs (id, raw_content, source_uri, sha256, ingested_at, metadata)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                [
                    event.event_id,
                    event.raw_payload,
                    event.source_id,
                    event.payload_hash,
                    received_str,
                    meta_json,
                ],
            )

            return event.event_id
        except DuckDBStorageError:
            raise
        except Exception as exc:
            msg = f"Failed to store RawEvent {event.event_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def store_raw_events_batch(self, events: Sequence[RawEvent]) -> list[str]:
        """Atomically store a batch of raw log events in a single transaction."""
        if not events:
            return []

        raw_rows = []
        compat_rows = []
        stored_ids: list[str] = []
        for event in events:
            if not event.verify_integrity():
                actual = compute_sha256(event.raw_payload)
                msg = f"Hash mismatch detected in batch for event {event.event_id}: provided '{event.payload_hash}' != actual '{actual}'"
                logger.error(msg)
                raise DuckDBStorageError(msg)

            received_str = _format_datetime(event.received_at)
            meta_json = _safe_json_dumps(event.metadata)
            raw_rows.append((
                event.event_id,
                event.source_id,
                received_str,
                event.raw_payload,
                event.payload_hash,
                meta_json,
            ))
            compat_rows.append((
                event.event_id,
                event.raw_payload,
                event.source_id,
                event.payload_hash,
                received_str,
                meta_json,
            ))
            stored_ids.append(event.event_id)

        conn = self._get_connection()
        try:
            conn.execute("BEGIN TRANSACTION;")
            conn.executemany(
                """
                INSERT OR REPLACE INTO raw_events (event_id, source_id, received_at, raw_payload, payload_hash, metadata)
                VALUES (?, ?, ?, ?, ?, ?);
                """,
                raw_rows,
            )
            conn.execute("COMMIT;")
            return stored_ids
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = f"Batch raw event storage transaction failed and was rolled back: {exc}"
            logger.error(msg)
            if isinstance(exc, DuckDBStorageError):
                raise
            raise DuckDBStorageError(msg) from exc

    def get_raw_event(self, event_id: str) -> RawEvent | None:
        """Retrieve a raw event by event_id."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT event_id, source_id, received_at, raw_payload, payload_hash, metadata
                FROM raw_events WHERE event_id = ?;
                """,
                [event_id],
            ).fetchone()

            if not row:
                return None

            return RawEvent(
                event_id=row[0],
                source_id=row[1],
                received_at=_parse_datetime(row[2]),
                raw_payload=row[3],
                payload_hash=row[4],
                metadata=_safe_json_loads(row[5]),
            )
        except Exception as exc:
            msg = f"Failed to get RawEvent {event_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_raw_event_by_hash(self, payload_hash: str) -> RawEvent | None:
        """Retrieve a raw event by its SHA-256 payload hash."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT event_id, source_id, received_at, raw_payload, payload_hash, metadata
                FROM raw_events WHERE payload_hash = ?;
                """,
                [payload_hash],
            ).fetchone()

            if not row:
                return None

            return RawEvent(
                event_id=row[0],
                source_id=row[1],
                received_at=_parse_datetime(row[2]),
                raw_payload=row[3],
                payload_hash=row[4],
                metadata=_safe_json_loads(row[5]),
            )
        except Exception as exc:
            msg = f"Failed to get RawEvent by hash {payload_hash}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def list_raw_events(
        self,
        source_id: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[RawEvent]:
        """Query raw log events with source and timestamp filtering."""
        try:
            conn = self._get_connection()
            query = "SELECT event_id, source_id, received_at, raw_payload, payload_hash, metadata FROM raw_events WHERE 1=1"
            params: list[Any] = []

            if source_id:
                query += " AND source_id = ?"
                params.append(source_id)
            if start_time:
                query += " AND received_at >= ?"
                params.append(_format_datetime(start_time))
            if end_time:
                query += " AND received_at <= ?"
                params.append(_format_datetime(end_time))

            query += " ORDER BY received_at ASC LIMIT ? OFFSET ?;"
            params.extend([limit, offset])

            rows = conn.execute(query, params).fetchall()
            return [
                RawEvent(
                    event_id=r[0],
                    source_id=r[1],
                    received_at=_parse_datetime(r[2]),
                    raw_payload=r[3],
                    payload_hash=r[4],
                    metadata=_safe_json_loads(r[5]),
                )
                for r in rows
            ]
        except Exception as exc:
            msg = f"Failed to list raw events: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # 3. ParsedEvent Storage
    # -------------------------------------------------------------------------

    def store_parsed_event(self, event: ParsedEvent) -> str:
        """Store a parsed structured event."""
        try:
            conn = self._get_connection()
            parsed_str = _format_datetime(event.parsed_at)
            extracted_json = _safe_json_dumps(event.extracted_fields)
            meta_json = _safe_json_dumps(event.metadata)

            conn.execute(
                """
                INSERT OR REPLACE INTO parsed_events
                (parsed_id, raw_event_id, payload_hash, parser_name, parser_version, parsed_at, extracted_fields, unextracted_data, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    event.parsed_id,
                    event.raw_event_id,
                    event.payload_hash,
                    event.parser_name,
                    event.parser_version,
                    parsed_str,
                    extracted_json,
                    event.unextracted_data,
                    meta_json,
                ],
            )
            return event.parsed_id
        except Exception as exc:
            msg = f"Failed to store ParsedEvent {event.parsed_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def store_parsed_events_batch(self, events: Sequence[ParsedEvent]) -> list[str]:
        """Atomically store a batch of parsed events."""
        if not events:
            return []
        conn = self._get_connection()
        parsed_rows = []
        stored_ids: list[str] = []
        for event in events:
            parsed_str = _format_datetime(event.parsed_at)
            extracted_json = _safe_json_dumps(event.extracted_fields)
            meta_json = _safe_json_dumps(event.metadata)
            parsed_rows.append((
                event.parsed_id,
                event.raw_event_id,
                event.payload_hash,
                event.parser_name,
                event.parser_version,
                parsed_str,
                extracted_json,
                event.unextracted_data,
                meta_json,
            ))
            stored_ids.append(event.parsed_id)

        try:
            conn.execute("BEGIN TRANSACTION;")
            conn.executemany(
                """
                INSERT OR REPLACE INTO parsed_events
                (parsed_id, raw_event_id, payload_hash, parser_name, parser_version, parsed_at, extracted_fields, unextracted_data, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                parsed_rows,
            )
            conn.execute("COMMIT;")
            return stored_ids
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = f"Batch parsed event storage failed: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = f"Batch parsed event storage failed: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_parsed_event(self, parsed_id: str) -> ParsedEvent | None:
        """Retrieve parsed event by ID."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT parsed_id, raw_event_id, payload_hash, parser_name, parser_version, parsed_at, extracted_fields, unextracted_data, metadata
                FROM parsed_events WHERE parsed_id = ?;
                """,
                [parsed_id],
            ).fetchone()

            if not row:
                return None

            return ParsedEvent(
                parsed_id=row[0],
                raw_event_id=row[1],
                payload_hash=row[2],
                parser_name=row[3],
                parser_version=row[4],
                parsed_at=_parse_datetime(row[5]),
                extracted_fields=_safe_json_loads(row[6]),
                unextracted_data=row[7],
                metadata=_safe_json_loads(row[8]),
            )
        except Exception as exc:
            msg = f"Failed to get ParsedEvent {parsed_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_parsed_events_by_raw_id(self, raw_event_id: str) -> list[ParsedEvent]:
        """Retrieve all parsed events for a given raw event."""
        try:
            conn = self._get_connection()
            rows = conn.execute(
                """
                SELECT parsed_id, raw_event_id, payload_hash, parser_name, parser_version, parsed_at, extracted_fields, unextracted_data, metadata
                FROM parsed_events WHERE raw_event_id = ? ORDER BY parsed_at ASC;
                """,
                [raw_event_id],
            ).fetchall()

            return [
                ParsedEvent(
                    parsed_id=r[0],
                    raw_event_id=r[1],
                    payload_hash=r[2],
                    parser_name=r[3],
                    parser_version=r[4],
                    parsed_at=_parse_datetime(r[5]),
                    extracted_fields=_safe_json_loads(r[6]),
                    unextracted_data=r[7],
                    metadata=_safe_json_loads(r[8]),
                )
                for r in rows
            ]
        except Exception as exc:
            msg = f"Failed to get ParsedEvents for raw event {raw_event_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def list_parsed_events(
        self,
        parser_name: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[ParsedEvent]:
        """Query parsed events with filters."""
        try:
            conn = self._get_connection()
            query = "SELECT parsed_id, raw_event_id, payload_hash, parser_name, parser_version, parsed_at, extracted_fields, unextracted_data, metadata FROM parsed_events WHERE 1=1"
            params: list[Any] = []

            if parser_name:
                query += " AND parser_name = ?"
                params.append(parser_name)
            if start_time:
                query += " AND parsed_at >= ?"
                params.append(_format_datetime(start_time))
            if end_time:
                query += " AND parsed_at <= ?"
                params.append(_format_datetime(end_time))

            query += " ORDER BY parsed_at ASC LIMIT ? OFFSET ?;"
            params.extend([limit, offset])

            rows = conn.execute(query, params).fetchall()
            return [
                ParsedEvent(
                    parsed_id=r[0],
                    raw_event_id=r[1],
                    payload_hash=r[2],
                    parser_name=r[3],
                    parser_version=r[4],
                    parsed_at=_parse_datetime(r[5]),
                    extracted_fields=_safe_json_loads(r[6]),
                    unextracted_data=r[7],
                    metadata=_safe_json_loads(r[8]),
                )
                for r in rows
            ]
        except Exception as exc:
            msg = f"Failed to list parsed events: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # 4. SemanticEvent Storage
    # -------------------------------------------------------------------------

    def store_semantic_event(self, event: SemanticEvent) -> str:
        """Store a canonical vendor-neutral semantic event."""
        try:
            conn = self._get_connection()
            ts_str = _format_datetime(event.timestamp)

            conn.execute(
                """
                INSERT OR REPLACE INTO semantic_events
                (semantic_id, raw_event_id, parsed_id, payload_hash, timestamp, category, action, outcome, severity, actor, target, source_entity, attributes, unparsed_data, metadata)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    event.semantic_id,
                    event.raw_event_id,
                    event.parsed_id,
                    event.payload_hash,
                    ts_str,
                    event.category,
                    event.action,
                    event.outcome,
                    event.severity,
                    _safe_json_dumps(event.actor),
                    _safe_json_dumps(event.target),
                    _safe_json_dumps(event.source_entity),
                    _safe_json_dumps(event.attributes),
                    event.unparsed_data,
                    _safe_json_dumps(event.metadata),
                ],
            )
            return event.semantic_id
        except Exception as exc:
            msg = f"Failed to store SemanticEvent {event.semantic_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def store_semantic_events_batch(self, events: Sequence[SemanticEvent]) -> list[str]:
        """Atomically store a batch of semantic events."""
        if not events:
            return []
        conn = self._get_connection()
        sem_rows = []
        stored_ids: list[str] = []
        for event in events:
            ts_str = _format_datetime(event.timestamp)
            sem_rows.append((
                event.semantic_id,
                event.raw_event_id,
                event.parsed_id,
                event.payload_hash,
                ts_str,
                event.category,
                event.action,
                event.outcome,
                event.severity,
                _safe_json_dumps(event.actor),
                _safe_json_dumps(event.target),
                _safe_json_dumps(event.source_entity),
                _safe_json_dumps(event.attributes),
                event.unparsed_data,
                _safe_json_dumps(event.metadata),
            ))
            stored_ids.append(event.semantic_id)

        try:
            conn.execute("BEGIN TRANSACTION;")
            try:
                conn.executemany(
                    """
                    INSERT INTO semantic_events
                    (semantic_id, raw_event_id, parsed_id, payload_hash, timestamp, category, action, outcome, severity, actor, target, source_entity, attributes, unparsed_data, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    sem_rows,
                )
            except Exception:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO semantic_events
                    (semantic_id, raw_event_id, parsed_id, payload_hash, timestamp, category, action, outcome, severity, actor, target, source_entity, attributes, unparsed_data, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    sem_rows,
                )
            conn.execute("COMMIT;")
            return stored_ids
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = f"Batch semantic event storage failed: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_semantic_event(self, semantic_id: str) -> SemanticEvent | None:
        """Retrieve semantic event by ID."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT semantic_id, raw_event_id, parsed_id, payload_hash, timestamp, category, action, outcome, severity, actor, target, source_entity, attributes, unparsed_data, metadata
                FROM semantic_events WHERE semantic_id = ?;
                """,
                [semantic_id],
            ).fetchone()

            if not row:
                return None

            return SemanticEvent(
                semantic_id=row[0],
                raw_event_id=row[1],
                parsed_id=row[2],
                payload_hash=row[3],
                timestamp=_parse_datetime(row[4]),
                category=row[5],
                action=row[6],
                outcome=row[7],
                severity=row[8],
                actor=_safe_json_loads(row[9]),
                target=_safe_json_loads(row[10]),
                source_entity=_safe_json_loads(row[11]),
                attributes=_safe_json_loads(row[12]),
                unparsed_data=row[13],
                metadata=_safe_json_loads(row[14]),
            )
        except Exception as exc:
            msg = f"Failed to get SemanticEvent {semantic_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_semantic_events_by_raw_id(self, raw_event_id: str) -> list[SemanticEvent]:
        """Retrieve all semantic events for a raw event."""
        try:
            conn = self._get_connection()
            rows = conn.execute(
                """
                SELECT semantic_id, raw_event_id, parsed_id, payload_hash, timestamp, category, action, outcome, severity, actor, target, source_entity, attributes, unparsed_data, metadata
                FROM semantic_events WHERE raw_event_id = ? ORDER BY timestamp ASC;
                """,
                [raw_event_id],
            ).fetchall()

            return [
                SemanticEvent(
                    semantic_id=r[0],
                    raw_event_id=r[1],
                    parsed_id=r[2],
                    payload_hash=r[3],
                    timestamp=_parse_datetime(r[4]),
                    category=r[5],
                    action=r[6],
                    outcome=r[7],
                    severity=r[8],
                    actor=_safe_json_loads(r[9]),
                    target=_safe_json_loads(r[10]),
                    source_entity=_safe_json_loads(r[11]),
                    attributes=_safe_json_loads(r[12]),
                    unparsed_data=r[13],
                    metadata=_safe_json_loads(r[14]),
                )
                for r in rows
            ]
        except Exception as exc:
            msg = f"Failed to get SemanticEvents for raw event {raw_event_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def list_semantic_events(
        self,
        category: str | None = None,
        action: str | None = None,
        severity: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[SemanticEvent]:
        """Query semantic events with multi-dimensional filtering."""
        try:
            conn = self._get_connection()
            query = "SELECT semantic_id, raw_event_id, parsed_id, payload_hash, timestamp, category, action, outcome, severity, actor, target, source_entity, attributes, unparsed_data, metadata FROM semantic_events WHERE 1=1"
            params: list[Any] = []

            if category:
                query += " AND category = ?"
                params.append(category)
            if action:
                query += " AND action = ?"
                params.append(action)
            if severity:
                query += " AND severity = ?"
                params.append(severity)
            if start_time:
                query += " AND timestamp >= ?"
                params.append(_format_datetime(start_time))
            if end_time:
                query += " AND timestamp <= ?"
                params.append(_format_datetime(end_time))

            query += " ORDER BY timestamp ASC LIMIT ? OFFSET ?;"
            params.extend([limit, offset])

            rows = conn.execute(query, params).fetchall()
            return [
                SemanticEvent(
                    semantic_id=r[0],
                    raw_event_id=r[1],
                    parsed_id=r[2],
                    payload_hash=r[3],
                    timestamp=_parse_datetime(r[4]),
                    category=r[5],
                    action=r[6],
                    outcome=r[7],
                    severity=r[8],
                    actor=_safe_json_loads(r[9]),
                    target=_safe_json_loads(r[10]),
                    source_entity=_safe_json_loads(r[11]),
                    attributes=_safe_json_loads(r[12]),
                    unparsed_data=r[13],
                    metadata=_safe_json_loads(r[14]),
                )
                for r in rows
            ]
        except Exception as exc:
            msg = f"Failed to list semantic events: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # 5. NormalizedEvent Storage
    # -------------------------------------------------------------------------

    def store_normalized_event(self, event: NormalizedEvent) -> str:
        """Store a fully normalized OCSF/target schema event."""
        try:
            conn = self._get_connection()
            created_str = _format_datetime(event.created_at)
            norm_json = _safe_json_dumps(event.normalized_data)
            unmapped_json = _safe_json_dumps(event.unmapped_data)
            lineage_json = (
                _safe_json_dumps(event.lineage.model_dump(mode="json"))
                if event.lineage
                else "{}"
            )

            conn.execute(
                """
                INSERT OR REPLACE INTO normalized_events
                (normalized_id, raw_event_id, semantic_id, payload_hash, target_schema, schema_version, class_uid, class_name, category_uid, normalized_data, unmapped_data, lineage, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    event.normalized_id,
                    event.raw_event_id,
                    event.semantic_id,
                    event.payload_hash,
                    event.target_schema,
                    event.schema_version,
                    event.class_uid,
                    event.class_name,
                    event.category_uid,
                    norm_json,
                    unmapped_json,
                    lineage_json,
                    created_str,
                ],
            )
            return event.normalized_id
        except Exception as exc:
            msg = f"Failed to store NormalizedEvent {event.normalized_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def store_normalized_events_batch(self, events: Sequence[NormalizedEvent]) -> list[str]:
        """Atomically store a batch of normalized events."""
        if not events:
            return []
        conn = self._get_connection()
        norm_rows = []
        stored_ids: list[str] = []
        for event in events:
            created_str = _format_datetime(event.created_at)
            norm_json = _safe_json_dumps(event.normalized_data)
            unmapped_json = _safe_json_dumps(event.unmapped_data)
            lineage_json = (
                _safe_json_dumps(event.lineage.model_dump(mode="json"))
                if event.lineage
                else "{}"
            )
            norm_rows.append((
                event.normalized_id,
                event.raw_event_id,
                event.semantic_id,
                event.payload_hash,
                event.target_schema,
                event.schema_version,
                event.class_uid,
                event.class_name,
                event.category_uid,
                norm_json,
                unmapped_json,
                lineage_json,
                created_str,
            ))
            stored_ids.append(event.normalized_id)

        try:
            conn.execute("BEGIN TRANSACTION;")
            try:
                conn.executemany(
                    """
                    INSERT INTO normalized_events
                    (normalized_id, raw_event_id, semantic_id, payload_hash, target_schema, schema_version, class_uid, class_name, category_uid, normalized_data, unmapped_data, lineage, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    norm_rows,
                )
            except Exception:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO normalized_events
                    (normalized_id, raw_event_id, semantic_id, payload_hash, target_schema, schema_version, class_uid, class_name, category_uid, normalized_data, unmapped_data, lineage, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    norm_rows,
                )
            conn.execute("COMMIT;")
            return stored_ids
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = f"Batch normalized event storage failed: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_normalized_event(self, normalized_id: str) -> NormalizedEvent | None:
        """Retrieve normalized event by ID."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT normalized_id, raw_event_id, semantic_id, payload_hash, target_schema, schema_version, class_uid, class_name, category_uid, normalized_data, unmapped_data, lineage, created_at
                FROM normalized_events WHERE normalized_id = ?;
                """,
                [normalized_id],
            ).fetchone()

            if not row:
                return None

            lineage_dict = _safe_json_loads(row[11])
            lineage_obj = LineageRecord(**lineage_dict) if lineage_dict and "raw_sha256" in lineage_dict else None

            return NormalizedEvent(
                normalized_id=row[0],
                raw_event_id=row[1],
                semantic_id=row[2],
                payload_hash=row[3],
                target_schema=row[4],
                schema_version=row[5],
                class_uid=row[6],
                class_name=row[7],
                category_uid=row[8],
                normalized_data=_safe_json_loads(row[9]),
                unmapped_data=_safe_json_loads(row[10]),
                lineage=lineage_obj,
                created_at=_parse_datetime(row[12]),
            )
        except Exception as exc:
            msg = f"Failed to get NormalizedEvent {normalized_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_normalized_events_by_raw_id(self, raw_event_id: str) -> list[NormalizedEvent]:
        """Retrieve all normalized events generated from a specific RawEvent."""
        try:
            conn = self._get_connection()
            rows = conn.execute(
                """
                SELECT normalized_id, raw_event_id, semantic_id, payload_hash, target_schema, schema_version, class_uid, class_name, category_uid, normalized_data, unmapped_data, lineage, created_at
                FROM normalized_events WHERE raw_event_id = ?;
                """,
                [raw_event_id],
            ).fetchall()

            result = []
            for row in rows:
                lineage_dict = _safe_json_loads(row[11])
                lineage_obj = LineageRecord(**lineage_dict) if lineage_dict and "raw_sha256" in lineage_dict else None
                result.append(
                    NormalizedEvent(
                        normalized_id=row[0],
                        raw_event_id=row[1],
                        semantic_id=row[2],
                        payload_hash=row[3],
                        target_schema=row[4],
                        schema_version=row[5],
                        class_uid=row[6],
                        class_name=row[7],
                        category_uid=row[8],
                        normalized_data=_safe_json_loads(row[9]),
                        unmapped_data=_safe_json_loads(row[10]),
                        lineage=lineage_obj,
                        created_at=_parse_datetime(row[12]),
                    )
                )
            return result
        except Exception as exc:
            msg = f"Failed to get NormalizedEvents for raw_event_id {raw_event_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def list_normalized_events(
        self,
        class_uid: int | None = None,
        target_schema: str | None = None,
        start_time: datetime | None = None,
        end_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[NormalizedEvent]:
        """Query normalized events with schema and timestamp filtering."""
        try:
            conn = self._get_connection()
            query = "SELECT normalized_id, raw_event_id, semantic_id, payload_hash, target_schema, schema_version, class_uid, class_name, category_uid, normalized_data, unmapped_data, lineage, created_at FROM normalized_events WHERE 1=1"
            params: list[Any] = []

            if class_uid is not None:
                query += " AND class_uid = ?"
                params.append(class_uid)
            if target_schema:
                query += " AND target_schema = ?"
                params.append(target_schema)
            if start_time:
                query += " AND created_at >= ?"
                params.append(_format_datetime(start_time))
            if end_time:
                query += " AND created_at <= ?"
                params.append(_format_datetime(end_time))

            query += " ORDER BY created_at ASC LIMIT ? OFFSET ?;"
            params.extend([limit, offset])

            rows = conn.execute(query, params).fetchall()
            result = []
            for row in rows:
                lineage_dict = _safe_json_loads(row[11])
                lineage_obj = LineageRecord(**lineage_dict) if lineage_dict and "raw_sha256" in lineage_dict else None
                result.append(
                    NormalizedEvent(
                        normalized_id=row[0],
                        raw_event_id=row[1],
                        semantic_id=row[2],
                        payload_hash=row[3],
                        target_schema=row[4],
                        schema_version=row[5],
                        class_uid=row[6],
                        class_name=row[7],
                        category_uid=row[8],
                        normalized_data=_safe_json_loads(row[9]),
                        unmapped_data=_safe_json_loads(row[10]),
                        lineage=lineage_obj,
                        created_at=_parse_datetime(row[12]),
                    )
                )
            return result
        except Exception as exc:
            msg = f"Failed to list normalized events: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # 6. Mapping Storage
    # -------------------------------------------------------------------------

    def store_mapping(self, mapping: Mapping) -> str:
        """Store or update a schema mapping definition."""
        try:
            conn = self._get_connection()
            rules_json = json.dumps([r.model_dump(mode="json") for r in mapping.rules])
            created_str = _format_datetime(mapping.created_at)
            updated_str = _format_datetime(mapping.updated_at)
            meta_json = _safe_json_dumps(mapping.metadata)

            conn.execute(
                """
                INSERT OR REPLACE INTO mappings
                (mapping_id, name, source_format, target_schema, target_schema_version, target_class_uid, target_class_name, rules, confidence_score, version, is_active, metadata, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    mapping.mapping_id,
                    mapping.name,
                    mapping.source_format,
                    mapping.target_schema,
                    mapping.target_schema_version,
                    mapping.target_class_uid,
                    mapping.target_class_name,
                    rules_json,
                    mapping.confidence_score,
                    mapping.version,
                    mapping.is_active,
                    meta_json,
                    created_str,
                    updated_str,
                ],
            )
            return mapping.mapping_id
        except Exception as exc:
            msg = f"Failed to store Mapping {mapping.mapping_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_mapping(self, mapping_id: str) -> Mapping | None:
        """Retrieve mapping by ID."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT mapping_id, name, source_format, target_schema, target_schema_version, target_class_uid, target_class_name, rules, confidence_score, version, is_active, metadata, created_at, updated_at
                FROM mappings WHERE mapping_id = ?;
                """,
                [mapping_id],
            ).fetchone()

            if not row:
                return None

            raw_rules = _safe_json_loads(row[7])
            rules = [MappingRule(**r) for r in raw_rules] if isinstance(raw_rules, list) else []

            return Mapping(
                mapping_id=row[0],
                name=row[1],
                source_format=row[2],
                target_schema=row[3],
                target_schema_version=row[4],
                target_class_uid=row[5],
                target_class_name=row[6],
                rules=rules,
                confidence_score=float(row[8]),
                version=row[9],
                is_active=bool(row[10]),
                metadata=_safe_json_loads(row[11]),
                created_at=_parse_datetime(row[12]),
                updated_at=_parse_datetime(row[13]),
            )
        except Exception as exc:
            msg = f"Failed to get Mapping {mapping_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_mapping_by_format(
        self, source_format: str, target_schema: str = "ocsf"
    ) -> Mapping | None:
        """Retrieve active mapping for a given source format and schema."""
        try:
            conn = self._get_connection()
            row = conn.execute(
                """
                SELECT mapping_id, name, source_format, target_schema, target_schema_version, target_class_uid, target_class_name, rules, confidence_score, version, is_active, metadata, created_at, updated_at
                FROM mappings WHERE source_format = ? AND target_schema = ? AND is_active = true
                ORDER BY confidence_score DESC, updated_at DESC LIMIT 1;
                """,
                [source_format, target_schema],
            ).fetchone()

            if not row:
                return None

            raw_rules = _safe_json_loads(row[7])
            rules = [MappingRule(**r) for r in raw_rules] if isinstance(raw_rules, list) else []

            return Mapping(
                mapping_id=row[0],
                name=row[1],
                source_format=row[2],
                target_schema=row[3],
                target_schema_version=row[4],
                target_class_uid=row[5],
                target_class_name=row[6],
                rules=rules,
                confidence_score=float(row[8]),
                version=row[9],
                is_active=bool(row[10]),
                metadata=_safe_json_loads(row[11]),
                created_at=_parse_datetime(row[12]),
                updated_at=_parse_datetime(row[13]),
            )
        except Exception as exc:
            msg = f"Failed to get Mapping for format {source_format}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def list_mappings(self, is_active: bool | None = None) -> list[Mapping]:
        """List schema mappings."""
        try:
            conn = self._get_connection()
            query = "SELECT mapping_id, name, source_format, target_schema, target_schema_version, target_class_uid, target_class_name, rules, confidence_score, version, is_active, metadata, created_at, updated_at FROM mappings"
            params: list[Any] = []
            if is_active is not None:
                query += " WHERE is_active = ?"
                params.append(is_active)
            query += " ORDER BY name ASC;"

            rows = conn.execute(query, params).fetchall()
            mappings = []
            for r in rows:
                raw_rules = _safe_json_loads(r[7])
                rules = [MappingRule(**rule) for rule in raw_rules] if isinstance(raw_rules, list) else []
                mappings.append(
                    Mapping(
                        mapping_id=r[0],
                        name=r[1],
                        source_format=r[2],
                        target_schema=r[3],
                        target_schema_version=r[4],
                        target_class_uid=r[5],
                        target_class_name=r[6],
                        rules=rules,
                        confidence_score=float(r[8]),
                        version=r[9],
                        is_active=bool(r[10]),
                        metadata=_safe_json_loads(r[11]),
                        created_at=_parse_datetime(r[12]),
                        updated_at=_parse_datetime(r[13]),
                    )
                )
            return mappings
        except Exception as exc:
            msg = f"Failed to list mappings: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # 7. Transformation Steps & Lineage Storage
    # -------------------------------------------------------------------------

    def store_transformation_step(self, step: TransformationStep) -> str:
        """Store an individual transformation step."""
        try:
            conn = self._get_connection()
            ts_str = _format_datetime(step.timestamp)
            details_json = _safe_json_dumps(step.details)

            conn.execute(
                """
                INSERT OR REPLACE INTO transformation_steps
                (step_id, stage, step_name, component, component_version, timestamp, status, input_event_id, output_event_id, duration_ms, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                [
                    step.step_id,
                    step.stage,
                    step.step_name,
                    step.component,
                    step.component_version,
                    ts_str,
                    step.status,
                    step.input_event_id,
                    step.output_event_id,
                    step.duration_ms,
                    details_json,
                ],
            )
            return step.step_id
        except Exception as exc:
            msg = f"Failed to store TransformationStep {step.step_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def store_transformation_steps_batch(
        self, steps: Sequence[TransformationStep]
    ) -> list[str]:
        """Atomically store a batch of transformation steps."""
        if not steps:
            return []
        conn = self._get_connection()
        step_rows = []
        stored_ids: list[str] = []
        for step in steps:
            ts_str = _format_datetime(step.timestamp)
            details_json = _safe_json_dumps(step.details)
            step_rows.append((
                step.step_id,
                step.stage,
                step.step_name,
                step.component,
                step.component_version,
                ts_str,
                step.status,
                step.input_event_id or step.input_ref,
                step.output_event_id or step.output_ref,
                step.duration_ms,
                details_json,
            ))
            stored_ids.append(step.step_id)

        try:
            conn.execute("BEGIN TRANSACTION;")
            conn.executemany(
                """
                INSERT OR REPLACE INTO transformation_steps
                (step_id, stage, step_name, component, component_version, timestamp, status, input_event_id, output_event_id, duration_ms, details)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                step_rows,
            )
            conn.execute("COMMIT;")
            return stored_ids
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = f"Batch transformation steps storage failed: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_transformation_steps_for_event(self, event_id: str) -> list[TransformationStep]:
        """Retrieve all transformation steps linked to an event (input or output)."""
        try:
            conn = self._get_connection()
            rows = conn.execute(
                """
                SELECT step_id, stage, step_name, component, component_version, timestamp, status, input_event_id, output_event_id, duration_ms, details
                FROM transformation_steps
                WHERE input_event_id = ? OR output_event_id = ?
                ORDER BY timestamp ASC;
                """,
                [event_id, event_id],
            ).fetchall()

            return [
                TransformationStep(
                    step_id=r[0],
                    stage=r[1],
                    step_name=r[2],
                    component=r[3],
                    component_version=r[4],
                    timestamp=_parse_datetime(r[5]),
                    status=r[6],
                    input_event_id=r[7],
                    output_event_id=r[8],
                    duration_ms=r[9],
                    details=_safe_json_loads(r[10]),
                )
                for r in rows
            ]
        except Exception as exc:
            msg = f"Failed to get transformation steps for event {event_id}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def store_lineage(self, lineage: LineageRecord) -> str:
        """Store transformation lineage record in both steps and legacy lineage tables."""
        try:
            self.store_transformation_steps_batch(lineage.steps)
            conn = self._get_connection()
            steps_json = json.dumps([s.model_dump(mode="json") for s in lineage.steps])
            created_str = _format_datetime(lineage.created_at)

            conn.execute(
                """
                INSERT OR REPLACE INTO transformation_lineage (raw_sha256, raw_event_id, event_id, steps, created_at)
                VALUES (?, ?, ?, ?, ?);
                """,
                [
                    lineage.raw_sha256,
                    lineage.raw_event_id,
                    lineage.event_id,
                    steps_json,
                    created_str,
                ],
            )
            return lineage.raw_sha256
        except Exception as exc:
            msg = f"Failed to store lineage record: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def store_lineages_batch(self, lineages: Sequence[LineageRecord]) -> list[str]:
        """Atomically store a batch of lineage records and their transformation steps."""
        if not lineages:
            return []
        conn = self._get_connection()
        try:
            conn.execute("BEGIN TRANSACTION;")
            lin_rows = []
            all_steps: list[tuple[Any, ...]] = []
            stored_hashes: list[str] = []

            for lin in lineages:
                ev_id = lin.event_id or lin.raw_event_id or ""
                created_str = _format_datetime(lin.created_at)
                steps_json = json.dumps([s.model_dump(mode="json") for s in lin.steps])
                lin_rows.append((
                    lin.raw_sha256,
                    lin.raw_event_id,
                    ev_id,
                    steps_json,
                    created_str,
                ))
                stored_hashes.append(lin.raw_sha256)

                for step in lin.steps:
                    ts_str = _format_datetime(step.timestamp)
                    details_json = _safe_json_dumps(step.details)
                    all_steps.append((
                        step.step_id,
                        step.stage,
                        step.step_name,
                        step.component,
                        step.component_version,
                        ts_str,
                        step.status,
                        step.input_event_id or step.input_ref or lin.raw_event_id,
                        step.output_event_id or step.output_ref or lin.event_id,
                        step.duration_ms,
                        details_json,
                    ))

            if lin_rows:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO transformation_lineage (raw_sha256, raw_event_id, event_id, steps, created_at)
                    VALUES (?, ?, ?, ?, ?);
                    """,
                    lin_rows,
                )

            if all_steps:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO transformation_steps
                    (step_id, stage, step_name, component, component_version, timestamp, status, input_event_id, output_event_id, duration_ms, details)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    all_steps,
                )

            conn.execute("COMMIT;")
            return stored_hashes
        except Exception as exc:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
            msg = f"Batch lineage storage failed: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    def get_lineage(self, identifier: str) -> LineageRecord | None:
        """Retrieve complete transformation lineage for any event identifier or hash.

        Resolves identifier against:
        - raw_sha256 hash
        - normalized_id / event_id
        - raw_event_id
        - parsed_id
        - semantic_id
        """
        try:
            conn = self._get_connection()

            # 1. Direct match on transformation_lineage by raw_sha256, raw_event_id, or event_id
            row = conn.execute(
                """
                SELECT raw_sha256, raw_event_id, event_id, steps, created_at
                FROM transformation_lineage
                WHERE raw_sha256 = ? OR raw_event_id = ? OR event_id = ?
                ORDER BY created_at DESC LIMIT 1;
                """,
                [identifier, identifier, identifier],
            ).fetchone()

            if row:
                raw_steps = _safe_json_loads(row[3])
                steps = [TransformationStep(**s) for s in raw_steps] if isinstance(raw_steps, list) else []
                return LineageRecord(
                    raw_sha256=row[0],
                    raw_event_id=row[1],
                    event_id=row[2],
                    steps=steps,
                    created_at=_parse_datetime(row[4]),
                )

            # 2. Check normalized_events
            norm_row = conn.execute(
                "SELECT payload_hash, normalized_id, raw_event_id FROM normalized_events WHERE normalized_id = ? LIMIT 1;",
                [identifier],
            ).fetchone()
            if norm_row:
                return self.get_lineage(norm_row[0])

            # 3. Check semantic_events
            sem_row = conn.execute(
                "SELECT payload_hash, raw_event_id FROM semantic_events WHERE semantic_id = ? LIMIT 1;",
                [identifier],
            ).fetchone()
            if sem_row:
                return self.get_lineage(sem_row[0])

            # 4. Check parsed_events
            parsed_row = conn.execute(
                "SELECT payload_hash, raw_event_id FROM parsed_events WHERE parsed_id = ? LIMIT 1;",
                [identifier],
            ).fetchone()
            if parsed_row:
                return self.get_lineage(parsed_row[0])

            # 5. Check raw_events
            raw_row = conn.execute(
                "SELECT payload_hash, event_id FROM raw_events WHERE event_id = ? OR payload_hash = ? LIMIT 1;",
                [identifier, identifier],
            ).fetchone()
            if raw_row:
                # Retrieve all transformation steps linked to this raw event
                steps = self.get_transformation_steps_for_event(raw_row[1])
                return LineageRecord(
                    raw_sha256=raw_row[0],
                    raw_event_id=raw_row[1],
                    event_id=raw_row[1],
                    steps=steps,
                )

            # 6. Fallback: query transformation_steps directly
            steps = self.get_transformation_steps_for_event(identifier)
            if steps:
                return LineageRecord(
                    raw_sha256="unknown",
                    event_id=identifier,
                    steps=steps,
                )

            return None
        except Exception as exc:
            msg = f"Failed to get lineage for identifier {identifier}: {exc}"
            logger.error(msg)
            raise DuckDBStorageError(msg) from exc

    # -------------------------------------------------------------------------
    # Health Check & Lifecycle
    # -------------------------------------------------------------------------

    def health_check(self) -> dict[str, Any]:
        """Verify DuckDB connection and return table count diagnostics."""
        try:
            conn = self._get_connection()
            ver_row = conn.execute("SELECT version();").fetchone()
            duckdb_version = ver_row[0] if ver_row else "unknown"

            tables = [
                "sources",
                "raw_events",
                "parsed_events",
                "semantic_events",
                "normalized_events",
                "mappings",
                "transformation_steps",
                "raw_logs",
                "transformation_lineage",
                "audit_trail",
            ]
            counts: dict[str, int] = {}
            for tbl in tables:
                try:
                    c_row = conn.execute(f"SELECT COUNT(*) FROM {tbl};").fetchone()
                    counts[tbl] = c_row[0] if c_row else 0
                except Exception:
                    counts[tbl] = -1

            return {
                "status": "healthy",
                "engine": "duckdb",
                "version": duckdb_version,
                "db_path": self.db_path,
                "is_in_memory": self.is_in_memory,
                "tables": counts,
            }
        except Exception as exc:
            return {
                "status": "unhealthy",
                "engine": "duckdb",
                "error": str(exc),
                "db_path": self.db_path,
            }

    def close(self) -> None:
        """Close connection to database."""
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception as exc:
                logger.warning(f"Error closing DuckDB connection: {exc}")
            finally:
                self._conn = None


# Backwards compatibility alias
DuckDBStorageAdapter = DuckDBStorage
