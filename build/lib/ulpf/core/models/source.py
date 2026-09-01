"""Source domain model representing log origination points."""

import uuid
from datetime import datetime, timezone
from typing import Any
from pydantic import BaseModel, Field


class Source(BaseModel):
    """Represents the origin or ingestion point of logs (file, stream, network, host)."""

    source_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for the log source",
    )
    name: str = Field(..., description="Human-readable name or label for the source")
    source_type: str = Field(
        ..., description="Type of source (e.g. 'file', 'syslog', 'stream', 'journald', 'api')"
    )
    location: str | None = Field(
        default=None, description="Physical location or URI (e.g. '/var/log/auth.log', 'udp://0.0.0.0:514')"
    )
    environment: str | None = Field(
        default=None, description="Deployment environment (e.g. 'production', 'staging', 'lab')"
    )
    hostname: str | None = Field(
        default=None, description="Originating host or server name"
    )
    is_active: bool = Field(
        default=True, description="Whether the source is currently active for ingestion"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Additional contextual metadata or source tags"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timestamp when the source was registered in UTC",
    )
