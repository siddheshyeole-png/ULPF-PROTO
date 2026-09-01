"""Domain models for output adapter delivery, metrics, and dead-letter queue records."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid
from pydantic import BaseModel, Field


class DeliveryStatus(str, Enum):
    """Delivery status outcomes for output adapters."""

    DELIVERED = "delivered"
    RETRYING = "retrying"
    FAILED = "failed"
    DEAD_LETTERED = "dead_lettered"


class DeliveryResult(BaseModel):
    """Outcome report for an individual event delivery attempt."""

    adapter_name: str = Field(..., description="Name of the output adapter executing delivery")
    event_id: str = Field(..., description="Normalized event identifier")
    status: DeliveryStatus = Field(..., description="Outcome delivery status")
    attempts: int = Field(default=1, description="Total number of delivery attempts made")
    latency_ms: float = Field(default=0.0, description="Total delivery duration in milliseconds")
    destination: str = Field(default="", description="Destination target URI, path, or database")
    error_message: str | None = Field(default=None, description="Error message if delivery failed")
    response_code: int | None = Field(default=None, description="HTTP response code or engine status code")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Delivery completion timestamp in UTC",
    )


class DeadLetterRecord(BaseModel):
    """Dead-letter queue (DLQ) record for events that exhausted all retry attempts."""

    dlq_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique dead-letter record identifier",
    )
    event_id: str = Field(..., description="Identifier of the undeliverable event")
    adapter_name: str = Field(..., description="Output adapter that failed delivery")
    destination: str = Field(..., description="Intended destination target")
    payload: dict[str, Any] = Field(..., description="Complete event payload")
    error_history: list[str] = Field(
        default_factory=list, description="Ordered list of failure errors encountered across attempts"
    )
    attempts: int = Field(default=1, description="Total retry attempts executed before dead-lettering")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Dead-letter creation timestamp in UTC",
    )
