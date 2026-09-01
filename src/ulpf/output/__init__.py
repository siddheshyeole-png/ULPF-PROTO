"""ULPF OutputAdapter Subsystem for routing normalized OCSF events."""

from ulpf.output.adapters.duckdb import DuckDBOutputAdapter
from ulpf.output.adapters.http import HTTPOutputAdapter
from ulpf.output.adapters.json_file import JSONFileOutputAdapter
from ulpf.output.adapters.ndjson import NDJSONOutputAdapter
from ulpf.output.adapters.webhook import WebhookOutputAdapter
from ulpf.output.base import BaseOutputAdapter
from ulpf.output.models import DeadLetterRecord, DeliveryResult, DeliveryStatus
from ulpf.output.registry import get_output_adapter

__all__ = [
    "BaseOutputAdapter",
    "DuckDBOutputAdapter",
    "NDJSONOutputAdapter",
    "JSONFileOutputAdapter",
    "HTTPOutputAdapter",
    "WebhookOutputAdapter",
    "DeliveryStatus",
    "DeliveryResult",
    "DeadLetterRecord",
    "get_output_adapter",
]
