"""Factory and registry for output adapters."""

from typing import Any
from ulpf.output.adapters.duckdb import DuckDBOutputAdapter
from ulpf.output.adapters.http import HTTPOutputAdapter
from ulpf.output.adapters.json_file import JSONFileOutputAdapter
from ulpf.output.adapters.ndjson import NDJSONOutputAdapter
from ulpf.output.adapters.webhook import WebhookOutputAdapter
from ulpf.output.base import BaseOutputAdapter


def get_output_adapter(format_name: str, **kwargs: Any) -> BaseOutputAdapter:
    """Factory helper to instantiate an output adapter by format name.

    Args:
        format_name: Name of the output format ('duckdb', 'ndjson', 'json', 'http', 'webhook')
        **kwargs: Configuration arguments forwarded to adapter constructor.

    Returns:
        Instantiated BaseOutputAdapter.

    Raises:
        ValueError: If format_name is unrecognized.
    """
    fmt = format_name.strip().lower()

    if fmt in ("duckdb", "db"):
        return DuckDBOutputAdapter(**kwargs)
    elif fmt in ("ndjson", "jsonl"):
        return NDJSONOutputAdapter(**kwargs)
    elif fmt in ("json", "json_file"):
        return JSONFileOutputAdapter(**kwargs)
    elif fmt in ("http", "https", "rest"):
        return HTTPOutputAdapter(**kwargs)
    elif fmt in ("webhook", "hook"):
        return WebhookOutputAdapter(**kwargs)
    else:
        raise ValueError(
            f"Unsupported output format: '{format_name}'. "
            f"Supported formats: 'duckdb', 'ndjson', 'json', 'http', 'webhook'."
        )
