"""CLI command for exporting normalized OCSF events through output adapters."""

import sys
from typing import Any
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ulpf.output.models import DeliveryStatus
from ulpf.output.registry import get_output_adapter
from ulpf.storage.duckdb.adapter import DuckDBStorage


def export_command(
    event_id: str = typer.Argument(
        ...,
        help="Normalized Event ID, Raw Event ID, or SHA-256 payload hash to export.",
    ),
    format_name: str = typer.Option(
        "ndjson",
        "--format",
        "-f",
        help="Output adapter format ('ndjson', 'json', 'duckdb', 'http', 'webhook').",
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Destination target: file path for ndjson/json, or URL for http/webhook.",
    ),
    db: str | None = typer.Option(
        None,
        "--db",
        "-d",
        help="Path to DuckDB database file (defaults to configured storage path).",
    ),
    secret: str | None = typer.Option(
        None,
        "--secret",
        "-s",
        help="HMAC-SHA256 secret key for webhook adapter signatures.",
    ),
    retries: int = typer.Option(
        3,
        "--retries",
        "-r",
        help="Maximum retry attempts on delivery failure.",
    ),
) -> None:
    """Export a normalized OCSF event through an OutputAdapter (NDJSON, JSON file, DuckDB, HTTP, Webhook)."""
    console = Console()
    storage = DuckDBStorage(db_path=db) if db else DuckDBStorage()

    # Retrieve normalized event by normalized_id, raw_event_id, or payload_hash
    norm_event = storage.get_normalized_event(event_id)
    if not norm_event:
        # Fallback: search by raw_event_id or payload_hash
        norm_events = storage.get_normalized_events_by_raw_id(event_id)
        if norm_events:
            norm_event = norm_events[0]

    if not norm_event:
        console.print(f"[bold yellow]No normalized OCSF event found for identifier:[/bold yellow] [cyan]{event_id}[/cyan]")
        raise typer.Exit(code=1)

    # Configure adapter parameters
    adapter_kwargs: dict[str, Any] = {"max_retries": retries}
    fmt = format_name.strip().lower()

    if fmt in ("ndjson", "jsonl"):
        if output:
            adapter_kwargs["file_path"] = output
        else:
            adapter_kwargs["stream"] = sys.stdout
    elif fmt in ("json", "json_file"):
        if output:
            adapter_kwargs["file_path"] = output
        else:
            adapter_kwargs["file_path"] = f"exported_{norm_event.event_id}.json"
    elif fmt in ("http", "https", "rest"):
        if not output:
            console.print("[bold red]Error:[/bold red] --output URL is required for HTTP adapter.")
            raise typer.Exit(code=1)
        adapter_kwargs["endpoint_url"] = output
    elif fmt in ("webhook", "hook"):
        if not output:
            console.print("[bold red]Error:[/bold red] --output URL is required for Webhook adapter.")
            raise typer.Exit(code=1)
        adapter_kwargs["webhook_url"] = output
        if secret:
            adapter_kwargs["secret"] = secret
    elif fmt in ("duckdb", "db"):
        if output:
            adapter_kwargs["db_path"] = output
        elif db:
            adapter_kwargs["db_path"] = db

    try:
        adapter = get_output_adapter(format_name=fmt, **adapter_kwargs)
    except Exception as exc:
        console.print(f"[bold red]Failed to initialize output adapter:[/bold red] {exc}")
        raise typer.Exit(code=1)

    # Emit event through adapter
    result = adapter.emit(norm_event)

    # Format result status
    status_style = "green" if result.status == DeliveryStatus.DELIVERED else "red"
    console.print(
        Panel(
            f"[bold {status_style}]Event Export Delivery: {result.status.value.upper()}[/bold {status_style}]\n"
            f"Event ID: [yellow]{norm_event.event_id}[/yellow] | OCSF Class: [cyan]{norm_event.class_name} ({norm_event.class_uid})[/cyan]",
            border_style=status_style,
        )
    )

    table = Table(title="Delivery Metrics & Details", border_style="dim")
    table.add_column("Property", style="bold white", width=25)
    table.add_column("Value", style="cyan")

    table.add_row("Adapter Name", result.adapter_name)
    table.add_row("Destination", result.destination or "stdout")
    table.add_row("Status", f"[{status_style}]{result.status.value}[/{status_style}]")
    table.add_row("Attempts", str(result.attempts))
    table.add_row("Latency", f"{result.latency_ms:.2f} ms")
    if result.response_code is not None:
        table.add_row("Response Code", str(result.response_code))
    if result.error_message:
        table.add_row("Error Details", f"[red]{result.error_message}[/red]")

    console.print(table)

    if result.status == DeliveryStatus.DEAD_LETTERED:
        console.print("[bold yellow]Event was dispatched to Dead-Letter Queue (DLQ) after retries were exhausted.[/bold yellow]")
        raise typer.Exit(code=2)
