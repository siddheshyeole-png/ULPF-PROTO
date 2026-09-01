"""CLI command for starting the ULPF Ingestion API server."""

import typer
from rich.console import Console
from rich.panel import Panel

from ulpf.services.api.server import create_app
from ulpf.storage.duckdb.adapter import DuckDBStorage


def serve_command(
    host: str = typer.Option(
        "127.0.0.1",
        "--host",
        "-h",
        help="Host interface to bind the HTTP ingestion server.",
    ),
    port: int = typer.Option(
        8000,
        "--port",
        "-p",
        help="Port number to listen for incoming log collection streams.",
    ),
    db: str | None = typer.Option(
        None,
        "--db",
        "-d",
        help="Path to DuckDB storage file (defaults to configured storage path).",
    ),
    reload: bool = typer.Option(
        False,
        "--reload",
        help="Enable auto-reload for local development.",
    ),
) -> None:
    """Start the ULPF HTTP Ingestion server to receive Fluent Bit log streams."""
    console = Console()

    try:
        import uvicorn
    except ImportError:
        console.print("[bold red]Error:[/bold red] 'uvicorn' is required to run the HTTP server. Install it via 'pip install uvicorn'.")
        raise typer.Exit(code=1)

    storage = DuckDBStorage(db_path=db) if db else DuckDBStorage()
    app = create_app(storage=storage)

    console.print(
        Panel(
            f"[bold cyan]ULPF Ingestion API & Operator Console Starting[/bold cyan]\n"
            f"Operator Console: [bold green]http://{host}:{port}/[/bold green]\n"
            f"Ingest Endpoint:  [yellow]http://{host}:{port}/api/v1/ingest[/yellow]\n"
            f"Health Probe:     [cyan]http://{host}:{port}/health[/cyan]\n"
            f"DuckDB Storage:   [bright_black]{storage.db_path}[/bright_black]",
            border_style="cyan",
        )
    )

    uvicorn.run(app, host=host, port=port, reload=reload, log_level="info")
