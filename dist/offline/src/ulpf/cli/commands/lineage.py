"""CLI command for inspecting full end-to-end transformation lineage for an event."""

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from ulpf.storage.duckdb.adapter import DuckDBStorage


import json
from pathlib import Path

def lineage_command(
    event_id: str = typer.Argument(
        "latest",
        help="Event ID, Raw Event ID, or SHA-256 payload hash to trace (or 'latest' for most recent).",
    ),
    db: str | None = typer.Option(
        None,
        "--db",
        "-d",
        help="Path to DuckDB database file (defaults to ulpf_events.duckdb if present).",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output lineage record and transformation steps as JSON.",
    ),
) -> None:
    """Display the complete end-to-end transformation chain and audit lineage for a processed event."""
    console = Console()
    db_file = db or ("ulpf_events.duckdb" if Path("ulpf_events.duckdb").exists() else ":memory:")
    storage = DuckDBStorage(db_path=db_file)

    if event_id.lower() in ("latest", "last", "recent", "head"):
        raw_events = storage.list_raw_events(limit=1)
        if raw_events:
            event_id = raw_events[0].event_id
        else:
            if as_json:
                print(json.dumps({"status": "error", "error": f"No events currently stored in database ({db_file})."}, indent=2))
            else:
                console.print(f"[bold yellow]No events currently stored in database ({db_file}).[/bold yellow]")
                console.print("[dim]Tip: Ingest events first using: 'ulpf process <logfile>'[/dim]")
            raise typer.Exit(code=1)

    try:
        lineage = storage.get_lineage(event_id)
    except Exception as exc:
        if as_json:
            print(json.dumps({"status": "error", "error": f"Failed to query storage for event lineage: {exc}"}, indent=2))
        else:
            console.print(f"[bold red]Failed to query storage for event lineage:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if not lineage:
        if as_json:
            print(json.dumps({"status": "error", "error": f"No lineage record found for identifier: {event_id}"}, indent=2))
        else:
            console.print(f"[bold yellow]No lineage record found for identifier:[/bold yellow] [cyan]{event_id}[/cyan]")
            raw_events = storage.list_raw_events(limit=5)
            if raw_events:
                console.print("\n[dim]Recent events available in database:[/dim]")
                for r in raw_events:
                    console.print(f"  • ID: [cyan]{r.event_id}[/cyan] (Hash: [dim]{r.payload_hash[:12]}...[/dim])")
                console.print("\n[dim]Tip: You can also run: [bold cyan]ulpf lineage latest[/bold cyan][/dim]")
        raise typer.Exit(code=1)

    # Check raw event payload for cryptographic immutability verification
    raw_event = storage.get_raw_event_by_hash(lineage.raw_sha256)
    if not raw_event and lineage.raw_event_id:
        try:
            raw_event = storage.get_raw_event(lineage.raw_event_id)
        except Exception:
            pass
    if not raw_event:
        try:
            raw_event = storage.get_raw_event(event_id)
        except Exception:
            pass

    integrity_verified = False
    if raw_event:
        integrity_verified = lineage.verify_integrity(raw_event.raw_payload)

    if as_json:
        report = {
            "status": "success",
            "event_id": event_id,
            "raw_sha256": lineage.raw_sha256,
            "integrity_verified": integrity_verified,
            "total_steps": len(lineage.steps),
            "created_at": lineage.created_at.isoformat() if lineage.created_at else None,
            "steps": [s.model_dump(mode="json") for s in lineage.steps],
        }
        print(json.dumps(report, indent=2))
        return

    status_badge = "[bold green][VERIFIED IMMUTABLE][/bold green]" if integrity_verified else "[bold cyan][RECORDED][/bold cyan]"

    console.print(
        Panel(
            f"[bold cyan]ULPF End-to-End Event Transformation Lineage[/bold cyan]\n"
            f"Event Ref: [yellow]{event_id}[/yellow] | SHA-256: [bright_black]{lineage.raw_sha256}[/bright_black] {status_badge}",
            border_style="cyan",
        )
    )

    # Build Rich Tree of Transformation Chain
    tree = Tree(f"[bold white]Transformation Chain[/bold white] (SHA-256: {lineage.raw_sha256[:16]}...)")

    for idx, step in enumerate(lineage.steps, 1):
        status_style = "green" if step.status == "success" else ("yellow" if step.status == "partial" else "red")
        dur_str = f"({step.duration_ms:.2f}ms)" if step.duration_ms is not None else ""
        ver_str = f"v{step.version}" if step.version else ""

        step_node = tree.add(
            f"[{status_style}][{idx}] {step.stage}[/{status_style}] -> "
            f"[bold cyan]{step.component}[/bold cyan] [bright_black]{ver_str}[/bright_black] {dur_str}"
        )

        step_node.add(f"[white]Step Name:[/white] {step.step_name} | [white]Status:[/white] [{status_style}]{step.status.upper()}[/{status_style}]")
        step_node.add(f"[white]Provenance:[/white] [magenta]{step.provenance}[/magenta]")

        if step.input_ref:
            step_node.add(f"[white]Input Ref:[/white] [bright_black]{step.input_ref}[/bright_black]")
        if step.output_ref:
            step_node.add(f"[white]Output Ref:[/white] [green]{step.output_ref}[/green]")

        if step.details:
            details_str = ", ".join(f"{k}={v}" for k, v in list(step.details.items())[:6])
            step_node.add(f"[white]Details:[/white] [dim]{details_str}[/dim]")

    console.print(tree)

    # Summary Table
    table = Table(title="Lineage Summary & Metrics", border_style="cyan")
    table.add_column("Metric", style="bold cyan")
    table.add_column("Value", style="green")

    total_dur = sum(s.duration_ms or 0.0 for s in lineage.steps)
    table.add_row("Total Steps Recorded", str(len(lineage.steps)))
    table.add_row("Total Processing Duration", f"{total_dur:.2f} ms")
    table.add_row("SHA-256 Hash Integrity", "VERIFIED (Raw payload unmodified)" if integrity_verified else "Recorded")
    table.add_row("First Step Timestamp", str(lineage.steps[0].timestamp) if lineage.steps else "N/A")
    table.add_row("Final Step Timestamp", str(lineage.steps[-1].timestamp) if lineage.steps else "N/A")

    console.print(table)
