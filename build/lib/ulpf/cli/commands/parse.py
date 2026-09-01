"""CLI command to parse log files or strings and display extracted fields and OCSF events."""

import json
from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table

from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.core.security.path import safe_resolve_path
from ulpf.storage.duckdb.adapter import DuckDBStorage

console = Console()


def parse_command(
    target: list[str] = typer.Argument(..., help="Path to a log file or a raw log string to parse."),
    sample_lines: int = typer.Option(
        1,
        "--lines",
        "-n",
        help="Number of lines to parse from a log file (default: 1).",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output parsed event and OCSF normalization as raw JSON.",
    ),
    show_ocsf: bool = typer.Option(
        True,
        "--ocsf/--no-ocsf",
        help="Display normalized OCSF v1.1.0 output alongside extracted fields.",
    ),
) -> None:
    """Parse log records into structured fields and normalized OCSF schema objects."""
    target_str = " ".join(target)
    target_path = Path(target_str)

    # 1. Determine if target is a file (with fallback lookup) or direct string
    if not (target_path.exists() and target_path.is_file()):
        for cand in [
            Path("datasets/samples") / target_str,
            Path("datasets/samples") / target_path.name,
            Path("integrations/fluent-bit/demo-logs") / target_str,
            Path("integrations/fluent-bit/demo-logs") / target_path.name,
        ]:
            if cand.exists() and cand.is_file():
                target_path = cand
                break

    if target_path.exists() and target_path.is_file():
        try:
            resolved = safe_resolve_path(target_path, must_exist=True)
            content = resolved.read_text(encoding="utf-8", errors="replace")
            lines = [ln.strip() for ln in content.splitlines() if ln.strip()][:sample_lines]
            source_id = resolved.stem
            source_desc = f"File: {resolved} ({len(lines)} line(s) parsed)"
        except Exception as exc:
            console.print(f"[bold red]Error reading file '{target_str}': {exc}[/bold red]")
            raise typer.Exit(code=1) from exc
    elif any(target_str.lower().endswith(ext) for ext in (".log", ".txt", ".json", ".xml", ".csv", ".tsv", ".ndjson", ".eve")):
        console.print(f"[bold red]Error: Log file '{target_str}' does not exist.[/bold red]")
        console.print("[dim]Tip: Check the file path, or try one of the LogHub sample datasets in 'datasets/samples/'.[/dim]")
        raise typer.Exit(code=1)
    else:
        # Direct string input
        lines = [ln.strip() for ln in target_str.splitlines() if ln.strip()][:sample_lines]
        source_id = "cli_direct_string"
        source_desc = "Direct String Input"

    if not lines:
        console.print("[bold yellow]Warning: Input log content is empty.[/bold yellow]")
        raise typer.Exit(code=0)

    # 2. Process via ULPF Pipeline
    storage = DuckDBStorage(":memory:")
    pipeline = ULPFPipeline(storage=storage)

    parsed_records = []

    for idx, line in enumerate(lines, 1):
        raw_event = RawEvent(raw_payload=line, source_id=source_id)
        result = pipeline.process(raw_event)

        # Retrieve parsed event & normalized OCSF event from storage
        parsed_event = storage.get_parsed_event(result.parsed_event_id) if result.parsed_event_id else None
        norm_event = storage.get_normalized_event(result.normalized_event_id) if result.normalized_event_id else None
        lineage = storage.get_lineage(raw_event.payload_hash) or storage.get_lineage(raw_event.event_id)

        # Extract Drain3 template if present
        template_str = None
        if lineage:
            for step in lineage.steps:
                if step.stage == "TEMPLATE" and step.details and "template" in step.details:
                    template_str = step.details["template"]

        record = {
            "index": idx,
            "raw_payload": line,
            "payload_hash": raw_event.payload_hash,
            "status": result.status,
            "parser_name": parsed_event.parser_name if parsed_event else "unknown",
            "extracted_fields": parsed_event.extracted_fields if parsed_event else {},
            "drain3_template": template_str,
            "ocsf_class": norm_event.class_name if norm_event else None,
            "ocsf_class_uid": norm_event.class_uid if norm_event else None,
            "ocsf_event": (norm_event.normalized_data if norm_event else None),
            "warnings": result.warnings,
        }
        parsed_records.append(record)

    # 3. JSON Output Mode
    if as_json:
        print(json.dumps(parsed_records if len(parsed_records) > 1 else parsed_records[0], indent=2))
        return

    # 4. Rich Terminal Output Mode
    console.print(
        Panel.fit(
            f"[bold cyan]ULPF Structured Parsing & OCSF Normalization[/bold cyan]\n"
            f"[dim]{source_desc}[/dim]",
            border_style="cyan",
        )
    )

    for rec in parsed_records:
        if len(parsed_records) > 1:
            console.print(f"\n[bold magenta]━━━ Record #{rec['index']} ━━━[/bold magenta]")

        # Pipeline Summary Table
        summary_table = Table(show_header=False, box=None)
        status_color = "green" if rec["status"] == "success" else ("yellow" if rec["status"] == "partial" else "red")
        summary_table.add_row("[bold]Pipeline Status:[/bold]", f"[{status_color}]{rec['status'].upper()}[/{status_color}]")
        summary_table.add_row("[bold]Active Parser:[/bold]", f"[bold cyan]{rec['parser_name']}[/bold cyan]")
        summary_table.add_row("[bold]SHA-256 Hash:[/bold]", f"[dim]{rec['payload_hash'][:16]}...[/dim]")
        
        if rec["drain3_template"]:
            summary_table.add_row("[bold]Mined Template:[/bold]", f"[yellow]{rec['drain3_template']}[/yellow]")

        if rec["ocsf_class"]:
            summary_table.add_row(
                "[bold]Target OCSF Class:[/bold]",
                f"[bold green]{rec['ocsf_class']} (UID: {rec['ocsf_class_uid']})[/bold green]",
            )

        console.print(Panel(summary_table, title="Parse Summary", border_style="blue"))

        # Extracted Fields Table
        if rec["extracted_fields"]:
            fields_table = Table(title="Extracted Fields", show_header=True, header_style="bold green")
            fields_table.add_column("Field Name", style="bold cyan")
            fields_table.add_column("Extracted Value", style="white")
            fields_table.add_column("Data Type", style="dim yellow")

            for k, v in rec["extracted_fields"].items():
                fields_table.add_row(
                    str(k),
                    json.dumps(v) if isinstance(v, (dict, list)) else str(v),
                    type(v).__name__,
                )
            console.print(fields_table)

        # Normalized OCSF Event
        if show_ocsf and rec["ocsf_event"]:
            ocsf_title = f"Normalized OCSF Event ({rec['ocsf_class']})" if rec["ocsf_class"] else "Normalized OCSF Event (v1.1.0)"
            ocsf_json_str = json.dumps(rec["ocsf_event"], indent=2)
            syntax = Syntax(ocsf_json_str, "json", theme="monokai", line_numbers=False)
            console.print(Panel(syntax, title=ocsf_title, border_style="green"))

        if rec["warnings"]:
            for w in rec["warnings"]:
                console.print(f"[yellow]Warning: {w}[/yellow]")
