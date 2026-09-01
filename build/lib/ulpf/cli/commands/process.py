"""CLI command to process log files or streams through the full ULPF pipeline into storage."""

import json
import time
from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from ulpf.core.models.event import RawEvent
from ulpf.core.pipeline.pipeline import ULPFPipeline
from ulpf.core.security.path import safe_resolve_path
from ulpf.output.registry import get_output_adapter
from ulpf.storage.duckdb.adapter import DuckDBStorage

console = Console()


def process_command(
    target: list[str] = typer.Argument(..., help="Path to a log file or a raw log string to process."),
    source_name: str | None = typer.Option(
        None,
        "--source",
        "-s",
        help="Custom source identifier for the ingested logs (default: derived from filename).",
    ),
    db_path: str = typer.Option(
        "ulpf_events.duckdb",
        "--db-path",
        "-d",
        help="DuckDB database path for persistent storage (use ':memory:' for transient).",
    ),
    output_file: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional file path to export normalized OCSF events.",
    ),
    output_format: str = typer.Option(
        "ndjson",
        "--format",
        "-f",
        help="Export format if --output is set (ndjson, json).",
    ),
    limit: int | None = typer.Option(
        None,
        "--limit",
        "-l",
        help="Maximum number of log events to process.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output execution results and stage metrics as JSON.",
    ),
) -> None:
    """Execute the full 8-stage ULPF pipeline on log files or streams and persist to storage."""
    target_str = " ".join(target)
    target_path = Path(target_str)

    # 1. Resolve file path with fallback to standard sample folders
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
            lines = [ln.strip() for ln in content.splitlines() if ln.strip()]
            inferred_source = source_name or resolved.stem
            source_desc = f"File: {resolved} ({len(lines)} lines)"
        except Exception as exc:
            if as_json:
                print(json.dumps({"status": "error", "error": f"Error reading file '{target_str}': {exc}"}, indent=2))
            else:
                console.print(f"[bold red]Error reading file '{target_str}': {exc}[/bold red]")
            raise typer.Exit(code=1) from exc
    elif any(target_str.lower().endswith(ext) for ext in (".log", ".txt", ".json", ".xml", ".csv", ".tsv", ".ndjson", ".eve")):
        if as_json:
            print(json.dumps({"status": "error", "error": f"Log file '{target_str}' does not exist."}, indent=2))
        else:
            console.print(f"[bold red]Error: Log file '{target_str}' does not exist.[/bold red]")
            console.print("[dim]Tip: Check the file path, or try one of the LogHub sample datasets in 'datasets/samples/'.[/dim]")
        raise typer.Exit(code=1)
    else:
        # Direct string input
        lines = [ln.strip() for ln in target_str.splitlines() if ln.strip()]
        inferred_source = source_name or "cli_direct_string"
        source_desc = "Direct String Input"

    if limit is not None and limit > 0:
        lines = lines[:limit]

    if not lines:
        if as_json:
            print(json.dumps({"status": "warning", "message": "No log lines to process.", "total_events": 0}, indent=2))
        else:
            console.print("[bold yellow]Warning: No log lines to process.[/bold yellow]")
        raise typer.Exit(code=0)

    if not as_json:
        console.print(
            Panel.fit(
                f"[bold cyan]ULPF End-to-End Pipeline Execution[/bold cyan]\n"
                f"[dim]Source: [green]{inferred_source}[/green] | Storage: [yellow]{db_path}[/yellow][/dim]\n"
                f"[dim]{source_desc}[/dim]",
                border_style="cyan",
            )
        )

    # 2. Initialize Storage and Pipeline
    storage = DuckDBStorage(db_path)
    pipeline = ULPFPipeline(storage=storage)

    export_adapter = None
    if output_file:
        export_adapter = get_output_adapter(output_format, file_path=output_file)

    # 3. Process Events Across the 8-Stage Architecture:
    # RAW -> DETECTION -> PARSER -> SEMANTIC MAPPING -> OCSF -> VALIDATION -> STORAGE -> LINEAGE
    success_count = 0
    failed_count = 0
    ingest_count = 0
    detect_count = 0
    parse_count = 0
    semantic_count = 0
    ocsf_count = 0
    val_count = 0
    storage_count = 0
    lineage_count = 0

    sample_event_ids: list[str] = []
    sample_ocsf_event: dict | None = None

    t_start = time.perf_counter()

    if as_json:
        # Headless batch processing without progress bars
        for line in lines:
            raw_event = RawEvent(raw_payload=line, source_id=inferred_source)
            result = pipeline.process(raw_event)
            sample_event_ids.append(raw_event.event_id)

            if result.status == "success":
                success_count += 1
            else:
                failed_count += 1

            if result.stage_results.get("ingest", None) and result.stage_results["ingest"].status == "success":
                ingest_count += 1
            det_stage = result.stage_results.get("detect_format") or result.stage_results.get("format_detect")
            if det_stage and det_stage.status == "success":
                detect_count += 1
            if result.stage_results.get("parse", None) and result.stage_results["parse"].status == "success":
                parse_count += 1
            if result.stage_results.get("semantic_normalization", None) and result.stage_results["semantic_normalization"].status == "success":
                semantic_count += 1
            if result.stage_results.get("mapping", None) and result.stage_results["mapping"].status == "success":
                ocsf_count += 1
            if result.stage_results.get("validation", None) and result.stage_results["validation"].status == "success":
                val_count += 1
            if result.stage_results.get("storage", None) and result.stage_results["storage"].status == "success":
                storage_count += 1
            if result.stage_results.get("lineage", None) and result.stage_results["lineage"].status == "success":
                lineage_count += 1

            if result.normalized_event_id and not sample_ocsf_event:
                norm_event = storage.get_normalized_event(result.normalized_event_id)
                if norm_event:
                    sample_ocsf_event = norm_event.normalized_data
                    if export_adapter:
                        export_adapter.emit(norm_event)
            elif result.normalized_event_id and export_adapter:
                norm_event = storage.get_normalized_event(result.normalized_event_id)
                if norm_event:
                    export_adapter.emit(norm_event)
    else:
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task(f"Processing {len(lines)} events...", total=len(lines))

            for line in lines:
                raw_event = RawEvent(raw_payload=line, source_id=inferred_source)
                result = pipeline.process(raw_event)
                sample_event_ids.append(raw_event.event_id)

                if result.status == "success":
                    success_count += 1
                else:
                    failed_count += 1

                if result.stage_results.get("ingest", None) and result.stage_results["ingest"].status == "success":
                    ingest_count += 1
                det_stage = result.stage_results.get("detect_format") or result.stage_results.get("format_detect")
                if det_stage and det_stage.status == "success":
                    detect_count += 1
                if result.stage_results.get("parse", None) and result.stage_results["parse"].status == "success":
                    parse_count += 1
                if result.stage_results.get("semantic_normalization", None) and result.stage_results["semantic_normalization"].status == "success":
                    semantic_count += 1
                if result.stage_results.get("mapping", None) and result.stage_results["mapping"].status == "success":
                    ocsf_count += 1
                if result.stage_results.get("validation", None) and result.stage_results["validation"].status == "success":
                    val_count += 1
                if result.stage_results.get("storage", None) and result.stage_results["storage"].status == "success":
                    storage_count += 1
                if result.stage_results.get("lineage", None) and result.stage_results["lineage"].status == "success":
                    lineage_count += 1

                if result.normalized_event_id and not sample_ocsf_event:
                    norm_event = storage.get_normalized_event(result.normalized_event_id)
                    if norm_event:
                        sample_ocsf_event = norm_event.normalized_data
                        if export_adapter:
                            export_adapter.emit(norm_event)
                elif result.normalized_event_id and export_adapter:
                    norm_event = storage.get_normalized_event(result.normalized_event_id)
                    if norm_event:
                        export_adapter.emit(norm_event)

                progress.update(task, advance=1)

    t_end = time.perf_counter()
    duration_sec = t_end - t_start
    duration_ms = duration_sec * 1000.0
    throughput = len(lines) / duration_sec if duration_sec > 0 else 0.0
    total_events = len(lines)

    # 4. JSON Output Mode
    if as_json:
        report = {
            "status": "success" if failed_count == 0 else "partial_failure",
            "source": inferred_source,
            "storage_db": db_path,
            "total_events": total_events,
            "successfully_processed": success_count,
            "failed_events": failed_count,
            "stages": {
                "input_ingest": {"count": ingest_count, "rate": round(ingest_count / total_events, 4)},
                "detection": {"count": detect_count, "rate": round(detect_count / total_events, 4)},
                "parser": {"count": parse_count, "rate": round(parse_count / total_events, 4)},
                "semantic_mapping": {"count": semantic_count, "rate": round(semantic_count / total_events, 4)},
                "ocsf_normalization": {"count": ocsf_count, "rate": round(ocsf_count / total_events, 4)},
                "validation": {"count": val_count, "rate": round(val_count / total_events, 4)},
                "storage": {"count": storage_count, "rate": round(storage_count / total_events, 4)},
                "lineage": {"count": lineage_count, "rate": round(lineage_count / total_events, 4)},
            },
            "metrics": {
                "duration_ms": round(duration_ms, 2),
                "throughput_eps": round(throughput, 2),
            },
            "exported_to": output_file,
            "sample_event_ids": sample_event_ids[:5],
            "sample_ocsf_event": sample_ocsf_event,
        }
        print(json.dumps(report, indent=2))
        return

    # 5. Rich Terminal Output
    summary_table = Table(
        title="Complete 8-Stage Pipeline Transformation Results",
        show_header=True,
        header_style="bold magenta",
    )
    summary_table.add_column("Pipeline Stage", style="bold cyan")
    summary_table.add_column("Events Handled", justify="right", style="bold green")
    summary_table.add_column("Success Rate", justify="right", style="yellow")
    summary_table.add_column("Status", justify="center", style="bold")

    def _badge(cnt: int, total: int) -> str:
        return "[green]PASS[/green]" if cnt == total else ("[yellow]PARTIAL[/yellow]" if cnt > 0 else "[red]FAIL[/red]")

    summary_table.add_row("[1] Input / Ingestion", str(ingest_count), f"{(ingest_count / total_events):.1%}", _badge(ingest_count, total_events))
    summary_table.add_row("[2] Format Detection", str(detect_count), f"{(detect_count / total_events):.1%}", _badge(detect_count, total_events))
    summary_table.add_row("[3] Parser Extraction", str(parse_count), f"{(parse_count / total_events):.1%}", _badge(parse_count, total_events))
    summary_table.add_row("[4] Semantic Mapping", str(semantic_count), f"{(semantic_count / total_events):.1%}", _badge(semantic_count, total_events))
    summary_table.add_row("[5] OCSF Normalization", str(ocsf_count), f"{(ocsf_count / total_events):.1%}", _badge(ocsf_count, total_events))
    summary_table.add_row("[6] Schema Validation", str(val_count), f"{(val_count / total_events):.1%}", _badge(val_count, total_events))
    summary_table.add_row("[7] DuckDB Storage", str(storage_count), f"{(storage_count / total_events):.1%}", _badge(storage_count, total_events))
    summary_table.add_row("[8] Audit Lineage", str(lineage_count), f"{(lineage_count / total_events):.1%}", _badge(lineage_count, total_events))

    console.print()
    console.print(summary_table)

    perf_table = Table(show_header=False, box=None)
    perf_table.add_column("Metric", style="dim")
    perf_table.add_column("Value", style="bold white")
    perf_table.add_row("Total Ingested Events:", f"[bold cyan]{total_events}[/bold cyan]")
    perf_table.add_row("Processing Duration:", f"[bold green]{duration_ms:.1f} ms[/bold green]")
    perf_table.add_row("Throughput:", f"[bold green]{throughput:.1f} EPS[/bold green]")
    perf_table.add_row("DuckDB Storage Database:", f"[yellow]{db_path}[/yellow]")
    if output_file:
        perf_table.add_row(f"Exported ({output_format}):", f"[green]{output_file}[/green]")
    console.print()
    console.print(Panel(perf_table, title="Execution Metrics", border_style="cyan"))

    if sample_event_ids:
        console.print(f"\n[dim]Sample Event Ref: [cyan]{sample_event_ids[0]}[/cyan][/dim]")
        console.print(f"[dim]Run: [bold cyan]ulpf lineage {sample_event_ids[0]}[/bold cyan] or [bold cyan]ulpf lineage latest[/bold cyan] to inspect complete audit chain.[/dim]")
