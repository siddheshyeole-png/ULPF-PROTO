"""Unified single-command CLI workflow for ULPF framework pipeline."""

import json
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.table import Table

from ulpf.core.pipeline.processor import (
    BatchProcessingReport,
    ProcessingPipelineEngine,
    ProcessingReport,
)
from ulpf.core.security.path import safe_resolve_path
from ulpf.output.stream_exporter import resolve_export_path
from ulpf.reporting.pdf import generate_verification_pdf
from ulpf.storage.duckdb.adapter import DuckDBStorage

console = Console()


def _format_file_size(size_bytes: int) -> str:
    """Format bytes into readable KB/MB."""
    if size_bytes < 1024:
        return f"{size_bytes} B"
    elif size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    else:
        return f"{size_bytes / (1024 * 1024):.2f} MB"


def process_command(
    target: list[str] = typer.Argument(
        ...,
        help="Path to a log file, a directory containing logs, or a direct raw log string.",
    ),
    source_name: Optional[str] = typer.Option(
        None,
        "--source",
        "-s",
        help="Custom source identifier for ingested logs (default: derived from filename).",
    ),
    db_path: str = typer.Option(
        "ulpf_events.duckdb",
        "--db-path",
        "-d",
        help="DuckDB database path for persistent storage.",
    ),
    output_file: Optional[str] = typer.Option(
        None,
        "--output",
        "-o",
        help="Optional file or directory path to export normalized OCSF JSON/JSONL/CSV events.",
    ),
    output_format: str = typer.Option(
        "json",
        "--format",
        "-f",
        help="Export format if --output is set (json, ndjson, jsonl, csv).",
    ),
    batch_size: int = typer.Option(
        1000,
        "--batch-size",
        "-b",
        help="Configurable streaming batch chunk size (default: 1000).",
    ),
    dry_run: bool = typer.Option(
        False,
        "--dry-run",
        help="Execute pipeline without permanently persisting events to storage.",
    ),
    show_all: bool = typer.Option(
        False,
        "--show-all",
        help="Display every normalized event in full without pagination truncation.",
    ),
    verbose: bool = typer.Option(
        False,
        "--verbose",
        "-v",
        help="Display detailed stage diagnostics, lineage IDs, and errors.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output results and stage metrics as machine-readable JSON.",
    ),
    limit: Optional[int] = typer.Option(
        None,
        "--limit",
        "-l",
        help="Maximum number of log events to process and display.",
    ),
    pdf: bool = typer.Option(
        False,
        "--pdf",
        help="Generate a comprehensive PDF normalization verification report containing all normalized events.",
    ),
    pdf_path: Optional[str] = typer.Option(
        None,
        "--pdf-path",
        help="Custom destination file path for generated PDF report.",
    ),
    verify: bool = typer.Option(
        False,
        "--verify",
        help="Enable deep verification mode in audit reports.",
    ),
) -> None:
    """Execute the complete unified ULPF pipeline on a log file, directory, or raw string."""
    target_str = " ".join(target)
    target_path = Path(target_str)

    # 1. Resolve path (with fallback to standard sample folders)
    if not target_path.exists():
        for cand in [
            Path("datasets/samples") / target_str,
            Path("datasets/samples") / target_path.name,
            Path("demo") / target_str,
            Path("demo") / target_path.name,
            Path("integrations/fluent-bit/demo-logs") / target_str,
            Path("integrations/fluent-bit/demo-logs") / target_path.name,
        ]:
            if cand.exists():
                target_path = cand
                break

    engine = ProcessingPipelineEngine(db_path=db_path)

    # -------------------------------------------------------------------------
    # Case A: Directory Batch Processing
    # -------------------------------------------------------------------------
    if target_path.exists() and target_path.is_dir():
        try:
            batch_report = engine.process_directory(
                dir_path=target_path,
                source_name=source_name,
                dry_run=dry_run,
                output_format=output_format,
                limit_per_file=limit,
            )
        except Exception as exc:
            if as_json:
                print(json.dumps({"success": False, "error": str(exc)}, indent=2))
            else:
                console.print(f"[bold red]Batch Processing Error: {exc}[/bold red]")
            raise typer.Exit(code=1) from exc

        if as_json:
            print(json.dumps(batch_report.to_dict(), indent=2))
            raise typer.Exit(code=0)

        # Terminal Batch Output
        console.print("[bold cyan]ULPF Batch Processing[/bold cyan]")
        console.print("----------------------------------------\n")

        for rep in batch_report.file_reports:
            file_name = Path(rep.input_target).name
            if rep.status == "SUCCESS":
                console.print(f"[bold green]OK[/bold green] [bold]{file_name}[/bold]")
                console.print(f"  Format: [cyan]{rep.detected_format.title()}[/cyan]")
                console.print(f"  Events: [green]{rep.events_normalized}[/green]\n")
            elif rep.status == "NEEDS_REVIEW":
                console.print(f"[bold yellow]WARN[/bold yellow] [bold]{file_name}[/bold]")
                console.print(f"  Format: [yellow]{rep.detected_format}[/yellow]")
                console.print(f"  Status: [bold yellow]Needs Review[/bold yellow]\n")
            else:
                console.print(f"[bold red]FAIL[/bold red] [bold]{file_name}[/bold]")
                console.print(f"  Format: [red]{rep.detected_format}[/red]")
                console.print(f"  Failed: [red]{rep.events_failed}[/red]\n")

        console.print("----------------------------------------")
        console.print("[bold]TOTAL[/bold]\n")
        console.print(f"Files processed : [bold]{batch_report.files_total}[/bold]")
        console.print(f"Successful       : [bold green]{batch_report.files_successful}[/bold green]")
        if batch_report.files_needs_review > 0:
            console.print(f"Needs review     : [bold yellow]{batch_report.files_needs_review}[/bold yellow]")
        if batch_report.files_failed > 0:
            console.print(f"Failed           : [bold red]{batch_report.files_failed}[/bold red]")
        console.print(f"Events           : [bold cyan]{batch_report.total_events}[/bold cyan]")
        console.print(f"Time             : [dim]{batch_report.duration_ms:.1f} ms[/dim]")
        console.print("----------------------------------------")
        engine.close()
        raise typer.Exit(code=0)

    # -------------------------------------------------------------------------
    # Case B: Single Log File Processing
    # -------------------------------------------------------------------------
    if target_path.exists() and target_path.is_file():
        stages_output: list[tuple[int, int, str, str]] = []

        def _progress_cb(cur: int, tot: int, stage_desc: str, detail_desc: str) -> None:
            stages_output.append((cur, tot, stage_desc, detail_desc))

        # Handle predictable output path if output_file is supplied
        final_output_path = output_file
        if output_file:
            fmt_ext = output_format.lower().replace("ndjson", "jsonl")
            final_output_path = str(resolve_export_path(target_path, output_file, fmt_ext))

        try:
            report = engine.process_file(
                file_path=target_path,
                source_name=source_name,
                dry_run=dry_run,
                output_file=final_output_path,
                output_format=output_format,
                batch_size=batch_size,
                limit=limit,
                on_stage_progress=_progress_cb if not as_json else None,
            )
        except Exception as exc:
            if as_json:
                print(json.dumps({"success": False, "error": str(exc)}, indent=2))
            else:
                console.print(f"[bold red]Processing Error: {exc}[/bold red]")
            raise typer.Exit(code=1) from exc

        if as_json:
            print(json.dumps(report.to_dict(), indent=2))
            raise typer.Exit(code=0)

        # Handle UNKNOWN format review output
        if report.status == "NEEDS_REVIEW":
            console.print(f"Format detected: [bold yellow]{report.detected_format}[/bold yellow]\n")
            console.print("[yellow]ULPF could not confidently normalize this file.[/yellow]\n")
            console.print("[bold]Reason:[/bold]")
            console.print(f"{report.status_reason or 'No compatible parser or mapping was found.'}\n")
            console.print(f"Events processed: [bold]{report.events_normalized}[/bold]")
            console.print(f"Status: [bold yellow]{report.status}[/bold yellow]")
            raise typer.Exit(code=0)

        # Terminal Single File Output - Stages Progression
        console.print("[bold cyan]ULPF Processing[/bold cyan]")
        console.print("----------------------------------------\n")
        console.print(f"Input       : [bold]{Path(report.input_target).name}[/bold]")
        console.print(f"Size        : [dim]{_format_file_size(report.file_size_bytes)}[/dim]\n")

        for cur, tot, st_desc, det_desc in stages_output:
            console.print(f"[{cur}/{tot}] {st_desc}")
            console.print(f"      [bold green]+[/bold green] {det_desc}")

        # Semantic Normalization Summary
        q_summary = report.quality_summary
        if q_summary:
            console.print("\n----------------------------------------")
            console.print("[bold]SEMANTIC NORMALIZATION[/bold]")
            console.print("----------------------------------------\n")

            dom_dist = q_summary.domain_distribution
            cls_dist = q_summary.class_distribution

            console.print(f"Events classified       : [bold green]{report.events_normalized}[/bold green]")
            console.print(f"Unknown                 : [bold yellow]{dom_dist.get('unknown', 0)}[/bold yellow]")
            console.print(f"Unique semantic domains : [cyan]{len(dom_dist)}[/cyan]")
            console.print(f"Unique OCSF classes     : [cyan]{len(cls_dist)}[/cyan]")
            console.print(f"Average confidence      : [bold]{q_summary.average_quality:.1f}%[/bold]")

            collapse_str = "[bold red]WARNING: COLLAPSE DETECTED[/bold red]" if q_summary.class_collapse_detected else "[bold green]NOT DETECTED[/bold green]"
            console.print(f"Class collapse          : {collapse_str}\n")

            console.print("[bold]Class distribution:[/bold]")
            domain_labels = {
                "authentication": "Authentication",
                "network": "Network Activity",
                "process": "Process Activity",
                "file": "File Activity",
                "system": "System Activity",
                "application": "Application Activity",
                "security_finding": "Security Finding",
                "audit_config": "Config / Audit",
                "unknown": "Unknown",
            }
            for d_key, label in domain_labels.items():
                cnt = dom_dist.get(d_key, 0)
                if cnt > 0 or d_key in ("authentication", "network", "process", "file", "system", "application", "unknown"):
                    pct = (cnt / report.events_received * 100.0) if report.events_received > 0 else 0.0
                    console.print(f"  {label:22s}: [bold]{cnt:6d}[/bold] ({pct:5.1f}%)")

            # Normalization Quality Summary Block
            console.print("\n----------------------------------------")
            console.print("[bold]NORMALIZATION QUALITY[/bold]")
            console.print("----------------------------------------\n")
            console.print(f"Average Quality : [bold green]{q_summary.average_quality:.1f}%[/bold green]")
            console.print(f"HIGH            : [green]{q_summary.high_count:6d}[/green] ({q_summary.high_pct:.1f}%)")
            console.print(f"MEDIUM          : [yellow]{q_summary.medium_count:6d}[/yellow] ({q_summary.medium_pct:.1f}%)")
            console.print(f"LOW             : [red]{q_summary.low_count:6d}[/red] ({q_summary.low_pct:.1f}%)")
            console.print(f"VERY LOW        : [bold red]{q_summary.very_low_count:6d}[/bold red] ({q_summary.very_low_pct:.1f}%)")
            console.print()
            console.print(f"Validation rate       : [bold]{q_summary.validation_rate:.1f}%[/bold]")
            console.print(f"Field extraction rate : [bold]{q_summary.field_extraction_rate:.1f}%[/bold]")
            console.print(f"OCSF mapping rate     : [bold]{q_summary.ocsf_mapping_rate:.1f}%[/bold]")

        # Display Normalized Events Block
        events_to_display = report.normalized_events
        total_normalized = report.events_normalized

        if not events_to_display:
            console.print("\n----------------------------------------")
            console.print("[bold]NORMALIZED EVENTS[/bold]")
            console.print("----------------------------------------\n")
            console.print("[yellow]No normalized events were produced.[/yellow]")
            if report.status_reason:
                console.print(f"[dim]Reason: {report.status_reason}[/dim]")
        else:
            max_show = (
                total_normalized
                if show_all
                else (limit if (limit is not None and limit > 0) else min(5, len(events_to_display)))
            )
            console.print("\n----------------------------------------")
            console.print(f"[bold]NORMALIZED EVENTS SAMPLE[/bold] (Showing {max_show} of {total_normalized})")
            console.print("----------------------------------------\n")

            for idx, event_data in enumerate(events_to_display[:max_show], 1):
                console.print(f"[bold cyan][Event {idx}/{total_normalized}][/bold cyan]")
                console.print(json.dumps(event_data, indent=2))
                console.print()

            if total_normalized > max_show and not show_all:
                console.print("[dim]Use --show-all to display every normalized event.[/dim]\n")

        # Processing Complete Block
        console.print("----------------------------------------")
        console.print("[bold]PROCESSING COMPLETE[/bold]\n")
        console.print(f"Input events       : [bold]{report.events_received}[/bold]")
        console.print(f"Normalized events  : [bold green]{report.events_normalized}[/bold green]")
        console.print(f"Failed events      : [bold red]{report.events_failed}[/bold red]" if report.events_failed > 0 else "Failed events      : 0")
        console.print(f"Processing time    : [dim]{report.duration_ms / 1000.0:.3f} sec[/dim]")
        console.print(f"Throughput         : [bold]{report.throughput_eps:.1f} events/sec[/bold]")
        console.print(f"Format             : [bold cyan]{report.detected_format.title()}[/bold cyan]")
        console.print(f"Parser             : [bold]{report.parser_name}[/bold]")
        console.print(f"OCSF               : [bold]{report.ocsf_schema_version}[/bold]")
        console.print(f"Status             : [bold green]{report.status}[/bold green]")
        console.print(f"Ground Truth       : [dim]NOT AVAILABLE (Quality score is heuristic)[/dim]")
        console.print("----------------------------------------")

        if final_output_path:
            console.print("\nNORMALIZED OUTPUT")
            console.print("----------------------------------------")
            console.print(f"Exported {report.events_normalized} events to: [bold green]{final_output_path}[/bold green]")
            console.print(f"Saved: [bold green]{final_output_path}[/bold green]")
            console.print(f"Events exported: [bold]{report.events_normalized}[/bold]")
            console.print("----------------------------------------")

        if pdf or pdf_path is not None:
            resolved_pdf = pdf_path or f"output/reports/{Path(report.input_target).stem}_report.pdf"
            try:
                gen_pdf = generate_verification_pdf(
                    report=report,
                    output_path=resolved_pdf,
                    verify_mode=verify,
                )
                console.print("\nPDF REPORT")
                console.print("----------------------------------------")
                console.print(f"Saved: [bold green]{gen_pdf}[/bold green]")
                console.print(f"Events included: [bold]{report.events_normalized}[/bold]")
                console.print("----------------------------------------")
            except Exception as exc:
                console.print(f"[bold red]PDF Generation Error: {exc}[/bold red]")

        if verbose:
            console.print("\n[bold cyan]-- VERBOSE STAGE DIAGNOSTICS --[/bold cyan]")
            diag_table = Table(box=None)
            diag_table.add_column("Metric", style="bold white")
            diag_table.add_column("Value", style="cyan")
            diag_table.add_row("Duration", f"{report.duration_ms:.2f} ms")
            diag_table.add_row("Throughput", f"{report.throughput_eps:.1f} EPS")
            diag_table.add_row("Parser Plugin", report.parser_name)
            diag_table.add_row("Dry Run", str(report.is_dry_run))
            diag_table.add_row("Lineage Records", f"{len(report.lineage_ids)} captured")
            if report.lineage_ids:
                diag_table.add_row("Sample Event ID", report.lineage_ids[0])
            console.print(diag_table)

        engine.close()
        raise typer.Exit(code=0)

    # -------------------------------------------------------------------------
    # Case C: Direct String Input
    # -------------------------------------------------------------------------
    if any(target_str.lower().endswith(ext) for ext in (".log", ".txt", ".json", ".xml", ".csv", ".tsv", ".ndjson", ".eve")):
        engine.close()
        if as_json:
            print(json.dumps({"success": False, "error": f"Log file '{target_str}' does not exist."}, indent=2))
        else:
            console.print(f"[bold red]Error: Log file '{target_str}' does not exist.[/bold red]")
            console.print("[dim]Tip: Check the file path or supply a sample from datasets/samples/.[/dim]")
        raise typer.Exit(code=1)

    # Process as direct string
    report = engine.process_string(
        log_text=target_str,
        source_name=source_name or "cli_direct_string",
        dry_run=dry_run,
    )

    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
        engine.close()
        raise typer.Exit(code=0)

    console.print("[bold cyan]ULPF Direct String Processing[/bold cyan]")
    console.print("----------------------------------------\n")
    console.print(f"Detected Format   : [cyan]{report.detected_format.title()}[/cyan]")
    console.print(f"Normalized Events : [green]{report.events_normalized}[/green]\n")

    if report.normalized_events:
        console.print("----------------------------------------")
        console.print("[bold]NORMALIZED EVENTS[/bold]")
        console.print("----------------------------------------\n")
        for idx, ev in enumerate(report.normalized_events, 1):
            console.print(f"[bold cyan][Event {idx}/{len(report.normalized_events)}][/bold cyan]")
            console.print(json.dumps(ev, indent=2))
            console.print()

    console.print("----------------------------------------")
    console.print(f"Status            : [bold green]{report.status}[/bold green]")
    console.print("----------------------------------------")
    engine.close()
    raise typer.Exit(code=0)
