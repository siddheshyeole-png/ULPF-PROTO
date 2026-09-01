"""CLI command to detect log formats and recommended parsers for sample files or strings."""

import json
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ulpf.core.security.path import safe_resolve_path
from ulpf.detection.detector import CompositeFormatDetector

console = Console()


def detect_command(
    target: list[str] = typer.Argument(..., help="Path to a log file or a raw log string to analyze."),
    sample_lines: int = typer.Option(
        5,
        "--lines",
        "-n",
        help="Number of lines to sample from a log file (default: 5).",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output format detection results as structured JSON.",
    ),
) -> None:
    """Analyze and identify the syntax, format, confidence, and recommended parser for a log sample."""
    detector = CompositeFormatDetector()
    target_str = " ".join(target)
    target_path = Path(target_str)

    # 1. Determine if target is a file or direct string
    if not (target_path.exists() and target_path.is_file()):
        # Check standard sample and demo directories as convenience fallback
        candidates = [
            Path("datasets/samples") / target_str,
            Path("datasets/samples") / Path(target_str).name,
            Path("integrations/fluent-bit/demo-logs") / target_str,
            Path("integrations/fluent-bit/demo-logs") / Path(target_str).name,
        ]
        for cand in candidates:
            if cand.exists() and cand.is_file():
                target_path = cand
                break

    if target_path.exists() and target_path.is_file():
        try:
            resolved = safe_resolve_path(target_path, must_exist=True)
            content = resolved.read_text(encoding="utf-8", errors="replace")
            lines = [ln.strip() for ln in content.splitlines() if ln.strip()][:sample_lines]
            is_file = True
            source_desc = f"File: {resolved} ({len(lines)} lines sampled)"
        except Exception as exc:
            console.print(f"[bold red]Error reading file '{target_str}': {exc}[/bold red]")
            raise typer.Exit(code=1) from exc
    elif any(target_str.lower().endswith(ext) for ext in (".log", ".txt", ".json", ".xml", ".csv", ".tsv", ".ndjson", ".eve")):
        console.print(f"[bold red]Error: Log file '{target_str}' does not exist.[/bold red]")
        console.print("[dim]Tip: Check the file path, or try: 'ulpf detect datasets/samples/apache.log'[/dim]")
        raise typer.Exit(code=1)
    else:
        # Direct string input
        lines = [ln.strip() for ln in target_str.splitlines() if ln.strip()][:sample_lines]
        is_file = False
        source_desc = "Direct String Sample"

    if not lines:
        console.print("[bold yellow]Warning: Input log sample is empty.[/bold yellow]")
        raise typer.Exit(code=0)

    # 2. Analyze line by line and aggregate
    results = []
    format_counts: dict[str, int] = {}
    for idx, line in enumerate(lines, 1):
        det = detector.detect(line)
        results.append(
            {
                "line_number": idx,
                "sample": line[:80] + ("..." if len(line) > 80 else ""),
                "format": det.format,
                "confidence": round(det.confidence * 100.0, 1),
                "recommended_parser": det.recommended_parser,
                "evidence": det.evidence,
            }
        )
        format_counts[det.format] = format_counts.get(det.format, 0) + 1

    primary_format = max(format_counts, key=lambda k: format_counts[k])
    primary_result = next(r for r in results if r["format"] == primary_format)

    # 3. Output as JSON if requested
    if as_json:
        report = {
            "source": str(target_path) if is_file else "string",
            "is_file": is_file,
            "primary_format": primary_format,
            "primary_confidence": primary_result["confidence"],
            "primary_parser": primary_result["recommended_parser"],
            "total_lines_analyzed": len(lines),
            "line_results": results,
        }
        print(json.dumps(report, indent=2))
        return

    # 4. Rich Terminal Output
    console.print(
        Panel.fit(
            f"[bold cyan]ULPF Format Detection Analysis[/bold cyan]\n"
            f"[dim]{source_desc}[/dim]",
            border_style="cyan",
        )
    )

    # Summary Panel
    summary_table = Table(show_header=False, box=None)
    summary_table.add_row("[bold]Primary Detected Format:[/bold]", f"[bold green]{primary_format.upper()}[/bold green]")
    summary_table.add_row("[bold]Confidence Score:[/bold]", f"[bold yellow]{primary_result['confidence']}%[/bold yellow]")
    summary_table.add_row("[bold]Recommended Parser:[/bold]", f"[bold cyan]{primary_result['recommended_parser']}[/bold cyan]")
    
    evidence_str = "\n".join(f"• {ev}" for ev in primary_result["evidence"]) if primary_result["evidence"] else "• Pattern heuristic matched"
    summary_table.add_row("[bold]Key Evidence / Markers:[/bold]", f"[dim]{evidence_str}[/dim]")
    
    console.print(Panel(summary_table, title="Summary Classification", border_style="green"))

    # Line-by-Line Breakdown Table
    if len(lines) > 1:
        line_table = Table(title="Line-by-Line Analysis", show_header=True, header_style="bold magenta")
        line_table.add_column("Line", justify="right", style="cyan", width=6)
        line_table.add_column("Detected Format", style="bold green")
        line_table.add_column("Confidence", justify="right", style="yellow")
        line_table.add_column("Recommended Parser", style="blue")
        line_table.add_column("Sample Snippet", style="dim", max_width=40)

        for r in results:
            line_table.add_row(
                str(r["line_number"]),
                r["format"],
                f"{r['confidence']}%",
                r["recommended_parser"],
                r["sample"],
            )

        console.print(line_table)

    console.print(
        f"\n[dim]To onboard and map fields from this source, run:[/dim]\n"
        f"[bold cyan]ulpf onboard --source {primary_format}_source --sample \"{target_str}\"[/bold cyan]"
    )
