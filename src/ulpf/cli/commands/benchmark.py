"""CLI command for running empirical benchmarks over LogHub evaluation datasets."""

import json
from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ulpf.benchmark.runner import BenchmarkRunner
from ulpf.storage.duckdb.adapter import DuckDBStorage


def benchmark_command(
    manifest: str = typer.Option(
        "datasets/manifest.json",
        "--manifest",
        "-m",
        help="Path to LogHub dataset manifest JSON file.",
    ),
    output: str = typer.Option(
        "datasets/benchmark_results.json",
        "--output",
        "-o",
        help="Path to save output benchmark measurement JSON report.",
    ),
    dataset: str | None = typer.Option(
        None,
        "--dataset",
        "-d",
        help="Target specific dataset to benchmark (e.g., 'openssh', 'linux', 'apache', 'hdfs', 'bgl', 'windows').",
    ),
    db: str | None = typer.Option(
        None,
        "--db",
        help="Optional path to DuckDB database file (defaults to in-memory).",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output benchmark measurement report as JSON.",
    ),
) -> None:
    """Run empirical benchmark evaluation over representative LOGPAI LogHub datasets."""
    console = Console()

    manifest_p = Path(manifest)
    if not manifest_p.exists():
        if as_json:
            print(json.dumps({"status": "error", "error": f"Manifest file not found at '{manifest}'"}, indent=2))
        else:
            console.print(f"[bold red]Error:[/bold red] Manifest file not found at '{manifest}'")
        raise typer.Exit(code=1)

    storage = DuckDBStorage(db_path=db) if db else DuckDBStorage(":memory:")
    runner = BenchmarkRunner(manifest_path=manifest_p, storage=storage)

    if not as_json:
        console.print(
            Panel(
                f"[bold cyan]ULPF LOGPAI LogHub Benchmark Evaluation[/bold cyan]\n"
                f"Manifest: [yellow]{manifest}[/yellow] | Output: [green]{output}[/green]\n"
                f"Target: [magenta]{dataset or 'ALL Datasets'}[/magenta]",
                border_style="cyan",
            )
        )

    try:
        report = runner.run_all(target_dataset=dataset)
    except Exception as exc:
        if as_json:
            print(json.dumps({"status": "error", "error": f"Benchmark execution failed: {exc}"}, indent=2))
        else:
            console.print(f"[bold red]Benchmark execution failed:[/bold red] {exc}")
        raise typer.Exit(code=1)

    if as_json:
        print(report.model_dump_json(indent=2))
        return

    # Render Rich Comparison Table
    table = Table(title="Empirical Evaluation Measurements", border_style="dim", show_footer=True)
    table.add_column("Dataset", style="bold white", footer="[bold]OVERALL / TOTAL[/bold]")
    table.add_column("Events", justify="right", footer=f"[bold]{report.total_events}[/bold]")
    table.add_column("Templates", justify="right")
    table.add_column("Parsing %", justify="right", footer=f"[bold]{report.overall_parsing_rate:.1f}%[/bold]")
    table.add_column("Semantic %", justify="right", footer=f"[bold]{report.overall_semantic_rate:.1f}%[/bold]")
    table.add_column("OCSF %", justify="right", footer=f"[bold]{report.overall_ocsf_rate:.1f}%[/bold]")
    table.add_column("Traceability %", justify="right", footer=f"[bold]{report.overall_traceability_rate:.1f}%[/bold]")
    table.add_column("Latency (ms)", justify="right", footer=f"[bold]{report.total_processing_time_ms:.1f}[/bold]")
    table.add_column("Throughput (EPS)", justify="right", footer=f"[bold green]{report.overall_throughput_eps:.1f}[/bold green]")

    for m in report.dataset_metrics:
        p_style = "green" if m.parsing_success_rate >= 90 else ("yellow" if m.parsing_success_rate >= 50 else "red")
        s_style = "green" if m.semantic_mapping_success_rate >= 90 else ("yellow" if m.semantic_mapping_success_rate >= 50 else "red")
        o_style = "green" if m.ocsf_validation_success_rate >= 90 else ("yellow" if m.ocsf_validation_success_rate >= 50 else "red")
        t_style = "green" if m.traceability_rate >= 99 else "yellow"

        table.add_row(
            m.name,
            str(m.event_count),
            str(m.unique_templates),
            f"[{p_style}]{m.parsing_success_rate:.1f}%[/{p_style}]",
            f"[{s_style}]{m.semantic_mapping_success_rate:.1f}%[/{s_style}]",
            f"[{o_style}]{m.ocsf_validation_success_rate:.1f}%[/{o_style}]",
            f"[{t_style}]{m.traceability_rate:.1f}%[/{t_style}]",
            f"{m.processing_time_ms:.1f}",
            f"[bold cyan]{m.throughput_eps:.1f}[/bold cyan]",
        )

    console.print(table)

    # Save real measurements report
    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(report.model_dump_json(indent=2))

    console.print(f"[bold green]Saved actual benchmark measurements to:[/bold green] [cyan]{out_path.resolve()}[/cyan]")
