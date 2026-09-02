"""CLI command for evaluating normalized events against ground-truth datasets."""

import json
from pathlib import Path
from typing import Optional
import typer
from rich.console import Console
from rich.table import Table

from ulpf.core.pipeline.processor import ProcessingPipelineEngine
from ulpf.core.quality.evaluator import GroundTruthEvaluator

console = Console()


def evaluate_command(
    target: str = typer.Argument(
        ...,
        help="Path to the log file to process and evaluate.",
    ),
    ground_truth: str = typer.Option(
        ...,
        "--ground-truth",
        "-g",
        help="Path to the expected ground-truth JSON dataset.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output evaluation results as machine-readable JSON.",
    ),
) -> None:
    """Evaluate pipeline normalization accuracy, field extraction, and OCSF classification against ground truth."""
    target_path = Path(target)
    if not target_path.exists():
        for cand in [Path("datasets/samples") / target, Path("datasets/samples") / target_path.name]:
            if cand.exists():
                target_path = cand
                break

    if not target_path.exists():
        console.print(f"[bold red]Error: Input log file '{target}' does not exist.[/bold red]")
        raise typer.Exit(code=1)

    gt_path = Path(ground_truth)
    if not gt_path.exists():
        console.print(f"[bold red]Error: Ground truth file '{ground_truth}' does not exist.[/bold red]")
        raise typer.Exit(code=1)

    with ProcessingPipelineEngine() as engine:
        rep = engine.process_file(target_path, dry_run=True)

    evaluator = GroundTruthEvaluator()
    try:
        report = evaluator.evaluate_file(rep.normalized_events, gt_path)
    except Exception as exc:
        console.print(f"[bold red]Evaluation failed: {exc}[/bold red]")
        raise typer.Exit(code=1) from exc

    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
        raise typer.Exit(code=0)

    console.print("[bold cyan]ACCURACY EVALUATION (GROUND TRUTH)[/bold cyan]")
    console.print("----------------------------------------\n")
    console.print(f"Ground truth events : [bold]{report.total_ground_truth}[/bold]")
    console.print(f"Matched events      : [bold green]{report.matched_events}[/bold green]\n")

    console.print(f"Event accuracy      : [bold green]{report.event_accuracy:.2f}%[/bold green]")
    console.print(f"Field accuracy      : [bold green]{report.field_accuracy:.2f}%[/bold green]")
    console.print(f"OCSF class accuracy : [bold green]{report.ocsf_class_accuracy:.2f}%[/bold green]")
    console.print()
    console.print(f"Precision           : [bold]{report.precision:.2f}%[/bold]")
    console.print(f"Recall              : [bold]{report.recall:.2f}%[/bold]")
    console.print(f"F1 Score            : [bold]{report.f1_score:.2f}%[/bold]")
    console.print("----------------------------------------")

    if report.per_class_metrics:
        console.print("\n[bold]PER-CLASS ACCURACY METRICS[/bold]")
        t_cls = Table()
        t_cls.add_column("OCSF Class UID", style="cyan")
        t_cls.add_column("Precision", style="green")
        t_cls.add_column("Recall", style="green")
        t_cls.add_column("F1 Score", style="bold green")
        for cls_uid, m in report.per_class_metrics.items():
            t_cls.add_row(
                cls_uid,
                f"{m['precision']:.1f}%",
                f"{m['recall']:.1f}%",
                f"{m['f1']:.1f}%",
            )
        console.print(t_cls)
