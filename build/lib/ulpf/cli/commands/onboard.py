"""CLI command for plug-and-play unknown source onboarding."""

from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ulpf.onboarding.engine import OnboardingEngine
from ulpf.onboarding.models import OnboardingState


import json

def onboard_command(
    source: str = typer.Option(
        ...,
        "--source",
        "-s",
        help="Identifier for the new/unknown log source system.",
    ),
    sample: str = typer.Option(
        ...,
        "--sample",
        "-f",
        help="Path to sample log file or raw sample string.",
    ),
    auto_approve: bool = typer.Option(
        False,
        "--auto-approve",
        "-y",
        help="Automatically approve candidate mappings without interactive prompt.",
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Custom file path to save the reusable configuration JSON.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output onboarding session analysis as JSON.",
    ),
) -> None:
    """Analyze a raw sample log, discover schema, generate candidate mappings, and save reusable configuration."""
    console = Console()

    engine = OnboardingEngine()
    session = engine.analyze_sample(source=source, sample_input=sample)

    if session.state == OnboardingState.FAILED:
        if as_json:
            print(json.dumps({"status": "failed", "error": session.error_message}, indent=2))
        else:
            console.print(f"[bold red]Onboarding Analysis Failed:[/bold red] {session.error_message}")
        raise typer.Exit(code=1)

    if as_json:
        if auto_approve:
            engine.approve_session(session, actor="cli_user", auto_save=True)
            if output:
                custom_path = engine.save_configuration(session, output_path=output)
                session.saved_config_path = str(custom_path)
        print(session.model_dump_json(indent=2))
        return

    console.print(
        Panel(
            f"[bold cyan]ULPF Unknown Source Onboarding Engine[/bold cyan]\n"
            f"Source: [green]{source}[/green] | Sample: [yellow]{sample}[/yellow]",
            border_style="cyan",
        )
    )

    # 1. Display Analysis Summary
    summary_table = Table(title="Log Format & Parser Discovery", border_style="bright_blue")
    summary_table.add_column("Attribute", style="bold cyan")
    summary_table.add_column("Value", style="green")

    summary_table.add_row("Detected Format", f"{session.detected_format} (confidence: {session.format_confidence:.0%})")
    summary_table.add_row("Selected Parser", str(session.selected_parser))
    summary_table.add_row("Parsing Mode", "Drain3 Template Mining" if session.is_unstructured else "Native Structured Parser")
    if session.drain3_template:
        summary_table.add_row("Mined Template", session.drain3_template)
    summary_table.add_row("Overall Confidence", f"{session.overall_confidence:.1%}")

    console.print(summary_table)
    console.print()

    # 2. Display Candidate Mappings Table
    mappings_table = Table(title="Candidate Field Mappings (Source -> Semantic -> OCSF)", border_style="bright_green")
    mappings_table.add_column("Source Field", style="bold white")
    mappings_table.add_column("Sample Value", style="italic bright_black", max_width=30)
    mappings_table.add_column("Semantic Concept", style="bold magenta")
    mappings_table.add_column("OCSF Target", style="bold cyan")
    mappings_table.add_column("Provider", style="yellow")
    mappings_table.add_column("Confidence", justify="right")

    for cand in session.candidate_mappings:
        conf_str = f"{cand.confidence:.0%}"
        conf_style = "green" if cand.confidence >= 0.9 else ("yellow" if cand.confidence >= 0.7 else "red")
        mappings_table.add_row(
            cand.source_field,
            str(cand.sample_value),
            cand.semantic_concept or "[dim]unmapped[/dim]",
            cand.ocsf_target or "[dim]unmapped[/dim]",
            cand.provider,
            f"[{conf_style}]{conf_str}[/{conf_style}]",
        )

    console.print(mappings_table)
    console.print()

    # 3. Approval Workflow
    should_approve = auto_approve

    if not should_approve:
        user_choice = typer.prompt(
            "Approve these candidate mappings for pipeline use? ([Y]es / [n]o / [r]eject)",
            default="y",
        ).strip().lower()

        if user_choice in ("y", "yes"):
            should_approve = True
        elif user_choice in ("r", "reject"):
            engine.reject_session(session, reason="User rejected during CLI prompt")
            console.print("[bold yellow]Session marked as REJECTED.[/bold yellow]")
            return
        else:
            console.print("[dim]Aborted without approving.[/dim]")
            return

    if should_approve:
        engine.approve_session(session, actor="cli_user", auto_save=True)
        if output:
            custom_path = engine.save_configuration(session, output_path=output)
            session.saved_config_path = str(custom_path)

        console.print(
            Panel(
                f"[bold green]Status: ACTIVE[/bold green]\n"
                f"Source [bold]{source}[/bold] has been onboarded successfully!\n"
                f"Reusable Configuration Saved to: [bold cyan]{session.saved_config_path}[/bold cyan]\n"
                f"Future events from this source will automatically normalize to OCSF.",
                title="Onboarding Complete",
                border_style="green",
            )
        )
