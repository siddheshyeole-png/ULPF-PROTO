"""CLI doctor command for system dependency and environment diagnostics."""

import json
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ulpf.services.doctor import SystemDoctor

console = Console()


def doctor_command(
    json_output: bool = typer.Option(
        False, "--json", "-j", help="Output diagnostic report in JSON format"
    ),
) -> None:
    """Check environment dependencies, database availability, and local schema data."""
    doctor = SystemDoctor()
    report = doctor.check_all()

    if json_output:
        typer.echo(report.model_dump_json(indent=2))
        return

    table = Table(
        title=f"ULPF System Diagnostics (v{report.framework_version})",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Component", style="bold", min_width=24)
    table.add_column("Status", justify="center", min_width=12)
    table.add_column("Version", min_width=12)
    table.add_column("Details", style="dim")

    for item in report.items:
        if item.status == "available":
            status_str = "[bold green]AVAILABLE[/bold green]"
        elif item.status == "warning":
            status_str = "[bold yellow]WARNING[/bold yellow]"
        elif item.status == "missing":
            status_str = "[yellow]OPTIONAL / NOT FOUND[/yellow]"
        else:
            status_str = "[bold red]DEGRADED[/bold red]"

        version_str = item.version or "[dim]N/A[/dim]"
        details_str = item.message

        table.add_row(item.name, status_str, version_str, details_str)

    console.print()
    console.print(table)
    console.print()

    if report.is_ready:
        console.print(
            Panel(
                "[bold green][OK] Core environment is ready.[/bold green] Python runtime and DuckDB storage are available.",
                title="System Status",
                border_style="green",
            )
        )
    else:
        console.print(
            Panel(
                "[bold red][X] Core environment requires attention.[/bold red] Please check missing prerequisites above.",
                title="System Status",
                border_style="red",
            )
        )
