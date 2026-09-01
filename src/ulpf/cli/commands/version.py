"""CLI version command."""

import json
import sys
import typer
from rich.console import Console

from ulpf import __description__, __framework_name__, __version__

console = Console()


def version_command(
    json_output: bool = typer.Option(
        False, "--json", "-j", help="Output version info in JSON format"
    ),
) -> None:
    """Display ULPF framework version and runtime information."""
    if json_output:
        data = {
            "name": __framework_name__,
            "version": __version__,
            "description": __description__,
            "python_version": sys.version.split()[0],
        }
        typer.echo(json.dumps(data, indent=2))
        return

    console.print(f"[bold cyan]{__framework_name__}[/bold cyan] version [bold green]{__version__}[/bold green]")
    console.print(f"[dim]{__description__}[/dim]")
    console.print(f"Python [dim]{sys.version.split()[0]}[/dim]")
