"""CLI command to list supported log sources, public mappings, and evaluation datasets."""

from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ulpf.benchmark.runner import BenchmarkRunner
from ulpf.mapping.registry import MappingRegistry
from ulpf.storage.duckdb.adapter import DuckDBStorage

console = Console()

BUILTIN_SOURCES = [
    {"source": "windows", "name": "Windows Event Log / Sysmon", "category": "OS / Security", "format": "JSON / XML", "ocsf_class": "Authentication (3002) / Process (1007)"},
    {"source": "linux", "name": "Linux Syslog / Auth", "category": "Operating System", "format": "Syslog (RFC 3164/5424)", "ocsf_class": "Authentication (3002) / System"},
    {"source": "openssh", "name": "OpenSSH Daemon", "category": "Authentication", "format": "Syslog", "ocsf_class": "Authentication (3002)"},
    {"source": "apache", "name": "Apache HTTP Server", "category": "Web Server", "format": "Combined / Access Log", "ocsf_class": "HTTP Activity (4002)"},
    {"source": "hdfs", "name": "Hadoop Distributed FS", "category": "Distributed Systems", "format": "Unstructured Log", "ocsf_class": "File Activity (1001)"},
    {"source": "bgl", "name": "Blue Gene/L Supercomputer", "category": "Supercomputer / RAS", "format": "Unstructured Log", "ocsf_class": "System Activity"},
    {"source": "zeek", "name": "Zeek Network Security Monitor", "category": "Network Security", "format": "TSV / JSON (conn/dns)", "ocsf_class": "Network Activity (4001)"},
    {"source": "suricata", "name": "Suricata IDS / EVE", "category": "Network IDS", "format": "EVE JSON", "ocsf_class": "Security Finding (2001)"},
    {"source": "cloudtrail", "name": "AWS CloudTrail", "category": "Cloud Audit", "format": "JSON", "ocsf_class": "API Activity (6003)"},
    {"source": "cef", "name": "ArcSight CEF Standard", "category": "SIEM Common Event", "format": "CEF Pipe-Delimited", "ocsf_class": "Mapped by Device Event Class ID"},
    {"source": "leef", "name": "IBM QRadar LEEF Standard", "category": "SIEM Common Event", "format": "LEEF Tab/Pipe-Delimited", "ocsf_class": "Mapped by Event ID"},
]


import json

def sources_command(
    custom_only: bool = typer.Option(
        False,
        "--custom-only",
        "-c",
        help="List only user-onboarded / custom sources from Mapping Registry.",
    ),
    db_path: str = typer.Option(
        ":memory:",
        "--db-path",
        "-d",
        help="DuckDB database path to inspect onboarded sources.",
    ),
    as_json: bool = typer.Option(
        False,
        "--json",
        "-j",
        help="Output sources catalog as JSON.",
    ),
) -> None:
    """List all supported log sources, public mappings, and benchmark datasets."""
    # Query Onboarded Custom Sources from Registry
    custom_sources: dict[str, int] = {}
    try:
        storage = DuckDBStorage(db_path)
        registry = MappingRegistry(storage=storage)
        approved_mappings = registry.search(active_only=True)
        for m in approved_mappings:
            src = m.source
            if src != "*":
                custom_sources[src] = custom_sources.get(src, 0) + 1
    except Exception:
        pass

    if as_json:
        out = {
            "builtin_sources": [] if custom_only else BUILTIN_SOURCES,
            "custom_sources": [{"source": k, "active_field_mappings": v} for k, v in sorted(custom_sources.items())],
        }
        print(json.dumps(out, indent=2))
        return

    console.print(
        Panel.fit(
            "[bold cyan]ULPF Log Sources & Mappings Catalog[/bold cyan]\n"
            "[dim]Native Parsers • Public Mappings • LogHub Datasets • Onboarded Sources[/dim]",
            border_style="cyan",
        )
    )

    if not custom_only:
        # 1. Built-in & Public Mapping Sources Table
        builtin_table = Table(
            title="Supported Built-in Sources & Public Mappings",
            show_header=True,
            header_style="bold magenta",
        )
        builtin_table.add_column("Source ID", style="bold green")
        builtin_table.add_column("Source Name", style="white")
        builtin_table.add_column("Category", style="cyan")
        builtin_table.add_column("Native Format", style="yellow")
        builtin_table.add_column("Target OCSF Class", style="blue")

        for s in BUILTIN_SOURCES:
            builtin_table.add_row(
                s["source"],
                s["name"],
                s["category"],
                s["format"],
                s["ocsf_class"],
            )

        console.print(builtin_table)
        console.print()

    # 2. Display Onboarded Custom Sources from Registry
    if custom_sources:
        custom_table = Table(
            title="Configured & Onboarded Sources in Registry",
            show_header=True,
            header_style="bold green",
        )
        custom_table.add_column("Source ID", style="bold yellow")
        custom_table.add_column("Active Field Mappings", justify="right", style="cyan")

        for src_name, count in sorted(custom_sources.items()):
            custom_table.add_row(src_name, str(count))

        console.print(custom_table)
    elif custom_only:
        console.print("[yellow]No custom sources currently onboarded in database.[/yellow]")

    console.print("[dim]Use 'ulpf onboard --source <name> --sample <file>' to onboard new log sources.[/dim]")
