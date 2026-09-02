"""Main entry point for ULPF command-line interface."""

import typer
from ulpf import __description__, __framework_name__, __version__
from ulpf.cli.commands.benchmark import benchmark_command
from ulpf.cli.commands.detect import detect_command
from ulpf.cli.commands.doctor import doctor_command
from ulpf.cli.commands.evaluate import evaluate_command
from ulpf.cli.commands.export import export_command
from ulpf.cli.commands.lineage import lineage_command
from ulpf.cli.commands.onboard import onboard_command
from ulpf.cli.commands.parse import parse_command
from ulpf.cli.commands.process import process_command
from ulpf.cli.commands.serve import serve_command
from ulpf.cli.commands.sources import sources_command
from ulpf.cli.commands.version import version_command

app = typer.Typer(
    name="ulpf",
    help=f"{__framework_name__} - {__description__}",
    no_args_is_help=True,
    add_completion=False,
)

# Register subcommands
app.command(name="version", help="Display ULPF framework version information.")(version_command)
app.command(name="doctor", help="Inspect runtime environment, database, and local dependencies.")(doctor_command)
app.command(name="detect", help="Detect log format, syntax, confidence, and recommended parser for a log sample.")(detect_command)
app.command(name="parse", help="Parse log samples into structured fields and normalized OCSF schema objects.")(parse_command)
app.command(name="process", help="Process log files or streams through the full 8-stage pipeline into DuckDB storage.")(process_command)
app.command(name="evaluate", help="Evaluate normalization accuracy, field extraction, and OCSF classification against ground truth.")(evaluate_command)
app.command(name="sources", help="List supported log sources, public mappings, and onboarded sources.")(sources_command)
app.command(name="onboard", help="Onboard unknown/new log sources via format detection, Drain3, and candidate mapping review.")(onboard_command)
app.command(name="lineage", help="Inspect complete transformation chain, timings, and SHA-256 integrity for an event.")(lineage_command)
app.command(name="export", help="Export normalized OCSF events through output adapters (ndjson, json, duckdb, http, webhook).")(export_command)
app.command(name="serve", help="Start HTTP Ingestion server to receive Fluent Bit and network log streams.")(serve_command)
app.command(name="benchmark", help="Run empirical performance and accuracy benchmark on LogHub evaluation datasets.")(benchmark_command)


import sys

def main() -> None:
    """CLI execution entrypoint."""
    # Pre-process sys.argv to seamlessly support `--pdf` and `--pdf <path>`
    new_argv = []
    i = 0
    while i < len(sys.argv):
        arg = sys.argv[i]
        if arg == "--pdf":
            new_argv.append("--pdf")
            if i + 1 < len(sys.argv) and not sys.argv[i + 1].startswith("-"):
                # Following argument is the custom destination PDF file path
                new_argv.extend(["--pdf-path", sys.argv[i + 1]])
                i += 2
                continue
        else:
            new_argv.append(arg)
        i += 1
    sys.argv = new_argv
    app()


if __name__ == "__main__":
    main()
