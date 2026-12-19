"""The `clusterproof` command line."""

import json
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console

from clusterproof import __version__
from clusterproof.model import Report
from clusterproof.render import render

app = typer.Typer(
    help="Prove that your Kubernetes security controls actually work.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"clusterproof {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_print_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    """Prove that your Kubernetes security controls actually work."""


@app.command()
def schema() -> None:
    """Print the JSON Schema of the report format, for tools that read ClusterProof's results."""
    typer.echo(json.dumps(Report.model_json_schema(), indent=2))


@app.command()
def show(
    report_file: Annotated[
        Path,
        typer.Argument(exists=True, dir_okay=False, help="A report saved by ClusterProof (JSON)."),
    ],
) -> None:
    """Print a saved report as a report card."""
    try:
        report = Report.model_validate_json(report_file.read_bytes())
    except ValidationError as error:
        typer.echo(f"{report_file} is not a valid ClusterProof report:\n{error}", err=True)
        raise typer.Exit(code=2) from None
    render(report, Console())
