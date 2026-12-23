"""The `clusterproof` command line."""

import errno
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from itertools import chain
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError
from rich.console import Console

from clusterproof import __version__
from clusterproof.checks import access, admission, camp, delivery, detection, network
from clusterproof.model import Report, Target, Verdict
from clusterproof.render import clean, render

app = typer.Typer(
    help="Prove that your Kubernetes security controls actually work.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"clusterproof {__version__}")
        raise typer.Exit()


class _Output(Console):
    def on_broken_pipe(self) -> None:
        # rich would end the whole program here, before the JSON report is saved.
        raise BrokenPipeError(errno.EPIPE, "nobody reads the output any more")


def _mute() -> None:
    """Send the rest of the output nowhere. Python flushes once more on exit and would complain."""
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _print(report: Report) -> None:
    """Print the report card; go on quietly when nobody reads it any more, as with `| head`."""
    try:
        render(report, _Output())
        sys.stdout.flush()
    except OSError as error:
        if error.errno not in (errno.EPIPE, errno.EINVAL):  # Windows says EINVAL for a closed pipe
            raise
        _mute()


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
def check(
    namespace: Annotated[
        list[str] | None,
        typer.Option("--namespace", "-n", help="Test only this namespace. Repeat for several."),
    ] = None,
    context: Annotated[
        str | None, typer.Option(help="kubeconfig context to test. Default: the current one.")
    ] = None,
    kubeconfig: Annotated[
        Path | None, typer.Option(exists=True, dir_okay=False, help="kubeconfig file to use.")
    ] = None,
    image: Annotated[
        str, typer.Option(help="Image named in the test pods, for clusters that restrict images.")
    ] = admission.IMAGE,
    canaries: Annotated[
        bool,
        typer.Option(
            "--canaries",
            help="Also test Falco, its alerts, and network policies. Runs a few tiny pods per node "
            "in temporary namespaces and raises real alerts, tagged 'clusterproof'.",
        ),
    ] = False,
    canary_image: Annotated[
        str, typer.Option(help="Image for those pods; it needs sh, nc, find and cat.")
    ] = camp.IMAGE,
    canary_namespace: Annotated[
        str | None,
        typer.Option(help="Run those pods in this existing namespace, not in a temporary one."),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Also save the full report as JSON.")
    ] = None,
    exit_code: Annotated[
        int, typer.Option(help="Exit with this code if any check failed, for use in CI.")
    ] = 0,
) -> None:
    """Test a cluster's security controls.

    Safe by default: test pods are dry runs, so nothing is created. Only --canaries runs real pods.
    """
    # Loaded only here: the Kubernetes client takes seconds to import, and other commands need none.
    from clusterproof.cluster import Cluster, ClusterError

    started = datetime.now(UTC)
    try:
        cluster = Cluster.connect(kubeconfig, context)
        note = "Falco will raise real alerts." if canaries else "Nothing will be created."
        typer.echo(f"Testing cluster '{cluster.context}'. {note}\n", err=True)
        target = Target(
            cluster=cluster.context,
            kubernetes_version=cluster.version(),
            nodes=cluster.node_count(),
        )
        chosen = namespace or [n for n in cluster.namespaces() if not n.startswith("kube-")]
        with ThreadPoolExecutor(max_workers=8) as pool:
            admitted = pool.map(lambda n: admission.check(cluster, n, image), chosen)
            sure = access.controls(cluster)
            may = pool.map(
                lambda n: access.check(cluster, n, access.others_for(n, chosen), sure), chosen
            )
            results = [*chain(*admitted), access.check_strangers(cluster, chosen, sure)]
            results += chain(*may)
        if canaries:  # a check that breaks here must not lose what the others found
            with ThreadPoolExecutor(max_workers=1) as pool:
                traffic = pool.submit(network.check, cluster, canary_image, canary_namespace)
                try:
                    before = delivery.start(cluster)
                    detected = detection.check(cluster, canary_image, canary_namespace)
                    results += [*detected, *delivery.check(cluster, before, detected)]
                except ClusterError as error:
                    results.append(detection.without_nodes(Verdict.INCONCLUSIVE, f"{error}."))
            try:
                results += traffic.result()
            except ClusterError as error:
                results += network.without_nodes(Verdict.INCONCLUSIVE, f"{error}.")
    except ClusterError as error:
        typer.echo(f"Could not test the cluster: {clean(str(error))}.", err=True)
        raise typer.Exit(code=2) from None

    report = Report(
        tool_version=__version__,
        started_at=started,
        finished_at=datetime.now(UTC),
        target=target,
        results=results,
    )
    _print(report)
    if not canaries:
        note = "Falco and network policies were not tested; add --canaries to try harmless pods."
        typer.echo(note, err=True)
    if output:
        output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    if exit_code and report.count(Verdict.FAILED):
        raise typer.Exit(code=exit_code)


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
    _print(report)
