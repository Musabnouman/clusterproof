"""The `clusterproof` command line."""

import errno
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from difflib import get_close_matches
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, NoReturn

import typer
from pydantic import ValidationError
from rich.console import Console

from clusterproof import __version__, notify
from clusterproof.checks import access, admission, camp, delivery, detection, network
from clusterproof.compare import worse
from clusterproof.model import Report, Target, Verdict
from clusterproof.render import clean, render

if TYPE_CHECKING:  # loading the Kubernetes client takes a moment, so only `check` does it
    from clusterproof.cluster import Cluster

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


def _load(path: Path) -> Report:
    """Read a saved report. Raises ValueError with an explanation."""
    try:
        return Report.model_validate_json(path.read_bytes())
    except OSError as error:
        raise ValueError(f"{path} cannot be read ({error.strerror}).") from None
    except ValidationError as error:
        raise ValueError(f"{path} is not a valid ClusterProof report:\n{error}") from None


def _stop(why: str, webhook: str | None = None) -> NoReturn:
    """End because the checks could not run. That is worth a warning too: silence would look like
    good news."""
    typer.echo(why, err=True)
    if webhook:
        _warn(webhook, "ClusterProof could not run its checks. The log of this run says why.")
    raise typer.Exit(code=2)


def _warn(webhook: str, message: str) -> bool:
    """Send a warning. Returns False if it got lost, and says so."""
    try:
        notify.send(webhook, message)
    except notify.NotSent as error:
        typer.echo(f"The warning could not be sent: {error}.", err=True)
        return False
    return True


def _print(report: Report, baseline: Report | None = None) -> None:
    """Print the report card; go on quietly when nobody reads it any more, as with `| head`."""
    try:
        render(report, _Output(), baseline)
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
    baseline: Annotated[
        Path | None,
        typer.Option(help="An earlier report. Also say what got worse since."),
    ] = None,
    webhook: Annotated[
        str | None,
        typer.Option(
            envvar="CLUSTERPROOF_WEBHOOK",
            show_envvar=True,
            help="Chat webhook (Slack and similar) for a warning if a check failed, or with "
            "--baseline, if anything got worse. The address is a secret: better set the variable.",
        ),
    ] = None,
    exit_code: Annotated[
        int,
        typer.Option(
            help="Exit with this code if a check failed, or with --baseline, if anything got worse."
        ),
    ] = 0,
) -> None:
    """Test a cluster's security controls.

    Safe by default: test pods are dry runs, so nothing is created. Only --canaries runs real pods.
    """
    # Loaded only here: the Kubernetes client takes seconds to import, and other commands need none.
    from clusterproof.cluster import Cluster, ClusterError

    try:
        earlier = _load(baseline) if baseline else None
    except ValueError as error:
        _stop(str(error), webhook)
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
        chosen = _choose(cluster, namespace)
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
        _stop(f"Could not test the cluster: {clean(str(error)).rstrip('.')}.", webhook)

    report = Report(
        tool_version=__version__,
        started_at=started,
        finished_at=datetime.now(UTC),
        target=target,
        results=results,
    )
    _print(report, earlier)
    if not canaries:
        note = "Falco and network policies were not tested; add --canaries to try harmless pods."
        typer.echo(note, err=True)
    if output:
        output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    failed = [result for result in report.results if result.verdict is Verdict.FAILED]
    bad = worse(report, earlier) if earlier else failed
    if webhook and bad and not _warn(webhook, notify.text(report, bad, compared=bool(earlier))):
        raise typer.Exit(code=2)  # a warning that got lost must not go unnoticed
    if exit_code and bad:
        raise typer.Exit(code=exit_code)


def _choose(cluster: "Cluster", wanted: list[str] | None) -> list[str]:
    """The namespaces to test. A misspelled name must stop the run: nobody has any rights in a place
    that does not exist, so the access checks would call it safe."""
    from clusterproof.cluster import ClusterError

    try:
        there, leaving = cluster.namespaces()
    except ClusterError:
        if not wanted:
            raise
        there, leaving = [name for name in wanted if cluster.exists(name)], []
    if not wanted:
        return [name for name in there if not name.startswith("kube-")]
    for name in wanted:
        if name in leaving:
            raise ClusterError(f"the namespace '{name}' is being deleted")
        if name not in there:
            close = get_close_matches(name, there, 1)
            hint = f" (did you mean '{close[0]}'?)" if close else ""
            raise ClusterError(f"there is no namespace '{name}'{hint}")
    return list(dict.fromkeys(wanted))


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
        _print(_load(report_file))
    except ValueError as error:
        _stop(str(error))
