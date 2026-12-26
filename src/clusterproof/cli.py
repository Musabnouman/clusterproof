"""The `clusterproof` command line."""

import errno
import io
import json
import os
import signal
import sys
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import contextmanager, suppress
from datetime import UTC, datetime
from difflib import get_close_matches
from itertools import chain
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, NoReturn, TextIO

import typer
from pydantic import ValidationError
from rich.console import Console

from clusterproof import __version__, notify
from clusterproof.answers import ClusterError, Stopped, full_stop
from clusterproof.checks import access, admission, camp, delivery, detection, network
from clusterproof.compare import worse
from clusterproof.model import CheckResult, Report, Target, Verdict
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


def _mute(stream: TextIO) -> None:
    """Send the rest of the output nowhere. Python flushes once more on exit and would complain."""
    os.dup2(os.open(os.devnull, os.O_WRONLY), stream.fileno())


def _say(text: str) -> None:
    """A note beside the report. If nobody reads it any more, go on: the report matters more."""
    try:
        typer.echo(text, err=True)
    except OSError:
        _mute(sys.stderr)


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
    _say(why)
    if webhook:
        _warn(webhook, "ClusterProof could not run its checks. The log of this run says why.")
    raise typer.Exit(code=2)


def _warn(webhook: str, message: str) -> bool:
    """Send a warning. Returns False if it got lost, and says so."""
    try:
        notify.send(webhook, message)
    except notify.NotSent as error:
        _say(f"The warning could not be sent: {error}.")
        return False
    return True


def _print(report: Report, baseline: Report | None = None) -> str | None:
    """Print the report card. Returns what went wrong, or None. It is not wrong if nobody reads it
    any more, as with `| head`."""
    try:
        render(report, _Output(), baseline)
        sys.stdout.flush()
    except OSError as error:
        _mute(sys.stdout)
        if error.errno not in (errno.EPIPE, errno.EINVAL):  # Windows says EINVAL for a closed pipe
            return f"The report card could not be printed ({error.strerror})."
    return None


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
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if stream is None:  # some programs start others with their outputs closed
            setattr(sys, name, open(os.devnull, "w", encoding="utf-8"))
        # Windows writes files and pipes in an old encoding. A policy's message in, say, Chinese
        # must not end the run there: what cannot be written becomes a question mark.
        elif isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="replace")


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
    label: Annotated[
        list[str] | None,
        typer.Option(
            metavar="KEY=VALUE",
            help="Label for the test pods and their namespaces, for clusters that demand one. "
            "Repeat for several.",
        ),
    ] = None,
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
        Path | None,
        typer.Option(
            "--output", "-o", dir_okay=False, help="Also save the full report in this JSON file."
        ),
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
    from clusterproof.cluster import Cluster

    try:
        labels = _labels(label or [])
        _look_at(output)
        earlier = _load(baseline) if baseline else None
    except ValueError as error:
        _stop(str(error), webhook)
    started = datetime.now(UTC)
    try:
        cluster = Cluster.connect(kubeconfig, context)
        with _tidy_stop(cluster, webhook):
            note = "Falco will raise real alerts." if canaries else "Nothing will be created."
            _say(f"Testing cluster '{cluster.context}'. {note}\n")
            target = Target(
                cluster=cluster.context,
                kubernetes_version=cluster.version(),
                nodes=cluster.node_count(),
            )
            results = _ask(cluster, _choose(cluster, namespace), image, labels)
            if canaries:
                results += _try(cluster, canary_image, canary_namespace, labels)
    except ClusterError as error:
        _stop(f"Could not test the cluster: {full_stop(clean(str(error)))}", webhook)

    report = Report(
        tool_version=__version__,
        started_at=started,
        finished_at=datetime.now(UTC),
        target=target,
        results=results,
    )
    unsaved = _save(report, output) if output else None
    unprinted = _print(report, earlier)
    if unprinted:
        _say(unprinted)
    if not canaries:
        _say("Falco and network policies were not tested; add --canaries to try harmless pods.")
    if output:
        _say(unsaved or f"The full report is in {output}.")
    _name_leftovers(cluster)
    failed = [result for result in report.results if result.verdict is Verdict.FAILED]
    bad = worse(report, earlier) if earlier else failed
    warned = True
    if webhook and bad:
        warned = _warn(webhook, notify.text(report, bad, compared=bool(earlier)))
    if unsaved or unprinted or not warned:  # what got lost must not go unnoticed
        raise typer.Exit(code=2)
    if exit_code and bad:
        raise typer.Exit(code=exit_code)


def _labels(words: list[str]) -> dict[str, str]:
    """['team=web', 'tier=test'] -> {'team': 'web', 'tier': 'test'}"""
    pairs = [word.partition("=") for word in words]
    for key, sign, value in pairs:
        if not key or not sign:
            raise ValueError(f"--label needs KEY=VALUE, such as team=web, not '{key}{value}'.")
    return {key: value for key, _, value in pairs}


def _look_at(output: Path | None) -> None:
    """Find out before the checks, not after them, that the report cannot be saved."""
    if not output:
        return
    if output.name in ("json", "yaml", "wide"):  # what kubectl users type after -o
        raise ValueError("--output needs the name of a file, such as report.json.")
    if not output.absolute().parent.is_dir():
        raise ValueError(f"The report cannot be saved: there is no folder {output.parent}.")


def _save(report: Report, output: Path) -> str | None:
    """Returns what went wrong, or None."""
    try:
        output.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    except OSError as error:
        return f"The report could not be saved in {output} ({error.strerror})."
    return None


@contextmanager
def _tidy_stop(cluster: "Cluster", webhook: str | None) -> Iterator[None]:
    """For Ctrl+C, a closed terminal, or a CI system that ends the job.

    The signal itself only raises a flag. From then on the connection refuses every question, so the
    checks end, and clean up as they always do. Nothing stays behind in the cluster, no matter how
    often somebody presses Ctrl+C.
    """
    received: list[int] = []

    def stop(number: int, _) -> None:
        # This may interrupt any line of the program, also one in here. So it must not need a lock,
        # and it writes directly: Python's own streams refuse to be used while they are in use.
        first = not received
        received.append(number)
        cluster.stop()
        if first and sys.stderr:  # there is none after 2>&-
            note = f"Stopping. Whatever was created is removed first.{os.linesep}"
            with suppress(OSError):
                os.write(sys.stderr.fileno(), note.encode())

    every = ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK")  # not every system knows all of them
    numbers = [getattr(signal, name) for name in every if hasattr(signal, name)]
    # A signal that is ignored, as after `nohup`, stays ignored.
    before = {n: signal.signal(n, stop) for n in numbers if signal.getsignal(n) != signal.SIG_IGN}
    try:
        with _closed_window(stop):
            yield
    except Stopped:
        pass
    finally:
        # After a stop, the program ends within moments. One more Ctrl+C could only cut off its last
        # words and its exit code, so from here on it is ignored.
        for number, handler in before.items():
            signal.signal(number, signal.SIG_IGN if received else handler)
    if received:
        _say("Stopped before the end, so there is no report.")
        _name_leftovers(cluster)
        if webhook and received[0] != signal.SIGINT:  # nobody pressed Ctrl+C, so nobody knows yet
            _warn(webhook, "ClusterProof was stopped before it could finish its checks.")
        raise typer.Exit(code=128 + received[0])


@contextmanager
def _closed_window(stop: Callable[[int, None], None]) -> Iterator[None]:
    """Windows has no signal for a closed window. It ends the program at once, unless a function of
    this kind is still running: then it waits for about five seconds, which is enough to clean up.
    """
    if sys.platform != "win32":
        yield
        return
    import ctypes

    closed = []

    @ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)
    def handler(event: int) -> int:
        if event < 2:  # Ctrl+C and Ctrl+Break do arrive as signals
            return 0
        closed.append(event)
        stop(signal.SIGBREAK, None)
        time.sleep(60)  # the program ends long before
        return 1

    register = ctypes.windll.kernel32.SetConsoleCtrlHandler
    register(handler, 1)
    try:
        yield
    finally:
        if not closed:  # otherwise this would wait for the handler, which waits for the end
            register(handler, 0)


@contextmanager
def _workers(cluster: "Cluster", number: int) -> Iterator[ThreadPoolExecutor]:
    """Threads that stop asking when the main one is stopped."""
    with ThreadPoolExecutor(max_workers=number) as pool:
        try:
            yield pool
        except BaseException:
            cluster.stop()
            raise


def _result[T](job: Future[T]) -> T:
    """What the thread found. Waits in small steps: in between, Windows can notice Ctrl+C."""
    while not wait([job], timeout=0.5).done:
        pass
    return job.result()


def _ask(
    cluster: "Cluster", chosen: list[str], image: str, labels: dict[str, str]
) -> list[CheckResult]:
    """The checks that only ask questions."""
    sure = access.controls(cluster)
    with _workers(cluster, 8) as pool:
        refused = [pool.submit(admission.check, cluster, name, image, labels) for name in chosen]
        may = [
            pool.submit(access.check, cluster, name, access.others_for(name, chosen), sure)
            for name in chosen
        ]
        strangers = access.check_strangers(cluster, chosen, sure, each=pool.map)
        return [*chain(*map(_result, refused)), strangers, *chain(*map(_result, may))]


def _try(
    cluster: "Cluster", image: str, namespace: str | None, labels: dict[str, str]
) -> list[CheckResult]:
    """The checks that run real pods. One that breaks down must not lose what the others found."""
    with _workers(cluster, 1) as pool:
        traffic = pool.submit(network.check, cluster, image, namespace, labels)
        results = []
        try:
            before = delivery.start(cluster)
            results += detection.check(cluster, image, namespace, labels)
        except ClusterError as error:
            results.append(detection.without_nodes(Verdict.INCONCLUSIVE, error.sentence()))
        else:
            try:
                results += delivery.check(cluster, before, results)
            except ClusterError as error:
                results.append(delivery.unknown(error.sentence()))
        try:
            return results + _result(traffic)
        except ClusterError as error:
            return results + network.without_nodes(Verdict.INCONCLUSIVE, error.sentence())


def _name_leftovers(cluster: "Cluster") -> None:
    if cluster.left_behind:
        _say("Could not remove everything from the cluster. Please do it yourself:")
        for what in sorted(cluster.left_behind):
            _say(f"  kubectl delete {what}")


def _choose(cluster: "Cluster", wanted: list[str] | None) -> list[str]:
    """The namespaces to test. A misspelled name must stop the run: nobody has any rights in a place
    that does not exist, so the access checks would call it safe."""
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
        report = _load(report_file)
    except ValueError as error:
        _stop(str(error))
    if unprinted := _print(report):
        _stop(unprinted)
