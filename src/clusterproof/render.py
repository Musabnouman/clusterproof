"""The report card: a Report printed for people."""

from datetime import UTC

from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table

from clusterproof.compare import worse
from clusterproof.model import CheckResult, Control, Report, Verdict

# A word for every verdict as well as a colour, so the card still reads without colour.
STYLE = {
    Verdict.PROVEN: "green",
    Verdict.FAILED: "red",
    Verdict.INCONCLUSIVE: "yellow",
    Verdict.SKIPPED: "dim",
}
ATTENTION = (
    Verdict.FAILED,
    Verdict.INCONCLUSIVE,
    Verdict.PROVEN,
    Verdict.SKIPPED,
)  # printing order
LABEL_WIDTH = max(len(verdict.value) for verdict in Verdict)  # same column width in every section
NAMES_SHOWN = 10  # of a group of alike results; the JSON report lists every one


def clean(text: str) -> str:
    """Text from a cluster or a report file without control characters.

    Hidden terminal codes, line breaks or right-to-left marks in, say, a policy's message could
    otherwise erase or fake lines of the report.
    """
    return "".join(char if char.isprintable() else " " for char in text)


def _plain(text: str) -> str:
    """Clean text that rich prints as it is, instead of reading containers[0] as markup."""
    return escape(clean(text))


def _alike(result: CheckResult) -> tuple:
    """Everything a reader sees of a result, apart from its title and where it happened."""
    control, fix = result.positive_control, result.fix
    return (
        result.verdict,
        result.reason,
        result.decided_by,
        (control.passed, control.description) if control else None,
        fix.summary if fix else None,
    )


def _time(ms: float) -> str:
    return f"{ms:.0f} ms" if ms < 1000 else f"{ms / 1000:.1f} s"


def _where(scopes: list[str]) -> str:
    """'namespace/shop', or '3 namespaces: pay, shop, web' for results that are otherwise alike."""
    if len(scopes) < 2:
        return "".join(scopes)
    kinds, slashes, names = zip(*(scope.partition("/") for scope in scopes), strict=True)
    if len(set(kinds)) > 1 or not all(slashes):
        return ", ".join(scopes)
    more = f" and {len(names) - NAMES_SHOWN} more" if len(names) > NAMES_SHOWN else ""
    return f"{len(names)} {kinds[0]}s: {', '.join(names[:NAMES_SHOWN])}{more}"


def _blocks(results: list[CheckResult]) -> list[list[CheckResult]]:
    """Results that say the same go into one block: about several places, and about several checks
    if those agree in all of these places."""
    by_check: dict[tuple, list[CheckResult]] = {}
    for result in results:
        by_check.setdefault((result.title, _alike(result)), []).append(result)
    blocks: dict[tuple, list[CheckResult]] = {}
    for (_, alike), group in by_check.items():
        scopes = tuple(result.scope for result in group)
        blocks.setdefault((alike, scopes), []).extend(group)
    return sorted(blocks.values(), key=lambda block: ATTENTION.index(block[0].verdict))


def _details(results: list[CheckResult]) -> str:
    """Titles first, then one line per known fact. Text from a cluster is escaped."""
    result = results[0]  # they are all alike
    titles = dict.fromkeys(_plain(r.title) for r in results)
    where = _where(list(dict.fromkeys(r.scope for r in results if r.scope)))
    scope = f"[dim]({_plain(where)})[/dim]" if where else ""
    # After a single title the place fits on the same line; below several it belongs to all of them.
    lines = [*titles, scope] if len(titles) > 1 else [f"{next(iter(titles))} {scope}".rstrip()]
    lines = [line for line in lines if line] + [_plain(result.reason)]
    if result.decided_by:
        lines.append(f"decided by: {_plain(result.decided_by)}")
    if result.positive_control:
        outcome = "passed" if result.positive_control.passed else "[yellow]failed[/yellow]"
        lines.append(
            f"[dim]control test {outcome}: {_plain(result.positive_control.description)}[/dim]"
        )
    if times := sorted(r.latency_ms for r in results if r.latency_ms is not None):
        span = [_time(times[0]), _time(times[-1])]
        lines.append(f"reaction time: {' to '.join(dict.fromkeys(span))}")
    if result.fix:
        lines.append(f"[bold]fix:[/bold] {_plain(result.fix.summary)}")
    return "\n".join(lines)


def render(report: Report, console: Console, baseline: Report | None = None) -> None:
    """Print the results grouped by kind of control, then a one-line summary, and what got worse
    since the baseline if there is one.

    Every piece of text that comes from a cluster or a file goes through _plain first.
    """
    target = report.target
    header = f"[bold]ClusterProof {_plain(report.tool_version)}[/bold]"
    header += f" | cluster {_plain(target.cluster)}"
    if target.kubernetes_version:
        header += f" | Kubernetes {_plain(target.kubernetes_version)}"
    console.print(header, highlight=False)

    for control in Control:
        results = [result for result in report.results if result.control == control]
        if not results:
            continue
        console.print(f"\n[bold]{control.value.upper()}[/bold]")
        # Two columns: the verdict, then the details, which wrap inside their own column.
        table = Table.grid(padding=(0, 2))
        table.add_column(no_wrap=True, min_width=LABEL_WIDTH)
        table.add_column()
        for block in _blocks(results):
            verdict = block[0].verdict
            table.add_row(f"[{STYLE[verdict]}]{verdict.value.upper()}[/]", _details(block))
        console.print(Padding(table, (0, 0, 0, 2)))

    tested = len(report.results) - report.count(Verdict.SKIPPED)
    console.print(
        f"\n[bold]{report.count(Verdict.PROVEN)} of {tested} proven[/bold]"
        f" | {report.count(Verdict.FAILED)} failed"
        f" | {report.count(Verdict.INCONCLUSIVE)} inconclusive"
        f" | {report.count(Verdict.SKIPPED)} skipped",
        highlight=False,
    )
    if any(result.fix and result.fix.snippet for result in report.results):
        console.print(
            "[dim]Exact commands for every fix are in the JSON report: --output report.json[/dim]"
        )
    if baseline:
        _render_worse(worse(report, baseline), baseline, console)


def _render_worse(news: list[CheckResult], baseline: Report, console: Console) -> None:
    when = f"{baseline.started_at.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
    if not news:
        console.print(f"[green]Nothing is worse than in the report of {when}.[/green]")
        return
    console.print(f"[bold red]{len(news)} worse than in the report of {when}:[/bold red]")
    for result in news:
        where = f" ({_plain(result.scope)})" if result.scope else ""
        console.print(f"  {result.verdict.value.upper()}  {_plain(result.title)}{where}")
