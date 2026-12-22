"""The report card: a Report printed for people."""

from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table

from clusterproof.model import CheckResult, Control, Report, Verdict

# A word for every verdict as well as a colour, so the card still reads without colour.
STYLE = {
    Verdict.PROVEN: "green",
    Verdict.FAILED: "red",
    Verdict.INCONCLUSIVE: "yellow",
    Verdict.SKIPPED: "dim",
}
LABEL_WIDTH = max(len(verdict.value) for verdict in Verdict)  # same column width in every section
NAMES_SHOWN = 10  # of a group of alike results; the JSON report lists every one


def _alike(result: CheckResult) -> tuple:
    """Everything a reader sees of a result, apart from where it happened."""
    control, fix = result.positive_control, result.fix
    return (
        result.title,
        result.verdict,
        result.reason,
        result.decided_by,
        (control.passed, control.description) if control else None,
        result.latency_ms,
        fix.summary if fix else None,
    )


def _where(scopes: list[str]) -> str:
    """'namespace/shop', or '3 namespaces: pay, shop, web' for results that are otherwise alike."""
    if len(scopes) < 2:
        return "".join(scopes)
    kinds, names = zip(*(scope.split("/", 1) for scope in scopes), strict=True)
    if len(set(kinds)) > 1:
        return ", ".join(scopes)
    more = f" and {len(names) - NAMES_SHOWN} more" if len(names) > NAMES_SHOWN else ""
    return f"{len(names)} {kinds[0]}s: {', '.join(names[:NAMES_SHOWN])}{more}"


def _details(results: list[CheckResult]) -> str:
    """Title first, then one line per known fact. Text from a cluster is escaped."""
    result = results[0]  # they are all alike
    where = _where([r.scope for r in results if r.scope])
    scope = f" [dim]({escape(where)})[/dim]" if where else ""
    lines = [f"{escape(result.title)}{scope}", escape(result.reason)]
    if result.decided_by:
        lines.append(f"decided by: {escape(result.decided_by)}")
    if result.positive_control:
        outcome = "passed" if result.positive_control.passed else "[yellow]failed[/yellow]"
        lines.append(
            f"[dim]control test {outcome}: {escape(result.positive_control.description)}[/dim]"
        )
    if result.latency_ms is not None:
        lines.append(f"reaction time: {result.latency_ms:.0f} ms")
    if result.fix:
        lines.append(f"[bold]fix:[/bold] {escape(result.fix.summary)}")
    return "\n".join(lines)


def render(report: Report, console: Console) -> None:
    """Print the results grouped by kind of control, then a one-line summary.

    Text from a cluster (names, API messages) is escaped: Kubernetes messages contain
    brackets such as containers[0], which the terminal library would read as markup.
    """
    target = report.target
    header = f"[bold]ClusterProof {escape(report.tool_version)}[/bold]"
    header += f" | cluster {escape(target.cluster)}"
    if target.kubernetes_version:
        header += f" | Kubernetes {escape(target.kubernetes_version)}"
    console.print(header)

    for control in Control:
        results = [result for result in report.results if result.control == control]
        if not results:
            continue
        console.print(f"\n[bold]{control.value.upper()}[/bold]")
        # Two columns: the verdict, then the details, which wrap inside their own column.
        table = Table.grid(padding=(0, 2))
        table.add_column(no_wrap=True, min_width=LABEL_WIDTH)
        table.add_column()
        groups: dict[tuple, list[CheckResult]] = {}
        for result in results:
            groups.setdefault(_alike(result), []).append(result)
        for group in groups.values():
            verdict = group[0].verdict
            table.add_row(f"[{STYLE[verdict]}]{verdict.value.upper()}[/]", _details(group))
        console.print(Padding(table, (0, 0, 0, 2)))

    tested = len(report.results) - report.count(Verdict.SKIPPED)
    console.print(
        f"\n[bold]{report.count(Verdict.PROVEN)} of {tested} proven[/bold]"
        f" | {report.count(Verdict.FAILED)} failed"
        f" | {report.count(Verdict.INCONCLUSIVE)} inconclusive"
        f" | {report.count(Verdict.SKIPPED)} skipped"
    )
    if any(result.fix and result.fix.snippet for result in report.results):
        console.print(
            "[dim]Exact commands for every fix are in the JSON report: --output report.json[/dim]"
        )
