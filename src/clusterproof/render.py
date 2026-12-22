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


def _details(result: CheckResult) -> str:
    """Title first, then one line per known fact. Text from a cluster is escaped."""
    scope = f" [dim]({escape(result.scope)})[/dim]" if result.scope else ""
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
        for result in results:
            label = f"[{STYLE[result.verdict]}]{result.verdict.value.upper()}[/]"
            table.add_row(label, _details(result))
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
