"""The command line, run the way a person would run it."""

import io
import json
import re
import subprocess
import sys

import pytest
from rich.console import Console
from typer.testing import CliRunner

from clusterproof import __version__
from clusterproof.checks import admission, camp, detection, network
from clusterproof.cli import app
from clusterproof.cluster import Cluster, ClusterError, Reply, Review
from clusterproof.model import Report, Verdict
from clusterproof.render import render

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"clusterproof {__version__}"


def test_schema_describes_the_report_format() -> None:
    result = runner.invoke(app, ["schema"])
    assert result.exit_code == 0
    schema = json.loads(result.output)
    assert schema["title"] == "Report"
    assert {"schema_version", "target", "results"} <= set(schema["properties"])


def test_show_prints_a_report_card(sample_path) -> None:
    result = runner.invoke(app, ["show", str(sample_path)])
    assert result.exit_code == 0, result.output
    expected_text = ("ADMISSION", "RUNTIME-DETECTION", "FAILED", "INCONCLUSIVE", "2 of 5 proven")
    for expected in (*expected_text, "control test passed", "control test failed"):
        assert expected in result.output


def test_show_refuses_a_file_that_is_not_a_report(tmp_path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema_version": "1"}', encoding="utf-8")
    result = runner.invoke(app, ["show", str(bad)])
    assert result.exit_code == 2
    assert "is not a valid ClusterProof report" in result.output


def test_text_from_the_cluster_is_printed_literally(sample_report: Report) -> None:
    sample_report.results[0].reason = "message with [red]brackets[/red] and spec.containers[0]"
    out = io.StringIO()
    render(sample_report, Console(file=out, width=120, color_system=None))
    text = out.getvalue()
    assert "[red]brackets[/red]" in text
    assert "spec.containers[0]" in text
    assert text.index("ADMISSION") < text.index("RUNTIME-DETECTION") < text.index("NETWORK")


class FakeCluster:
    """Answers with replies recorded in the lab: 'shop' refuses dangerous pods, others do not."""

    context = "fake"
    cases = {"shop": "psa", "default": "none"}

    def __init__(self, replies: dict) -> None:
        self.replies = replies

    def version(self) -> str:
        return "v1.36.4"

    def node_count(self) -> int:
        return 3

    def namespaces(self) -> list[str]:
        return ["default", "kube-system", "shop"]

    def find_pods(self, selector: str, usually_in: str) -> list[dict]:
        return []

    def review(self, user, groups, *question) -> Review:
        return Review(allowed="system:masters" in groups)

    def dry_run_pod(self, namespace: str, manifest: dict) -> Reply:
        replies = self.replies[self.cases[namespace]]
        raw = replies["twin" if manifest["spec"] == admission.pod()["spec"] else "privileged"]
        return Reply(**{**raw, "warnings": tuple(raw["warnings"])})


@pytest.fixture
def fake_cluster(monkeypatch, sample_path) -> None:
    replies = json.loads((sample_path.parent / "replies.json").read_text(encoding="utf-8"))
    fake = FakeCluster(replies)
    monkeypatch.setattr(Cluster, "connect", classmethod(lambda cls, *args: fake))


def test_check_covers_every_namespace_except_kube_ones(fake_cluster, tmp_path) -> None:
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["check", "--output", str(out)])
    assert result.exit_code == 0, result.output
    assert "10 of 15 proven" in result.output
    report = Report.model_validate_json(out.read_text(encoding="utf-8"))
    dangers = {danger.check_id for danger in admission.DANGERS}
    assert {(r.check_id, r.scope): r.verdict for r in report.results} == {
        **{(danger, "namespace/default"): Verdict.FAILED for danger in dangers},
        **{(danger, "namespace/shop"): Verdict.PROVEN for danger in dangers},
        ("access/secret-read", "namespace/default"): Verdict.PROVEN,
        ("access/secret-read", "namespace/shop"): Verdict.PROVEN,
        ("access/more-power", "namespace/default"): Verdict.PROVEN,
        ("access/more-power", "namespace/shop"): Verdict.PROVEN,
        ("access/strangers", None): Verdict.PROVEN,
    }


def test_check_can_fail_a_ci_job(fake_cluster) -> None:
    assert runner.invoke(app, ["check", "--exit-code", "3"]).exit_code == 3
    assert runner.invoke(app, ["check", "-n", "shop", "--exit-code", "3"]).exit_code == 0


def test_check_explains_why_it_cannot_run(monkeypatch) -> None:
    def refuse(cls, *args):
        raise ClusterError("there is no context 'x' in the kubeconfig")

    monkeypatch.setattr(Cluster, "connect", classmethod(refuse))
    result = runner.invoke(app, ["check", "--context", "x"])
    assert result.exit_code == 2
    assert "there is no context 'x'" in result.output


def test_real_pods_run_only_when_asked_for(fake_cluster, monkeypatch) -> None:
    images = []
    for module in (detection, network):
        monkeypatch.setattr(module, "check", lambda _, image, home: images.append(image) or [])
    assert "add --canaries" in runner.invoke(app, ["check"]).output
    assert images == []
    assert runner.invoke(app, ["check", "--canaries"]).exit_code == 0
    assert images == [camp.IMAGE, camp.IMAGE]


def card(report: Report) -> str:
    out = io.StringIO()
    render(report, Console(file=out, width=200, color_system=None))
    return out.getvalue()


def test_alike_results_are_printed_once(sample_report: Report) -> None:
    first = sample_report.results[0]
    names = [f"team-{n:02}" for n in range(12)]
    sample_report.results = [
        first.model_copy(update={"scope": f"namespace/{name}"}) for name in names
    ]
    text = card(sample_report)
    assert text.count(first.title) == 1
    assert "12 namespaces: team-00, team-01" in text
    assert "and 2 more" in text
    assert "12 of 12 proven" in text  # grouping changes the printing, not the counting


def test_checks_that_say_the_same_about_the_same_places_share_one_block(fake_cluster) -> None:
    text = runner.invoke(app, ["check"]).output
    titles = [danger.title for danger in admission.DANGERS]
    assert [text.count(title) for title in titles] == [2] * 5  # refused in shop, let in elsewhere
    assert text.count("Such a pod would be created") == 1
    assert text.count("Such a pod was refused") == 1
    assert re.search(rf"{re.escape(titles[-1])}\s+\(namespace/default\)", text)


def test_checks_that_agree_only_in_some_places_stay_apart(sample_report: Report) -> None:
    one = sample_report.results[0]
    places = [one.model_copy(update={"scope": f"namespace/{name}"}) for name in ("pay", "shop")]
    other = places[0].model_copy(update={"title": "Another check"})
    sample_report.results = [*places, other]
    assert "Another check (namespace/pay)" in card(sample_report)


def test_results_that_differ_in_anything_stay_apart(sample_report: Report) -> None:
    first = sample_report.results[0]
    other = first.model_copy(update={"scope": "namespace/pay", "decided_by": "Kyverno policy x"})
    sample_report.results = [first, other]
    assert card(sample_report).count(first.title) == 2


@pytest.mark.parametrize(
    "trick",
    [
        "\x1b[1A\x1b[2K",  # terminal codes: move up and erase that line
        "\n  PROVEN  everything is fine",  # a line break that starts a fake result
        "\u202e",  # shows the rest of the line backwards
    ],
)
def test_text_from_a_cluster_cannot_rewrite_the_report(sample_report: Report, trick: str) -> None:
    result = sample_report.results[1]
    result.reason = f"refused: {trick}end"
    sample_report.results = [result]
    text = card(sample_report)
    assert "\x1b" not in text
    assert "\u202e" not in text
    assert [line for line in text.splitlines() if line.strip().startswith("PROVEN")] == []


def test_what_needs_attention_comes_first(sample_report: Report) -> None:
    sample_report.results.sort(key=lambda result: result.verdict is Verdict.FAILED)
    text = card(sample_report)
    admission = text[text.index("ADMISSION") : text.index("RUNTIME-DETECTION")]
    assert admission.index("FAILED") < admission.index("PROVEN")


def test_a_reader_that_stops_early_gets_no_error_page(sample_path) -> None:
    # Like `clusterproof show report.json | head`: nobody reads our output any more.
    command = [sys.executable, "-m", "clusterproof", "show", str(sample_path)]
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # noqa: S603
    process.stdout.close()
    errors = process.stderr.read().decode("utf-8", errors="replace")
    process.stderr.close()
    assert process.wait(timeout=60) == 0, errors
    assert errors == ""


def test_the_json_report_is_saved_even_if_printing_stops_early(
    fake_cluster, monkeypatch, tmp_path
) -> None:
    def closed_pipe(report, console) -> None:
        console.on_broken_pipe()  # what rich calls when the reader has gone

    monkeypatch.setattr("clusterproof.cli.render", closed_pipe)
    monkeypatch.setattr("clusterproof.cli._mute", lambda: None)  # keep pytest's own output
    out = tmp_path / "report.json"
    assert runner.invoke(app, ["check", "--output", str(out), "--exit-code", "3"]).exit_code == 3
    assert Report.model_validate_json(out.read_text(encoding="utf-8")).results


def test_failing_canary_checks_do_not_lose_the_other_results(fake_cluster, monkeypatch) -> None:
    def refuse(*args):
        raise ClusterError("this account may not list pods")

    for module in (detection, network):
        monkeypatch.setattr(module, "check", refuse)
    result = runner.invoke(app, ["check", "--canaries"])
    assert result.exit_code == 0
    assert "10 of 18 proven" in result.output
    assert result.output.count("this account may not list pods") == 2  # Falco, and the network
