"""The command line, run the way a person would run it."""

import errno
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console
from typer.testing import CliRunner

from clusterproof import __version__, notify
from clusterproof.answers import ClusterError, Reply, Review
from clusterproof.checks import admission, camp, delivery, detection, network
from clusterproof.cli import app, main
from clusterproof.cluster import Cluster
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
        self.replies, self.left_behind = replies, set()

    def stop(self) -> None:
        pass

    def version(self) -> str:
        return "v1.36.4"

    def node_count(self) -> int:
        return 3

    def namespaces(self) -> tuple[list[str], list[str]]:
        # No `exists` here: whoever may list them must not need the right to look one up.
        return ["default", "kube-system", "shop"], ["on-its-way-out"]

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


def test_a_misspelled_namespace_is_an_error_and_never_proven(fake_cluster, tmp_path) -> None:
    out = tmp_path / "report.json"
    result = runner.invoke(app, ["check", "-n", "default", "-n", "shpo", "--output", str(out)])
    assert result.exit_code == 2
    assert "there is no namespace 'shpo' (did you mean 'shop'?)." in result.output
    assert "PROVEN" not in result.output
    assert not out.exists()


def test_a_namespace_that_is_being_deleted_is_not_called_missing(fake_cluster) -> None:
    result = runner.invoke(app, ["check", "-n", "on-its-way-out"])
    assert result.exit_code == 2
    assert "the namespace 'on-its-way-out' is being deleted." in result.output


def test_a_namespace_named_twice_is_tested_once(fake_cluster) -> None:
    result = runner.invoke(app, ["check", "-n", "shop", "-n", "shop"])
    assert "8 of 8 proven" in result.output


def test_without_the_right_to_list_namespaces_each_one_is_looked_up(
    fake_cluster, monkeypatch
) -> None:
    def forbidden(self) -> None:
        raise ClusterError("this account may not list namespaces")

    monkeypatch.setattr(FakeCluster, "namespaces", forbidden)
    monkeypatch.setattr(FakeCluster, "exists", lambda self, name: name == "shop", raising=False)
    assert runner.invoke(app, ["check"]).exit_code == 2
    assert "8 of 8 proven" in runner.invoke(app, ["check", "-n", "shop"]).output
    typo = runner.invoke(app, ["check", "-n", "shpo"])
    assert typo.exit_code == 2
    assert "there is no namespace 'shpo'" in typo.output


def test_with_a_baseline_only_what_got_worse_counts(fake_cluster, tmp_path) -> None:
    accepted = tmp_path / "accepted.json"
    compared = ["check", "--baseline", str(accepted), "--exit-code", "3"]
    runner.invoke(app, ["check", "--output", str(accepted)])

    same = runner.invoke(app, compared)  # five failures, all of them known
    assert same.exit_code == 0
    assert "Nothing is worse than in the report of 20" in same.output

    known = Report.model_validate_json(accepted.read_text(encoding="utf-8"))
    kept = [r for r in known.results if r.check_id != "admission/host-disk"]
    accepted.write_text(
        known.model_copy(update={"results": kept}).model_dump_json(), encoding="utf-8"
    )
    news = runner.invoke(app, compared)
    assert news.exit_code == 3
    assert "1 worse than in the report of 20" in news.output
    assert "FAILED  Pods that open the node's disk are refused (namespace/default)" in news.output


def test_a_warning_is_sent_only_for_bad_news(fake_cluster, monkeypatch, tmp_path) -> None:
    sent = []
    monkeypatch.setattr("clusterproof.notify.send", lambda address, text: sent.append(text))
    monkeypatch.setenv("CLUSTERPROOF_WEBHOOK", "https://chat.example/secret")
    accepted = tmp_path / "accepted.json"
    runner.invoke(app, ["check", "--output", str(accepted)])
    assert "5 not working" in sent.pop()
    runner.invoke(app, ["check", "--baseline", str(accepted)])
    assert sent == []


def test_a_run_that_could_not_happen_is_worth_a_warning(monkeypatch, tmp_path) -> None:
    sent = []
    monkeypatch.setattr("clusterproof.notify.send", lambda address, text: sent.append(text))
    monkeypatch.setenv("CLUSTERPROOF_WEBHOOK", "https://chat.example/secret")

    def unreachable(*args):
        raise ClusterError("the API server did not answer")

    monkeypatch.setattr("clusterproof.cluster.Cluster.connect", unreachable)
    missing = str(tmp_path / "missing.json")
    for options, why in ([], "did not answer"), (["--baseline", missing], "cannot be read"):
        result = runner.invoke(app, ["check", *options])
        assert result.exit_code == 2
        assert why in result.output
        assert "could not run its checks" in sent.pop()


def test_a_warning_that_got_lost_is_an_error(fake_cluster, monkeypatch, tmp_path) -> None:
    def lost(*args):
        raise notify.NotSent("the answer was HTTP 404")

    monkeypatch.setattr("clusterproof.notify.send", lost)
    out = tmp_path / "report.json"
    address = "https://chat.example/secret"
    result = runner.invoke(app, ["check", "--webhook", address, "--output", str(out)])
    assert result.exit_code == 2
    assert "The warning could not be sent: the answer was HTTP 404." in result.output
    assert address not in result.output
    assert out.exists()


def test_a_baseline_that_is_no_report_stops_before_testing(monkeypatch, tmp_path) -> None:
    def never(*args):
        raise AssertionError("the cluster must not be touched")

    monkeypatch.setattr("clusterproof.cluster.Cluster.connect", never)
    wrong = tmp_path / "wrong.json"
    wrong.write_text("{}", encoding="utf-8")
    result = runner.invoke(app, ["check", "--baseline", str(wrong)])
    assert result.exit_code == 2
    assert "is not a valid ClusterProof report" in result.output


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
        monkeypatch.setattr(module, "check", lambda _, image, *rest: images.append(image) or [])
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
    def closed_pipe(report, console, baseline) -> None:
        console.on_broken_pipe()  # what rich calls when the reader has gone

    monkeypatch.setattr("clusterproof.cli.render", closed_pipe)
    monkeypatch.setattr("clusterproof.cli._mute", lambda stream: None)  # keep pytest's own
    out = tmp_path / "report.json"
    assert runner.invoke(app, ["check", "--output", str(out), "--exit-code", "3"]).exit_code == 3
    assert Report.model_validate_json(out.read_text(encoding="utf-8")).results


def test_a_card_that_cannot_be_printed_is_an_error_but_costs_nothing_else(
    fake_cluster, monkeypatch, tmp_path, sample_path
) -> None:
    def full_disk(report, console, baseline) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr("clusterproof.cli.render", full_disk)
    monkeypatch.setattr("clusterproof.cli._mute", lambda stream: None)  # keep pytest's own
    out = tmp_path / "report.json"
    for command in (["check", "--output", str(out)], ["show", str(sample_path)]):
        result = runner.invoke(app, command)
        assert result.exit_code == 2
        assert "The report card could not be printed (No space left on device)." in result.output
    assert Report.model_validate_json(out.read_text(encoding="utf-8")).results


def test_a_program_may_start_us_without_any_outputs(monkeypatch) -> None:
    for name in ("stdout", "stderr"):
        monkeypatch.setattr(sys, name, None)  # what Python does if they are closed
    main()
    for stream in (sys.stdout, sys.stderr):
        stream.write("nobody reads this")
        stream.close()


def test_a_report_that_cannot_be_saved_is_noticed_before_the_checks(fake_cluster, tmp_path) -> None:
    for target, words in (
        (tmp_path / "missing" / "report.json", "there is no folder"),
        ("json", "needs the name of a file, such as report.json"),  # as in `kubectl -o json`
    ):
        result = runner.invoke(app, ["check", "--output", str(target)])
        assert result.exit_code == 2
        assert words in result.output
        assert "proven" not in result.output


def test_a_report_that_gets_lost_after_the_checks_is_an_error(
    fake_cluster, monkeypatch, tmp_path
) -> None:
    def full(*args, **kwargs) -> None:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(Path, "write_text", full)
    result = runner.invoke(app, ["check", "--output", str(tmp_path / "report.json")])
    assert result.exit_code == 2
    assert "10 of 15 proven" in result.output
    assert "could not be saved" in result.output
    assert "No space left on device" in result.output


def test_labels_reach_the_test_pods(fake_cluster, monkeypatch) -> None:
    seen = []
    real = FakeCluster.dry_run_pod
    monkeypatch.setattr(
        FakeCluster,
        "dry_run_pod",
        lambda self, namespace, pod: seen.append(pod) or real(self, namespace, pod),
    )
    assert runner.invoke(app, ["check", "--label", "team=web", "--label", "a/b="]).exit_code == 0
    assert len(seen) == 12
    for pod in seen:
        assert pod["metadata"]["labels"].items() >= {"team": "web", "a/b": ""}.items()


@pytest.mark.parametrize("label", ["team", "=web", ""])
def test_a_label_without_a_name_or_a_value_is_explained(label: str, fake_cluster) -> None:
    result = runner.invoke(app, ["check", "--label", label])
    assert result.exit_code == 2
    assert "--label needs KEY=VALUE, such as team=web" in result.output


def test_a_broken_delivery_check_does_not_lose_what_falco_showed(
    fake_cluster, monkeypatch, sample_report
) -> None:
    def refuse(*args):
        raise ClusterError("the connection to the API server broke")

    found = [r for r in sample_report.results if r.check_id.startswith("detection/")]
    monkeypatch.setattr(detection, "check", lambda *args: found)
    monkeypatch.setattr(delivery, "check", refuse)
    monkeypatch.setattr(network, "check", lambda *args: [])
    result = runner.invoke(app, ["check", "--canaries"])
    assert result.exit_code == 0, result.output
    assert found[0].title in result.output
    assert "Alerts reach their destination" in result.output
    assert "The connection to the API server broke." in result.output


def test_text_that_the_terminal_cannot_show_does_not_end_the_run(sample_report, tmp_path) -> None:
    # Windows writes files and pipes in an old encoding, and policies may speak Chinese.
    sample_report.results[0].reason = "Policy: \u4e0d\u5141\u8bb8 (not allowed)"
    file = tmp_path / "report.json"
    file.write_text(sample_report.model_dump_json(), encoding="utf-8")
    command = [sys.executable, "-m", "clusterproof", "show", str(file)]
    env = {**os.environ, "PYTHONIOENCODING": "ascii"}
    done = subprocess.run(  # noqa: S603
        command, capture_output=True, text=True, env=env, check=False
    )
    assert done.returncode == 0, done.stderr
    assert "??? (not allowed)" in done.stdout


def test_a_scope_without_a_kind_is_printed_as_it_is(sample_report: Report) -> None:
    first = sample_report.results[0]
    sample_report.results = [
        first.model_copy(update={"scope": s}) for s in ("everything", "node/a")
    ]
    out = io.StringIO()
    render(sample_report, Console(file=out, width=120, color_system=None))
    assert "(everything, node/a)" in out.getvalue()


def test_failing_canary_checks_do_not_lose_the_other_results(fake_cluster, monkeypatch) -> None:
    def refuse(*args):
        raise ClusterError("this account may not list pods")

    for module in (detection, network):
        monkeypatch.setattr(module, "check", refuse)
    result = runner.invoke(app, ["check", "--canaries"])
    assert result.exit_code == 0
    assert "10 of 18 proven" in result.output
    assert result.output.count("This account may not list pods.") == 2  # Falco, and the network
