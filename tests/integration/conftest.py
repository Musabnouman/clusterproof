"""Helpers for tests against the real lab cluster (docs/lab.md).

They change that cluster, so they are opt-in and talk to nothing but the lab. PowerShell:
    $env:CLUSTERPROOF_LAB = "1"; .\\.venv\\Scripts\\python -m pytest tests/integration
"""

import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from clusterproof.cli import app

LAB = Path(__file__).parents[2] / "lab"
KUBECONFIG = os.environ.get(
    "CLUSTERPROOF_KUBECONFIG", str(Path.home() / ".kube" / "clusterproof-lab.yaml")
)
CONTEXT = "kind-clusterproof-lab"  # never anything else


def pytest_collection_modifyitems(items) -> None:
    if not os.environ.get("CLUSTERPROOF_LAB"):
        for item in items:
            if "integration" in str(item.path):
                item.add_marker(pytest.mark.skip(reason="set CLUSTERPROOF_LAB=1 to use the lab"))


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport():
    """Keep the evidence of a failure: the next test changes the cluster."""
    report = yield
    if report.failed:
        report.sections.append(("The cluster at that moment", snapshot()))
    return report


def snapshot() -> str:
    logs = ("logs", "--namespace", "falco", "--all-containers", "--prefix", "--timestamps")
    questions = [
        ("get", "pods,networkpolicies", "--all-namespaces", "--output", "wide"),
        ("get", "events", "--all-namespaces", "--sort-by", ".lastTimestamp"),
        (*logs, "--tail", "80", "--selector", "app.kubernetes.io/name=falco"),
        (*logs, "--tail", "40", "--selector", "app.kubernetes.io/name=falcosidekick"),
    ]
    answers = [run("kubectl", "--context", CONTEXT, *question) for question in questions]
    # Alerts are long, and events many: the start of a line and the end of a list say enough.
    return "\n\n".join(
        "\n".join(line[:400] for line in (answer.stdout or answer.stderr).splitlines()[-160:])
        for answer in answers
    )


def run(*command: str, stdin: str | None = None) -> subprocess.CompletedProcess:
    env = {**os.environ, "KUBECONFIG": KUBECONFIG}
    return subprocess.run(command, input=stdin, env=env, capture_output=True, text=True)


def kubectl(*args: str, stdin: str | None = None) -> str:
    done = run("kubectl", "--context", CONTEXT, *args, stdin=stdin)
    assert done.returncode == 0, done.stderr
    return done.stdout


def check(tmp_path: Path, *args: str, context: str = CONTEXT) -> dict[tuple[str, str | None], dict]:
    """Run `clusterproof check` for real; return its results by check ID and scope."""
    out = tmp_path / "report.json"
    target = ["check", "--kubeconfig", KUBECONFIG, "--context", context, "--output", str(out)]
    done = CliRunner().invoke(app, [*target, *args])
    assert done.exit_code == 0, done.output
    results = json.loads(out.read_text(encoding="utf-8"))["results"]
    return {(result["check_id"], result["scope"]): result for result in results}
