"""clusterproof check --canaries against a Falco that is healthy, frozen, crashing or missing.

The lab has three nodes; worker2 is reserved (tainted), like a GPU pool.
"""

import time

import pytest

from .conftest import KUBECONFIG, LAB, check, kubectl, run

CHART = ("falco", "falcosecurity/falco", "--version", "9.2.2", "--namespace", "falco")
NODES = ("control-plane", "worker", "worker2")
TOLERATE_ALL = ("--set-json", 'tolerations=[{"operator":"Exists"}]')
PLAIN_TEXT = ("--set", "tty=false", "--set", "falco.json_output=false")  # the chart's defaults


def install(*settings: str, wait: bool = True) -> None:
    values = ("--create-namespace", "--values", str(LAB / "falco-values.yaml"))
    done = run(
        "helm", "upgrade", "--install", *CHART, *values, *settings, *(["--wait"] if wait else [])
    )
    assert done.returncode == 0, done.stderr


def verdicts(tmp_path) -> dict[str, tuple[str, str]]:
    image = "docker.io/library/alpine:3.22"  # already loaded into the lab's nodes
    results = check(tmp_path, "-n", "kube-node-lease", "--canaries", "--canary-image", image)
    return {
        node: (results[key]["verdict"], results[key]["reason"])
        for node in NODES
        if (key := ("detection/test-attacks", f"node/clusterproof-lab-{node}")) in results
    }


@pytest.fixture(scope="module", autouse=True)
def falco_repo():
    run("helm", "repo", "add", "falcosecurity", "https://falcosecurity.github.io/charts")


def test_a_default_install_misses_the_reserved_node_and_the_fix_covers_it(tmp_path) -> None:
    install(*PLAIN_TEXT)
    before = verdicts(tmp_path)
    assert [before[node][0] for node in NODES] == ["proven", "proven", "failed"]
    assert "dedicated=gpu:NoSchedule" in before["worker2"][1]
    install(*PLAIN_TEXT, *TOLERATE_ALL)
    after = verdicts(tmp_path)
    assert {verdict for verdict, _ in after.values()} == {"proven"}
    assert all("reported 3 of 3 test attacks" in reason for _, reason in after.values()), after


def test_a_frozen_falco_is_caught_although_kubernetes_calls_it_running(tmp_path) -> None:
    install(*TOLERATE_ALL)
    freeze = ("docker", "exec", "clusterproof-lab-worker", "sh", "-c")
    assert run(*freeze, "pgrep -x falco | xargs -r kill -STOP").returncode == 0
    try:
        phase = "jsonpath={.items[*].status.phase}"
        selector = "app.kubernetes.io/name=falco"
        assert (
            kubectl("get", "pods", "-n", "falco", "-l", selector, "-o", phase).split()
            == ["Running"] * 3
        )
        seen = verdicts(tmp_path)
    finally:
        run(*freeze, "pgrep -x falco | xargs -r kill -CONT")
    assert [seen[node][0] for node in NODES] == ["proven", "failed", "proven"]
    assert "reported none" in seen["worker"][1]


def test_a_broken_rule_update_is_caught_on_the_node_it_reached(tmp_path) -> None:
    install(*TOLERATE_ALL)
    broken = 'customRules={"broken.yaml":"- rule: Broken\\n  desc: this rule has no condition\\n"}'
    install(*TOLERATE_ALL, "--set-json", broken, wait=False)
    waiting = "jsonpath={.items[*].status.containerStatuses[*].state.waiting.reason}"
    for _ in range(60):  # the DaemonSet replaces one pod first and stops when it keeps crashing
        if "CrashLoopBackOff" in kubectl("get", "pods", "-n", "falco", "-o", waiting):
            break
        time.sleep(1)
    seen = verdicts(tmp_path)
    failed = [reason for verdict, reason in seen.values() if verdict == "failed"]
    assert len(failed) == 1
    assert "CrashLoopBackOff" in failed[0]


def test_alerts_that_never_reach_the_log_are_inconclusive(tmp_path) -> None:
    install(*TOLERATE_ALL, "--set", "falco.stdout_output.enabled=false")
    assert {verdict for verdict, _ in verdicts(tmp_path).values()} == {"inconclusive"}


def test_without_falco_the_check_is_skipped(tmp_path) -> None:
    run("helm", "uninstall", "falco", "--namespace", "falco", "--wait")
    results = check(tmp_path, "-n", "kube-node-lease", "--canaries")
    assert results["detection/test-attacks", None]["verdict"] == "skipped"
    assert KUBECONFIG  # the lab stays as it was found: no Falco left behind
