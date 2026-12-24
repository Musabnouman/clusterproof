"""Do alerts reach their destination? Falcosidekick with two that work and three that do not, a cut
link, no running pod, and a filter that lets nothing through.

The receiver is a second Falcosidekick: it answers like a real webhook, but only to valid alerts.
"""

import json
import re
import shlex

import pytest

from .conftest import check, kubectl, run
from .test_detection_lab import falco_repo, install  # noqa: F401  (falco_repo is a fixture)

IMAGE = "docker.io/falcosecurity/falcosidekick:2.35.1"
ALPINE = "docker.io/library/alpine:3.22"
WORKING = "http://receiver.gt-alerts:8080"
SIDEKICK = (
    *("--set", "falcosidekick.enabled=true"),
    *("--set", f"falcosidekick.config.webhook.address={WORKING}"),
)
WEB_INTERFACE = (
    *("--set", "falcosidekick.webui.enabled=true"),
    *("--set", "falcosidekick.webui.replicaCount=1"),
    *("--set", "falcosidekick.webui.redis.storageEnabled=false"),
)
BROKEN = (
    *("--set", "falcosidekick.config.alertmanager.hostport=http://nobody.gt-alerts:9093"),
    # The service has no such port, so nothing ever comes back, as with a firewall in between.
    *("--set", "falcosidekick.config.slack.webhookurl=http://receiver.gt-alerts:9999"),
    # This one accepts every connection and never says a word.
    *("--set", "falcosidekick.config.mattermost.webhookurl=http://mute.gt-alerts:9999"),
)
CUT = {
    "apiVersion": "networking.k8s.io/v1",
    "kind": "NetworkPolicy",
    "metadata": {"name": "gt-cut-falco-off", "namespace": "falco"},
    "spec": {
        "podSelector": {"matchLabels": {"app.kubernetes.io/name": "falco"}},
        "policyTypes": ["Egress"],
    },
}


@pytest.fixture(scope="module", autouse=True)
def receiver():
    run(
        "kubectl", "delete", "namespace", "gt-alerts", "--ignore-not-found"
    )  # waits until it is gone
    kubectl("create", "namespace", "gt-alerts")
    in_it = ("--namespace", "gt-alerts")
    kubectl("create", "deployment", "receiver", f"--image={IMAGE}", *in_it)
    kubectl("expose", "deployment", "receiver", "--port=8080", "--target-port=2801", *in_it)
    silence = ("--", "nc", "-lk", "-p", "9999", "-e", "sleep", "3600")
    kubectl("create", "deployment", "mute", f"--image={ALPINE}", *in_it, *silence)
    kubectl("expose", "deployment", "mute", "--port=9999", *in_it)
    for name in ("receiver", "mute"):
        kubectl("rollout", "status", f"deployment/{name}", "--timeout=90s", *in_it)
    yield
    kubectl("delete", "namespace", "gt-alerts", "--wait=false")


def restart_falco() -> None:
    """Start every test with a fresh Falco, after the change under test has settled.

    An alert sent to a Falcosidekick pod that has just vanished gets no answer. Falco then waits for
    minutes and holds back every other alert, so one test would spoil the next.
    """
    in_it = ("--namespace", "falco")
    kubectl("rollout", "restart", "daemonset/falco", *in_it)
    kubectl("rollout", "status", "daemonset/falco", "--timeout=120s", *in_it)


def both_checks(tmp_path) -> tuple[dict[str, dict], dict[str | None, dict]]:
    """What the detection check says about each node, and the delivery check about each place."""
    results = check(tmp_path, "-n", "kube-node-lease", "--canaries", "--canary-image", ALPINE)
    found = {"detection/test-attacks": {}, "detection/alert-delivery": {}}
    for (name, scope), result in results.items():
        found.get(name, {})[scope] = result
    return found["detection/test-attacks"], found["detection/alert-delivery"]


def deliveries(tmp_path, reaction_below: float = 60_000) -> dict[str | None, dict]:
    nodes, places = both_checks(tmp_path)
    worker = nodes["node/clusterproof-lab-worker"]
    assert worker["verdict"] == "proven", worker["reason"]
    assert 0 <= worker["latency_ms"] < reaction_below  # milliseconds
    return places


def run_fix(result: dict) -> str:
    """Run the commands a failure suggests, exactly as printed."""
    done = [run(*shlex.split(line)) for line in result["fix"]["snippet"].splitlines()]
    assert all(command.returncode == 0 for command in done), [c.stderr for c in done]
    return "\n".join(command.stdout for command in done)


def test_each_destination_is_judged_on_its_own(tmp_path) -> None:
    install(*SIDEKICK, *WEB_INTERFACE, *BROKEN)
    restart_falco()
    results = deliveries(tmp_path, reaction_below=1000)
    found = {scope: result["verdict"] for scope, result in results.items()}
    assert found == {
        "destination/webhook": "proven",
        "destination/webui": "proven",
        "destination/alertmanager": "failed",
        "destination/slack": "failed",
        "destination/mattermost": "inconclusive",
    }
    assert "does not answer" in results["destination/mattermost"]["reason"]
    assert "nobody.gt-alerts" in run_fix(results["destination/alertmanager"])
    assert "gt-alerts" not in json.dumps(results)  # an address can be a secret


def test_a_cut_link_holds_back_every_alert_and_is_a_failure(tmp_path) -> None:
    install(*SIDEKICK)
    kubectl("apply", "-f", "-", stdin=json.dumps(CUT))
    restart_falco()
    try:
        nodes, places = both_checks(tmp_path)
        reasons = [node["reason"] for node in nodes.values()]
        assert any("holds back every alert" in reason for reason in reasons), reasons
        [result] = places.values()
        assert result["verdict"] == "failed", result["reason"]
        # It depends on what else raises alerts whether one of ours still made it into the log.
        assert re.search("only 0 arrived|No test alert left Falco", result["reason"])
        hints = run_fix(result)
        assert "output timeout" in hints
        assert "gt-cut-falco-off" in hints
    finally:
        kubectl("delete", "networkpolicy", "gt-cut-falco-off", "--namespace", "falco")


def test_falcosidekick_without_a_running_pod_is_a_failure_and_makes_falco_late(tmp_path) -> None:
    install(*SIDEKICK)
    in_it = ("--namespace", "falco")
    kubectl("scale", "deployment/falco-falcosidekick", "--replicas=0", *in_it)
    selector = "app.kubernetes.io/name=falcosidekick"
    kubectl("wait", "pods", f"--selector={selector}", "--for=delete", "--timeout=60s", *in_it)
    restart_falco()
    nodes, places = both_checks(tmp_path)
    [result] = places.values()
    assert result["verdict"] == "failed", result["reason"]
    assert "none of its pods is ready" in result["reason"]
    # Every refused alert costs Falco up to a second (research/02-blocked-output). So it depends on
    # how many others are waiting whether ours still arrive in time, but never on what we say then.
    for name in ("control-plane", "worker"):
        node = nodes[f"node/clusterproof-lab-{name}"]
        late = "holds back every alert" in node["reason"]
        assert (node["verdict"], late) in (("proven", False), ("failed", True)), node["reason"]
    assert "0 desired" in run_fix(result)


def test_a_destination_that_filters_everything_proves_nothing(tmp_path) -> None:
    install(*SIDEKICK, "--set", "falcosidekick.config.webhook.minimumpriority=emergency")
    restart_falco()
    [result] = deliveries(tmp_path).values()
    assert result["verdict"] == "inconclusive"
    assert "only takes alerts above the priority Critical" in result["reason"]
