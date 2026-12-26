"""Do Falco's alerts reach the places they are sent to?

An alert that never leaves the cluster helps nobody. Falcosidekick, the usual way to forward Falco's
alerts, counts for every destination how many it accepted and how many failed. This check compares
those counts before and after the test attacks of the detection check.

The control test is a request without an alert in it. Falcosidekick rejects and counts it, and sends
nothing anywhere. Without that count, "no alert arrived" could just mean "we cannot read this".

A destination that does not answer is easy to miss: Falcosidekick counts it only after 30 seconds,
or never if the connection itself works. So its log is asked which destinations there should be.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from typing import TYPE_CHECKING

from clusterproof.checks import detection
from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:
    from clusterproof.cluster import Cluster

CHECK_ID = "detection/alert-delivery"
TITLE = "Alerts reach their destination"
# Its Helm chart gives the same name to its web interface and that one's database.
SELECTOR = (
    "app.kubernetes.io/name=falcosidekick,"
    "app.kubernetes.io/component!=ui,app.kubernetes.io/component!=ui-redis"
)
PORT = 2801
PATIENCE = 35  # seconds; Falcosidekick gives up on an address that does not answer after 30

# Falcosidekick 2.30 renamed falcosidekick_inputs to falcosecurity_falcosidekick_inputs_total.
METRIC = re.compile(
    r"^(?:falcosecurity_)?falcosidekick_(inputs|outputs)(?:_total)?\{([^}]*)\} ([0-9.e+]+)$", re.M
)
LABEL = re.compile(r'(\w+)="([^"]*)"')
# Written once, when it starts: "Enabled Outputs: [Slack Webhook]".
ENABLED = re.compile(r"Enabled Outputs ?: \[([^\]]*)\]")
COUNTED_AS = {"eventhub": "azureeventhub"}  # the only name that its counts spell differently

# (direction, destination or source, status) -> how many: ("outputs", "slack", "ok") -> 12
Counts = Counter[tuple[str, str, str]]


def parse(metrics: str) -> Counts:
    counts: Counts = Counter()
    for direction, labels, value in METRIC.findall(metrics):
        found = dict(LABEL.findall(labels))
        place = (found.get("destination") or found.get("source", "")).lower().strip(".")
        counts[direction, place, found.get("status", "")] += int(float(value))
    return counts


def _total(counts: Counts, direction: str, place: str | None = None, status: str = "") -> int:
    return sum(
        number
        for (way, name, state), number in counts.items()
        if way == direction and place in (None, name) and status in ("", state)
    )


def _places(counts: Counts) -> set[str]:
    return {place for way, place, _ in counts if way == "outputs"}


def _ready_pods(cluster: Cluster) -> list[dict]:
    return [
        pod
        for pod in cluster.find_pods(SELECTOR, usually_in="falco")
        if not pod["metadata"].get("deletionTimestamp")
        and any(
            condition["type"] == "Ready" and condition["status"] == "True"
            for condition in pod["status"].get("conditions") or []
        )
    ]


def start(cluster: Cluster) -> dict[str, Counts] | None:
    """The counts before the test, after the control test; None if they cannot be relied on."""
    for pod in _ready_pods(cluster):
        cluster.pod_get(pod["metadata"]["namespace"], pod["metadata"]["name"], PORT, "/")
    found = counts(cluster)
    if found and not all(any(way == "inputs" for way, _, _ in seen) for seen in found.values()):
        return None
    return found


def counts(cluster: Cluster) -> dict[str, Counts] | None:
    """The counts of each ready Falcosidekick pod; None if one of them cannot be read."""
    found = {}
    for pod in _ready_pods(cluster):
        name, namespace = pod["metadata"]["name"], pod["metadata"]["namespace"]
        metrics = cluster.pod_get(namespace, name, PORT, "/metrics")
        if metrics is None:
            return None
        # A restarted container counts from zero again, so it must not look like the same one.
        restarts = sum(c["restartCount"] for c in pod["status"].get("containerStatuses") or [])
        found[f"{name}, restart {restarts}"] = parse(metrics)
    return found


def between(before: dict[str, Counts], after: dict[str, Counts]) -> Counts | None:
    """What was counted in the meantime; None if a pod left and took its counts along."""
    if not before.keys() <= after.keys():
        return None
    new: Counts = Counter()
    for pod, latest in after.items():
        new += latest - before.get(pod, Counter())
    return new


COUNTED = "Falco raised test alerts, and Falcosidekick counts what it receives"


def unknown(reason: str) -> CheckResult:
    """For when the check itself broke down."""
    return _result(Verdict.INCONCLUSIVE, reason, passed=False)


def _result(
    verdict: Verdict, reason: str, passed: bool = True, control: str = COUNTED, **more
) -> CheckResult:
    if verdict is not Verdict.SKIPPED:
        more["positive_control"] = PositiveControl(description=control, passed=passed)
    return CheckResult(
        check_id=CHECK_ID,
        title=TITLE,
        control=Control.RUNTIME_DETECTION,
        verdict=verdict,
        reason=reason,
        **more,
    )


def _repair_the_link(namespace: str) -> Fix:
    return Fix(
        summary="Repair the link from Falco to Falcosidekick: Falco's log names the error, often a "
        "wrong address (http_output) or a network rule",
        snippet=(
            f"kubectl logs --namespace {namespace} "
            "--selector app.kubernetes.io/name=falco --container falco --tail=50\n"
            f"kubectl get networkpolicies --namespace {namespace}"
        ),
    )


def _some(number: int, thing: str) -> str:
    return f"{number} {thing}" if number == 1 else f"{number} {thing}s"


def interpret(
    new: Counts, raised: int, stuck: int, named: set[str] | None, namespace: str
) -> list[CheckResult]:
    """Judge what Falcosidekick counted while Falco raised at least `raised` test alerts, and was
    stuck on `stuck` nodes. `named` are the destinations it has, None if that is not known."""
    received = _total(new, "inputs", status="accepted")
    if received < raised:
        return [
            _result(
                Verdict.FAILED,
                f"Falco raised at least {_some(raised, 'test alert')}, but only {received} arrived "
                "at Falcosidekick.",
                fix=_repair_the_link(namespace),
            )
        ]
    places = _places(new) | (named or set())
    if not places:
        reason = f"Falcosidekick received {_some(received, 'alert')}, but " + (
            "counted none as sent, and its log no longer shows which destinations it has."
            if named is None
            else "it has no destination to send them to."
        )
        return [_result(Verdict.INCONCLUSIVE, reason, passed=False)]
    results = []
    for place in sorted(places):
        sent, accepted = _total(new, "outputs", place), _total(new, "outputs", place, "ok")
        summary = f"{received} received, {sent} sent to {place}, {accepted} accepted"
        facts = {
            "scope": f"destination/{place}",
            "evidence": [Evidence(kind="counts", summary=summary)],
        }
        if not sent:
            reason = (
                f"Falcosidekick counted nothing for this destination within {PATIENCE} seconds. "
                "Either it does not answer, or it only takes alerts above the priority Critical, "
                "or Falcosidekick does not count it, as with e-mail."
            )
            results.append(_result(Verdict.INCONCLUSIVE, reason, passed=False, **facts))
            continue
        if accepted == sent and not stuck:
            reason = f"It accepted all {sent} alerts sent to it during the test."
            results.append(_result(Verdict.PROVEN, reason, **facts))
            continue
        if accepted == sent:
            reason = (
                f"It accepted all {sent} alerts sent to it, but those from {_some(stuck, 'node')} "
                "are held back in Falco: one of its outputs does not work there."
            )
            link = _repair_the_link(namespace)
            results.append(_result(Verdict.FAILED, reason, fix=link, **facts))
            continue
        # The error itself stays out of the report: it quotes the destination's address, and the
        # address of a chat webhook is as secret as a password.
        fix = Fix(
            summary="Falcosidekick's log names the error; correct that destination's settings",
            snippet=f'kubectl logs --namespace {namespace} --selector "{SELECTOR}" --tail=50',
        )
        reason = f"{sent - accepted} of {sent} alerts did not get through."
        results.append(_result(Verdict.FAILED, reason, fix=fix, **facts))
    return results


def check(
    cluster: Cluster, before: dict[str, Counts] | None, detected: list[CheckResult]
) -> list[CheckResult]:
    """Judge the deliveries since `before`, given the results of the detection check."""
    if all(result.verdict is Verdict.SKIPPED for result in detected):
        return []  # there is no Falco, so nothing to deliver
    pods = _ready_pods(cluster)
    if not pods and not cluster.deployment_exists(SELECTOR, usually_in="falco"):
        reason = "No Falcosidekick found, so ClusterProof cannot see where Falco's alerts go."
        return [_result(Verdict.SKIPPED, reason)]
    raised = sum(proof.kind == "alert" for result in detected for proof in result.evidence)
    stuck = sum(detection.held_up(result) for result in detected)
    if not raised and not stuck:
        reason = "Falco's log shows no test alert, so there was nothing to deliver."
        return [_result(Verdict.INCONCLUSIVE, reason, passed=False)]
    something = (
        "Falco raised test alerts, so there was something to deliver"
        if raised
        else "Falco itself says that alerts are waiting, so there was something to deliver"
    )
    if not pods:
        reason = (
            "Falcosidekick is installed, but none of its pods is ready, so no alert leaves the "
            "cluster through it."
        )
        fix = Fix(
            summary="Bring Falcosidekick back; its deployment shows what is wrong",
            snippet=f'kubectl describe deployments --namespace falco --selector "{SELECTOR}"',
        )
        return [_result(Verdict.FAILED, reason, control=something, fix=fix)]
    namespace = pods[0]["metadata"]["namespace"]
    if not raised:
        reason = (
            "No test alert left Falco: one of its outputs does not work, and every alert waits "
            "behind that one."
        )
        fix = _repair_the_link(namespace)
        return [_result(Verdict.FAILED, reason, control=something, fix=fix)]
    if before == {}:
        reason = "Falcosidekick was not ready yet when the test began; run the check again."
        return [_result(Verdict.INCONCLUSIVE, reason, passed=False)]
    named = _named(cluster, pods)
    after = _settled(cluster, before, raised, named)
    if before is None or after is None:
        reason = (
            "Falcosidekick's counts could not be read. That needs the right to 'get pods/proxy' in "
            f"its namespace, and the API server must be able to reach port {PORT} of its pods."
        )
        return [_result(Verdict.INCONCLUSIVE, reason, passed=False)]
    new = between(before, after)
    if new is None:
        reason = "A Falcosidekick pod stopped or restarted during the test and lost its counts."
        return [_result(Verdict.INCONCLUSIVE, reason, passed=False)]
    return interpret(new, raised, stuck, named, namespace)


def _named(cluster: Cluster, pods: list[dict]) -> set[str] | None:
    """The destinations Falcosidekick says it has; None if its log no longer goes back that far."""
    named = None
    for pod in pods:
        meta = pod["metadata"]
        log = cluster.log_start(meta["namespace"], meta["name"], "falcosidekick")
        if line := ENABLED.search(log or ""):
            names = {name.lower() for name in line[1].split()}
            named = (named or set()) | {COUNTED_AS.get(name, name) for name in names}
    return named


def _settled(
    cluster: Cluster, before: dict[str, Counts] | None, raised: int, named: set[str] | None
) -> dict[str, Counts] | None:
    """The counts once every destination has every alert, or after PATIENCE seconds."""
    deadline = time.monotonic() + PATIENCE
    while True:
        latest = counts(cluster)
        if before is None or latest is None or time.monotonic() >= deadline:
            return latest
        new = between(before, latest)
        if new is None or (named is not None and _complete(new, raised, named)):
            return latest
        time.sleep(2)


def _complete(new: Counts, raised: int, named: set[str]) -> bool:
    received = _total(new, "inputs", status="accepted")
    return received >= raised and all(
        _total(new, "outputs", place) >= received for place in named | _places(new)
    )
