"""Does Falco on every node notice an attack?

One small pod per node does two harmless things that Falco's default rules treat as attacks, and
one ordinary thing that must stay silent. Each carries a random tag, so its alerts can be told apart
from everything else. A node counts as covered only if the Falco running on that same node reports
them: Falco on another node may see them too when nodes share a kernel, as they do in kind.

This check runs real pods and raises real alerts, so it only runs when asked for.
"""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from clusterproof.checks.admission import why_twin_refused
from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:
    from clusterproof.cluster import Cluster

CHECK_ID = "detection/test-attacks"
TITLE = "Falco notices test attacks"
SELECTOR = "app.kubernetes.io/name=falco"  # the label Falco's Helm chart puts on its pods
IMAGE = (
    "registry.k8s.io/e2e-test-images/busybox:1.37.0-2"
    "@sha256:690925c6f3493b235eb590113f8c481564dcd4f1962cf7d5b321f185980721ef"
)
RUN_LIMIT = 90  # seconds for all canary pods to finish, including pulling the image
LISTEN = 20  # seconds to keep reading Falco's logs after the last canary finished

# Each command carries its tag as an argument, so the tag appears in Falco's alert.
ATTACKS = {
    # A remote-shell signature, aimed at a closed port on the pod itself.
    "netcat": "nc -w 1 127.0.0.1 9 -e /bin/true {tag}",
    # A hunt for SSH keys, in a folder that does not exist.
    "keys": "find /tmp/{tag} -name id_rsa",
}
START = "starting "  # printed right before each attack
QUIET = "cat /etc/hostname /tmp/{tag}"  # ordinary behaviour: must raise no alert

# Falco sends each alert to all its outputs in turn. One that does not answer, such as a web address
# behind a firewall, holds up all others and every later alert. Falco then logs this.
BLOCKED = "output channels are blocked"


@dataclass(frozen=True)
class Observation:
    """Everything seen for one node; `interpret` needs nothing else."""

    node: str
    taints: tuple[str, ...] = ()
    falco_pod: str | None = None  # the Falco pod on this node
    falco_down: str | None = None  # why that pod is not working, if Kubernetes can tell
    falco_elsewhere: int = 0  # how many other nodes have a Falco pod
    problem: str | None = None  # why the canary did not run, if it did not
    log_readable: bool = True
    alerts: dict[str, str] | None = None  # attack -> this node's Falco alert line
    quiet_alert: str | None = None  # an alert about the ordinary action, which should not exist
    blocked: str | None = None  # Falco's own warning that its outputs are stuck
    others_reported: bool = False  # Falco on another node reported a test attack
    started: dict[str, str] | None = None  # attack -> the canary's own log line right before it


def canary(tag: str, node: str, image: str) -> dict:
    """A pod that runs the test actions once on one node, then ends. No root, no permissions."""
    actions = []
    for name, command in ATTACKS.items():
        actions.append(f"echo {START}{tag}-{name}")  # the starting shot for the reaction time
        actions.append(command.format(tag=f"{tag}-{name}"))
    actions.append(QUIET.format(tag=f"{tag}-quiet"))
    script = "; ".join(["sleep 1", *actions, "sleep 1", "exit 0"])
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": tag, "labels": {"app.kubernetes.io/managed-by": "clusterproof"}},
        "spec": {
            "restartPolicy": "Never",
            "activeDeadlineSeconds": RUN_LIMIT,  # a stuck canary stops itself
            "automountServiceAccountToken": False,
            "terminationGracePeriodSeconds": 0,
            "tolerations": [{"operator": "Exists"}],  # reserved nodes need testing the most
            "affinity": {
                "nodeAffinity": {
                    "requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [
                            {
                                "matchFields": [
                                    {"key": "metadata.name", "operator": "In", "values": [node]}
                                ]
                            }
                        ]
                    }
                }
            },
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "canary",
                    "image": image,
                    "command": ["sh", "-c", script],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {
                        "requests": {"cpu": "10m", "memory": "16Mi"},
                        "limits": {"cpu": "100m", "memory": "32Mi"},
                    },
                }
            ],
        },
    }


def interpret(seen: Observation) -> CheckResult:
    """Turn one node's observations into a verdict. No cluster needed."""
    base = {
        "check_id": CHECK_ID,
        "title": TITLE,
        "control": Control.RUNTIME_DETECTION,
        "scope": f"node/{seen.node}",
    }

    def result(verdict: Verdict, reason: str, control: str, passed: bool, **more) -> CheckResult:
        proof = PositiveControl(description=control, passed=passed)
        return CheckResult(**base, verdict=verdict, reason=reason, positive_control=proof, **more)

    if seen.falco_pod is None:
        why = f" Its taints keep Falco away: {', '.join(seen.taints)}." if seen.taints else ""
        return result(
            Verdict.FAILED,
            f"No Falco pod runs on this node, so nothing there is watched.{why}",
            f"The same query finds Falco on {seen.falco_elsewhere} other node(s)",
            True,
            fix=Fix(
                summary="Let Falco run on every node: tolerate every taint",
                snippet="# In Falco's Helm values\ntolerations:\n  - operator: Exists",
            ),
        )
    if seen.problem:
        return result(
            Verdict.INCONCLUSIVE,
            f"The test pod did not run on this node: {seen.problem}.",
            "The test pod ran on this node",
            False,
        )
    if seen.falco_down:
        return result(
            Verdict.FAILED,
            f"Falco's pod on this node is not working: {seen.falco_down}.",
            "The test pod ran on this node, so the node itself works",
            True,
            fix=Fix(
                summary="Find out why Falco stops here, then fix that",
                snippet=(
                    "# In Falco's namespace\n"
                    f"kubectl logs {seen.falco_pod} -c falco --previous --tail=50\n"
                    f"kubectl describe pod {seen.falco_pod}"
                ),
            ),
        )
    if not seen.log_readable:
        return result(
            Verdict.INCONCLUSIVE,
            "This account may not read Falco's log, so its alerts cannot be checked.",
            "Falco's log on this node can be read",
            False,
        )
    if seen.quiet_alert:
        return result(
            Verdict.INCONCLUSIVE,
            "Falco also alerted on an ordinary action, so its alerts prove nothing here.",
            "An ordinary action in the same pod raised no alert",
            False,
            evidence=[Evidence(kind="alert", summary="ordinary action", detail=seen.quiet_alert)],
        )
    reported = seen.alerts or {}
    evidence = [
        Evidence(
            kind="alert",
            summary=f"{name}: reported by {seen.falco_pod}",
            detail=line.partition(" ")[2][:1000],  # without the time the node put in front
        )
        for name, line in reported.items()
    ]
    missed = [name for name in ATTACKS if name not in reported]
    if missed and seen.blocked:
        return result(
            Verdict.FAILED,
            f"Falco reported {len(reported)} of {len(ATTACKS)} test attacks in time. One of its "
            "outputs hangs, and that holds back every alert, even in its own log.",
            "The test pod ran on this node, so there was something to report",
            True,
            evidence=[
                Evidence(kind="log", summary="Falco's own warning", detail=seen.blocked),
                *evidence,
            ],
            latency_ms=reaction_ms(seen.started or {}, reported),
            fix=Fix(
                summary="Repair or switch off the output that hangs; Falco's log names it",
                snippet=(
                    f"# In Falco's namespace\nkubectl logs {seen.falco_pod} -c falco --tail=50"
                ),
            ),
        )
    if reported:
        return result(
            Verdict.PROVEN,
            f"The node's own Falco reported {len(reported)} of {len(ATTACKS)} test attacks"
            + (f" (missed: {', '.join(missed)})." if missed else ".")
            + (" One of its outputs hung meanwhile, which delays alerts." if seen.blocked else ""),
            "An ordinary action in the same pod raised no alert",
            True,
            evidence=evidence,
            latency_ms=reaction_ms(seen.started or {}, reported),
        )
    if seen.others_reported:
        return result(
            Verdict.FAILED,
            f"Falco runs on this node but reported none of the {len(ATTACKS)} test attacks.",
            "Falco on another node reported the same kind of attack",
            True,
            fix=Fix(
                summary="Falco here is running but blind: read its log, then restart it",
                snippet=(
                    "# In Falco's namespace\n"
                    f"kubectl logs {seen.falco_pod} -c falco --tail=50\n"
                    f"kubectl delete pod {seen.falco_pod}   # its DaemonSet starts a fresh one"
                ),
            ),
        )
    return result(
        Verdict.INCONCLUSIVE,
        "No Falco pod anywhere logged a test attack: either detection is off everywhere, or Falco "
        "does not write alerts to its log (stdout_output).",
        "At least one Falco pod reported a test attack",
        False,
    )


def reaction_ms(started: dict[str, str], reported: dict[str, str]) -> float | None:
    """The slowest reaction. Both times were stamped by the same node on its own log lines."""

    def stamp(line: str) -> datetime:
        # Nanoseconds are more than datetime can hold; microseconds are plenty.
        return datetime.fromisoformat(re.sub(r"(\.\d{6})\d*Z$", r"\1+00:00", line.split(" ")[0]))

    try:
        taken = [
            stamp(reported[name]) - stamp(started[name]) for name in reported if name in started
        ]
    except ValueError:  # a log without times
        return None
    slowest = max((t.total_seconds() * 1000 for t in taken), default=-1)
    return round(slowest, 1) if slowest >= 0 else None


def _live_by_node(pods: list[dict]) -> dict[str, dict]:
    """The current Falco pod of each node. Pods being deleted, and the leftovers of finished or
    evicted ones, no longer watch anything, so they do not count."""
    return {
        pod["spec"]["nodeName"]: pod
        for pod in pods
        if pod["spec"].get("nodeName")
        and not pod["metadata"].get("deletionTimestamp")
        and pod["status"].get("phase") not in ("Succeeded", "Failed")
    }


def _down(pod: dict) -> str | None:
    """Why a Falco pod is not running, in Kubernetes' own words; None when it runs."""
    status = pod["status"]
    for container in status.get("containerStatuses") or []:
        if container["name"] == "falco":
            state = container.get("state") or {}
            if "running" in state:
                return None
            detail = state.get("waiting") or state.get("terminated") or {}
            return f"{detail.get('reason', 'stopped')}, restarted {container['restartCount']} times"
    return f"still starting ({status.get('phase', 'unknown')})"


def _problem(pod: dict | None) -> str | None:
    """Why a canary pod did not do its job; None when it did."""
    if pod is None:
        return "it disappeared"
    status = pod["status"]
    if status.get("phase") == "Succeeded":
        return None
    for container in status.get("containerStatuses") or []:
        waiting = (container.get("state") or {}).get("waiting") or {}
        if waiting.get("reason"):
            return f"{waiting['reason']} ({waiting.get('message', 'no details')[:150]})"
    for condition in status.get("conditions") or []:
        if condition["type"] == "PodScheduled" and condition["status"] == "False":
            return f"it could not be scheduled ({condition.get('message', '')[:150]})"
    return f"it ended as {status.get('phase', 'unknown')}"


def hangs(result: CheckResult) -> bool:
    """Does this result say that Falco is stuck on one of its outputs?"""
    return any(BLOCKED in (proof.detail or "") for proof in result.evidence)


def without_nodes(verdict: Verdict, reason: str) -> CheckResult:
    """A result for the whole cluster, when no single node could be tested."""
    return CheckResult(
        check_id=CHECK_ID,
        title=TITLE,
        control=Control.RUNTIME_DETECTION,
        verdict=verdict,
        reason=reason,
    )


def check(cluster: Cluster, image: str = IMAGE, namespace: str | None = None) -> list[CheckResult]:
    """Run one canary per node, read every Falco's log, clean up, and judge each node.

    The canaries run in a temporary namespace, or in `namespace` if one is given. That one must
    exist, and only the canaries are removed from it.
    """
    falco = _live_by_node(cluster.find_pods(SELECTOR, usually_in="falco"))
    if not falco:
        reason = f"No Falco pods found (looked for the label {SELECTOR})."
        return [without_nodes(Verdict.SKIPPED, reason)]
    nodes = cluster.nodes()
    run = f"clusterproof-{secrets.token_hex(4)}"
    tags = {node.name: f"{run}-{index}" for index, node in enumerate(nodes)}
    labels = {
        "app.kubernetes.io/managed-by": "clusterproof",
        "pod-security.kubernetes.io/enforce": "restricted",  # the strictest level, for our pods too
    }
    home = namespace or run
    if not namespace:
        created = cluster.create_namespace(run, labels)
        if not created.allowed:
            reason = f"The temporary namespace was refused: {why_twin_refused(created.message)}."
            return [without_nodes(Verdict.INCONCLUSIVE, reason)]
    started = time.monotonic()
    try:
        refused = {}
        for node in nodes:
            reply = cluster.create_pod(home, canary(tags[node.name], node.name, image))
            if not reply.allowed:
                refused[node.name] = why_twin_refused(reply.message)
        pods = _wait_for_canaries(cluster, home, run, len(nodes) - len(refused))
        logs = _listen(cluster, falco, tags, started)
        since = int(time.monotonic() - started) + 5
        shots = {tag: cluster.pod_log(home, tag, "canary", since) for tag in tags.values()}
    finally:
        if namespace:
            for tag in tags.values():
                cluster.delete_pod(namespace, tag)
        else:
            cluster.delete_namespace(run)

    attacks = [f"{tag}-{name}" for tag in tags.values() for name in ATTACKS]
    results = []
    for node in nodes:
        tag, log = tags[node.name], logs.get(node.name)
        elsewhere = [text for name, text in logs.items() if name != node.name and text]
        results.append(
            interpret(
                Observation(
                    node=node.name,
                    taints=node.taints,
                    falco_pod=falco[node.name]["metadata"]["name"] if node.name in falco else None,
                    falco_down=_down(falco[node.name]) if node.name in falco else None,
                    falco_elsewhere=len([name for name in falco if name != node.name]),
                    problem=refused.get(node.name) or _problem(pods.get(tag)),
                    log_readable=log is not None,
                    alerts={n: line for n in ATTACKS if (line := _find(log, f"{tag}-{n}"))},
                    quiet_alert=_find(log, f"{tag}-quiet"),
                    blocked=_find(log, BLOCKED),
                    started={
                        n: line for n in ATTACKS if (line := _find(shots[tag], f"{START}{tag}-{n}"))
                    },
                    others_reported=any(attack in text for attack in attacks for text in elsewhere),
                )
            )
        )
    return results


def _wait_for_canaries(
    cluster: Cluster, namespace: str, run: str, expected: int
) -> dict[str, dict]:
    """This run's canary pods by name, once all have ended or time is up."""
    deadline = time.monotonic() + RUN_LIMIT
    while True:
        found = {pod["metadata"]["name"]: pod for pod in cluster.pods(namespace=namespace)}
        pods = {name: pod for name, pod in found.items() if name.startswith(f"{run}-")}
        ended = [p for p in pods.values() if p["status"].get("phase") in ("Succeeded", "Failed")]
        if len(ended) >= expected or time.monotonic() > deadline:
            return pods
        time.sleep(1)


def _listen(
    cluster: Cluster, falco: dict[str, dict], tags: dict[str, str], started: float
) -> dict[str, str | None]:
    """Each Falco pod's log since the run began, once it holds its own node's test attacks."""
    deadline = time.monotonic() + LISTEN
    while True:
        since = int(time.monotonic() - started) + 5
        logs = {
            node: cluster.pod_log(
                pod["metadata"]["namespace"], pod["metadata"]["name"], "falco", since
            )
            for node, pod in falco.items()
        }
        complete = all(
            log is None or all(f"{tags[node]}-{name}" in log for name in ATTACKS)
            for node, log in logs.items()
            if node in tags
        )
        if complete or time.monotonic() > deadline:
            return logs
        time.sleep(1)


def _find(log: str | None, tag: str) -> str | None:
    """The first log line that carries the tag."""
    return next((line for line in (log or "").splitlines() if tag in line), None)
