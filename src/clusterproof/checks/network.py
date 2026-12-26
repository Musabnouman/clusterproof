"""Do network policies really block traffic, on every node?

A NetworkPolicy is only a wish. A network plugin has to carry it out on each node, and some plugins
ignore policies without any error. So this check tries it: one pod per node opens two doors (ports),
and one pod per node keeps knocking on the doors of the next node. Then a policy forbids one door.

- Incoming traffic: the policy protects the pods with the doors. Judged for the node of the door.
- Outgoing traffic: the policy restrains the pods that knock. Judged for the node of the knocker.

The control test is part of every knock. The door that stays allowed must stay open, and a third
door, with nobody behind it, must be reported closed.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from clusterproof.answers import full_stop
from clusterproof.checks.camp import IMAGE, Camp, Refused, camp, problem, tiny_pod
from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:
    from clusterproof.cluster import Cluster

CHECKS = {
    "ingress": ("network/ingress-policy", "Network policies block incoming traffic"),
    "egress": ("network/egress-policy", "Network policies block outgoing traffic"),
}
ALLOWED, FORBIDDEN, EMPTY = "8080", "8081", "8082"  # the doors
FREE = {ALLOWED: "open", FORBIDDEN: "open", EMPTY: "closed"}  # what to see without a policy
BLOCKED = {ALLOWED: "open", FORBIDDEN: "closed", EMPTY: "closed"}  # and with one that works

START_LIMIT = 60  # seconds for the pods to start, including pulling the image
PATIENCE = 30  # seconds for a policy to take effect; the lab needs about 2
LOOK_BACK = 20  # seconds of log to read; a round takes about 2

DOORS = f"""
serve() {{ while :; do echo open | nc -l -p "$1"; done; }}
serve {ALLOWED} & serve {FORBIDDEN} & wait
"""
KNOCK = f"""
look() {{
  if nc -w 1 "$DOOR" "$1" </dev/null 2>/dev/null | grep -q open; then echo "$1 open"
  else echo "$1 closed"; fi
}}
while :; do look {ALLOWED}; look {FORBIDDEN}; look {EMPTY}; echo round; sleep 1; done
"""


@dataclass(frozen=True)
class Observation:
    """What was seen for one node and one direction; `interpret` needs nothing else."""

    node: str
    way: str  # "ingress" or "egress"
    problem: str | None = None  # why nothing could be tried
    before: dict[str, str] | None = None  # the doors without a policy
    during: dict[str, str] | None = None  # and with it


def last_round(log: str | None) -> dict[str, str] | None:
    """The doors as the knocking pod saw them in its last complete round."""
    rounds = re.split(r"^\S+ round$", log or "", flags=re.M)
    doors = dict(re.findall(r"^\S+ (\d+) (open|closed)$", rounds[-2], re.M)) if rounds[1:] else {}
    return doors or None


def interpret(seen: Observation) -> CheckResult:
    """Turn one node's observations into a verdict. No cluster needed."""
    check_id, title = CHECKS[seen.way]

    def result(verdict: Verdict, reason: str, control: str, passed: bool, **more) -> CheckResult:
        return CheckResult(
            check_id=check_id,
            title=title,
            control=Control.NETWORK,
            scope=f"node/{seen.node}",
            verdict=verdict,
            reason=reason,
            positive_control=PositiveControl(description=control, passed=passed),
            **more,
        )

    if seen.problem:
        started = "The test pods ran on this node"
        return result(Verdict.INCONCLUSIVE, full_stop(seen.problem), started, False)
    if seen.before is None or seen.during is None:
        return result(
            Verdict.INCONCLUSIVE,
            "What the test pods saw could not be read. That needs the right 'get pods/log'.",
            "The log of the test pod can be read",
            False,
        )
    if seen.before != FREE:
        return result(
            Verdict.INCONCLUSIVE,
            "The test pods could not reach each other even without the test policy, so something "
            "else is in the way: a stricter policy, or a broken network.",
            "Without the policy, the connection works",
            False,
        )
    if seen.during.get(ALLOWED) != "open":
        return result(
            Verdict.INCONCLUSIVE,
            "With the test policy, the connection that it allows stopped working too.",
            "The connection that the policy allows keeps working",
            False,
        )
    whose = "to" if seen.way == "ingress" else "from"
    evidence = [
        Evidence(
            kind="probe",
            summary=", ".join(f"port {port} {state}" for port, state in seen.during.items()),
            detail=f"The policy allows only port {ALLOWED}. Nobody listens on port {EMPTY}.",
        )
    ]
    if seen.during == BLOCKED:
        return result(
            Verdict.PROVEN,
            f"A forbidden connection {whose} a pod on this node was blocked.",
            "It worked before the policy, and an allowed connection kept working",
            True,
            evidence=evidence,
        )
    return result(
        Verdict.FAILED,
        f"The cluster accepted the policy, but the forbidden connection {whose} a pod on this node "
        "still gets through.",
        "The test can tell an open connection from a closed one",
        True,
        evidence=evidence,
        fix=Fix(
            summary="Nothing enforces network policies here. If all nodes fail, the network plugin "
            "does not support them or has that part switched off; if only some do, its pod is "
            "broken there",
            snippet=(
                "# Which network plugin runs on this node, and is it healthy?\n"
                "kubectl get pods --all-namespaces --output wide "
                f"--field-selector spec.nodeName={seen.node}"
            ),
        ),
    )


def without_nodes(verdict: Verdict, reason: str) -> list[CheckResult]:
    """Results for the whole cluster, when no single node could be tested."""
    return [
        CheckResult(
            check_id=check_id, title=title, control=Control.NETWORK, verdict=verdict, reason=reason
        )
        for check_id, title in CHECKS.values()
    ]


def check(
    cluster: Cluster,
    image: str = IMAGE,
    namespace: str | None = None,
    labels: dict[str, str] | None = None,
) -> list[CheckResult]:
    """Try both directions on every node, then clean up."""
    nodes = [node.name for node in cluster.nodes()]
    try:
        with camp(cluster, namespace, labels) as home:
            return [interpret(seen) for seen in _observe(home, nodes, image)]
    except Refused as error:
        return without_nodes(Verdict.INCONCLUSIVE, str(error))


def _observe(home: Camp, nodes: list[str], image: str) -> list[Observation]:
    doors = {node: f"{home.run}-door-{i}" for i, node in enumerate(nodes)}
    knockers = {node: f"{home.run}-knock-{i}" for i, node in enumerate(nodes)}
    trouble = _start(home, {n: tiny_pod(doors[n], n, image, DOORS, "door") for n in nodes})
    addresses = {
        node: pod["status"]["podIP"]
        for node, pod in ((n, home.pods().get(doors[n])) for n in nodes if n not in trouble)
        if pod
    }
    ready = [node for node in nodes if node in addresses]
    if not ready:
        return [Observation(n, way, problem=trouble.get(n)) for way in CHECKS for n in nodes]

    # Everyone knocks at the next node's doors, so that the traffic crosses from node to node.
    target = {node: ready[(ready.index(node) + 1) % len(ready)] for node in ready}
    pods = {
        node: tiny_pod(
            knockers[node], node, image, f"DOOR={addresses[target[node]]}{KNOCK}", "knock"
        )
        for node in ready
    }
    trouble |= _start(home, pods)
    knocking = {node: knockers[node] for node in ready if node not in trouble}

    before = _look(home, knocking, FREE, START_LIMIT)
    seen = []
    for way in CHECKS:
        refused = home.add_policy(f"{home.run}-{way}", _policy(way))
        during = {} if refused else _look(home, knocking, BLOCKED, PATIENCE)
        if not refused:
            home.remove_policy(f"{home.run}-{way}")
        for node in nodes:
            # Incoming traffic is judged at the door, outgoing traffic at the pod that knocks.
            knocker = (
                node if way == "egress" else next((n for n in ready if target[n] == node), None)
            )
            why = trouble.get(node) or trouble.get(knocker or "")
            if refused:
                why = why or f"The test policy was refused: {refused}"
            seen.append(
                Observation(node, way, why, before.get(knocker or ""), during.get(knocker or ""))
            )
        if way == "ingress":
            before = _look(home, knocking, FREE, PATIENCE)  # the door must be open again
    return seen


def _policy(way: str) -> dict:
    """Allow one door only, seen from the pods with the doors or from the pods that knock."""
    return {
        "podSelector": {
            "matchLabels": {"clusterproof/role": "door" if way == "ingress" else "knock"}
        },
        "policyTypes": [way.capitalize()],
        way: [{"ports": [{"port": int(ALLOWED), "protocol": "TCP"}]}],
    }


def _start(home: Camp, pods: dict[str, dict]) -> dict[str, str]:
    """Start one pod per node. Returns the nodes where that did not work, and why."""
    trouble = {}
    for node, pod in pods.items():
        if refused := home.start(pod):
            trouble[node] = f"A test pod was refused: {refused}"
    names = {pod["metadata"]["name"] for node, pod in pods.items() if node not in trouble}
    now = home.wait(names, lambda pod: problem(pod, "Running") is None, START_LIMIT)
    for node, pod in pods.items():
        if node not in trouble and (why := problem(now.get(pod["metadata"]["name"]), "Running")):
            trouble[node] = f"A test pod did not run on node {node}: {why}"
    return trouble


def _look(
    home: Camp, knocking: dict[str, str], hoped_for: dict[str, str], seconds: float
) -> dict[str, dict[str, str] | None]:
    """Each knocking pod's last round, once all saw what was hoped for, or when time is up."""
    deadline = time.monotonic() + seconds
    while True:
        rounds = {
            node: last_round(home.cluster.pod_log(home.namespace, pod, "knock", LOOK_BACK))
            for node, pod in knocking.items()
        }
        if all(seen == hoped_for for seen in rounds.values()) or time.monotonic() > deadline:
            return rounds
        time.sleep(1)
