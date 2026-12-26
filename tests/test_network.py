"""The network check: its verdicts, which node gets the blame, and that it cleans up."""

import re

import pytest

from clusterproof.answers import Node, Reply
from clusterproof.checks import camp, network
from clusterproof.checks.network import BLOCKED, CHECKS, FREE, Observation, interpret, last_round
from clusterproof.model import Verdict

ALL_OPEN = {**FREE, "8082": "open"}
ALL_CLOSED = dict.fromkeys(FREE, "closed")


def round_of(doors: dict[str, str]) -> str:
    """A round as the knocking pod prints it, with the time the node puts in front."""
    lines = [*(f"{port} {state}" for port, state in doors.items()), "round"]
    return "".join(f"2026-12-23T15:01:02.123456789Z {line}\n" for line in lines)


def test_only_complete_rounds_are_read() -> None:
    unfinished = "2026-12-23T15:01:05.123456789Z 8080 closed\n"
    assert last_round(round_of(FREE) + round_of(BLOCKED) + unfinished) == BLOCKED
    assert last_round(unfinished) is None
    assert last_round("") is None
    assert last_round(None) is None


@pytest.mark.parametrize("way", CHECKS)
@pytest.mark.parametrize(
    ("facts", "verdict", "words"),
    [
        ({}, Verdict.PROVEN, "was blocked"),
        ({"during": FREE}, Verdict.FAILED, "still gets through"),
        ({"during": ALL_CLOSED}, Verdict.INCONCLUSIVE, "stopped working too"),
        ({"before": None}, Verdict.INCONCLUSIVE, "could not be read"),
        ({"during": None}, Verdict.INCONCLUSIVE, "could not be read"),
        ({"before": ALL_CLOSED}, Verdict.INCONCLUSIVE, "even without the test policy"),
        ({"before": ALL_OPEN, "during": ALL_OPEN}, Verdict.INCONCLUSIVE, "even without"),
        ({"problem": "A test pod was refused: quota"}, Verdict.INCONCLUSIVE, "quota"),
    ],
)
def test_verdict_for_what_was_seen(way: str, facts: dict, verdict: Verdict, words: str) -> None:
    healthy = {"node": "a", "way": way, "before": FREE, "during": BLOCKED}
    result = interpret(Observation(**{**healthy, **facts}))
    assert result.verdict is verdict
    assert words in result.reason
    assert result.check_id == CHECKS[way][0]
    assert (result.fix is not None) == (verdict is Verdict.FAILED)


def selects(policy: dict, pod: dict) -> bool:
    return policy["podSelector"]["matchLabels"].items() <= pod["metadata"]["labels"].items()


def allows(policy: dict, port: str) -> bool:
    [way] = policy["policyTypes"]
    return any(int(port) == p["port"] for rule in policy[way.lower()] for p in rule["ports"])


class FakeCluster:
    """A few nodes and a network that follows the rules: a policy affects only the pods it selects,
    and allows only the ports it lists. In the places listed as broken it does nothing."""

    def __init__(self, *broken: tuple[str, str], crash: bool = False, nodes: str = "abc") -> None:
        self.broken, self.crash, self.names = set(broken), crash, nodes
        self.made, self.policies, self.deleted = {}, {}, []

    def nodes(self) -> list[Node]:
        return [Node(name, ()) for name in self.names]

    def create_namespace(self, name: str, labels: dict) -> Reply:
        return Reply(allowed=True, status=201)

    def create_pod(self, namespace: str, manifest: dict) -> Reply:
        self.made[manifest["metadata"]["name"]] = manifest
        return Reply(allowed=True, status=201)

    def pods(self, selector: str = "", namespace: str | None = None) -> list[dict]:
        return [
            {
                "metadata": {"name": name},
                "status": {"phase": "Running", "podIP": f"10.0.0.{self.node_of(name)}"},
            }
            for name in self.made
        ]

    def node_of(self, pod: str) -> str:
        spec = self.made[pod]["spec"]["affinity"]["nodeAffinity"]
        [term] = spec["requiredDuringSchedulingIgnoredDuringExecution"]["nodeSelectorTerms"]
        return term["matchFields"][0]["values"][0]

    def create_network_policy(self, namespace: str, name: str, spec: dict) -> Reply:
        self.policies[name] = spec
        return Reply(allowed=True, status=201)

    def delete_network_policy(self, namespace: str, name: str) -> None:
        self.policies.pop(name, None)

    def pod_log(self, namespace: str, pod: str, container: str, since: int) -> str:
        if self.crash:
            raise RuntimeError("the connection broke")
        door = self.door_of(pod)
        return round_of({port: self.try_port(pod, door, port) for port in FREE})

    def door_of(self, knocker: str) -> str:
        """The pod at whose address this one knocks."""
        script = self.made[knocker]["spec"]["containers"][0]["command"][-1]
        node = re.search(r"DOOR=10\.0\.0\.(\w)", script)[1]
        [door] = [n for n in self.made if "-door-" in n and self.node_of(n) == node]
        return door

    def try_port(self, knocker: str, door: str, port: str) -> str:
        script = self.made[door]["spec"]["containers"][0]["command"][-1]
        if f"serve {port} &" not in script:
            return "closed"  # nobody listens
        for policy in self.policies.values():
            [way] = policy["policyTypes"]
            pod = door if way == "Ingress" else knocker
            enforced = (self.node_of(pod), way.lower()) not in self.broken
            if enforced and selects(policy, self.made[pod]) and not allows(policy, port):
                return "closed"
        return "open"

    def delete_pod(self, namespace: str, name: str) -> None:
        self.deleted.append(name)

    def delete_namespace(self, name: str) -> None:
        self.deleted.append(name)


class Clock:
    """Stands in for the time module: sleeping moves it forward at once."""

    now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def fast_clock(monkeypatch) -> None:
    for module in (camp, network):
        monkeypatch.setattr(module, "time", Clock())


def verdicts(cluster: FakeCluster, namespace: str | None = None) -> dict[tuple, Verdict]:
    results = network.check(cluster, "busybox", namespace)
    return {
        (r.scope.removeprefix("node/"), r.check_id.split("/")[1][:-7]): r.verdict for r in results
    }


def test_a_working_plugin_is_proven_on_every_node_in_both_directions() -> None:
    cluster = FakeCluster()
    assert verdicts(cluster) == {
        (node, way): Verdict.PROVEN for node in "abc" for way in ("ingress", "egress")
    }
    assert cluster.policies == {}
    assert len(cluster.deleted) == 1  # the temporary namespace, with everything in it


@pytest.mark.parametrize("broken", [("b", "ingress"), ("c", "egress")])
def test_the_node_that_does_not_enforce_gets_the_blame(broken: tuple[str, str]) -> None:
    found = verdicts(FakeCluster(broken))
    assert found.pop(broken) is Verdict.FAILED
    assert set(found.values()) == {Verdict.PROVEN}


def test_the_traffic_crosses_from_node_to_node() -> None:
    cluster = FakeCluster()
    verdicts(cluster)
    knockers = [name for name in cluster.made if "-knock-" in name]
    ways = {(cluster.node_of(name), cluster.node_of(cluster.door_of(name))) for name in knockers}
    assert ways == {("a", "b"), ("b", "c"), ("c", "a")}


def test_a_single_node_is_tested_too() -> None:
    found = verdicts(FakeCluster(nodes="a"))
    assert found == {("a", way): Verdict.PROVEN for way in ("ingress", "egress")}


@pytest.mark.parametrize(
    ("refused", "without_a_verdict"),
    [
        # No pod with doors on b: nothing can be said about b, and the others knock past it.
        ("door", {("b", "ingress"), ("b", "egress")}),
        # No knocking pod on b: nothing about traffic from b, nor about traffic to c, its target.
        ("knock", {("b", "ingress"), ("b", "egress"), ("c", "ingress")}),
    ],
)
def test_where_a_test_pod_is_refused_nothing_is_claimed(
    refused: str, without_a_verdict: set, monkeypatch
) -> None:
    cluster = FakeCluster()
    create = cluster.create_pod

    def refuse_on_b(namespace: str, manifest: dict) -> Reply:
        reply = create(namespace, manifest)
        name = manifest["metadata"]["name"]
        if cluster.node_of(name) != "b" or f"-{refused}-" not in name:
            return reply
        del cluster.made[name]
        return Reply(allowed=False, status=403, message="exceeded quota: full")

    monkeypatch.setattr(cluster, "create_pod", refuse_on_b)
    results = network.check(cluster, "busybox")
    unclear = [r for r in results if r.verdict is Verdict.INCONCLUSIVE]
    assert {
        (r.scope.removeprefix("node/"), r.check_id.split("/")[1][:-7]) for r in unclear
    } == without_a_verdict
    assert all("A test pod was refused" in r.reason for r in unclear)
    assert {r.verdict for r in results if r not in unclear} == {Verdict.PROVEN}


def test_a_refused_namespace_is_reported(monkeypatch) -> None:
    cluster = FakeCluster()
    refuse = Reply(allowed=False, status=403, message="namespaces is forbidden")
    monkeypatch.setattr(cluster, "create_namespace", lambda *args: refuse)
    results = network.check(cluster, "busybox")
    assert {r.check_id for r in results} == {check_id for check_id, _ in CHECKS.values()}
    assert {r.verdict for r in results} == {Verdict.INCONCLUSIVE}
    assert all("temporary namespace was refused" in r.reason for r in results)


def test_a_refused_policy_proves_nothing(monkeypatch) -> None:
    cluster = FakeCluster()
    refuse = Reply(allowed=False, status=403, message="networkpolicies is forbidden")
    monkeypatch.setattr(cluster, "create_network_policy", lambda *args: refuse)
    assert set(verdicts(cluster).values()) == {Verdict.INCONCLUSIVE}


def test_in_a_given_namespace_only_our_things_are_removed(monkeypatch) -> None:
    cluster = FakeCluster()

    def refuse(*args):
        raise AssertionError("the given namespace must be left alone")

    monkeypatch.setattr(cluster, "create_namespace", refuse)
    monkeypatch.setattr(cluster, "delete_namespace", refuse)
    verdicts(cluster, namespace="clusterproof")
    assert sorted(cluster.deleted) == sorted(cluster.made)
    assert cluster.policies == {}


def test_everything_is_removed_even_when_the_check_breaks() -> None:
    cluster = FakeCluster(crash=True)
    with pytest.raises(RuntimeError):
        network.check(cluster, "busybox")
    assert len(cluster.deleted) == 1
