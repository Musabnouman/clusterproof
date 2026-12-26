"""The detection check: its verdicts, its canary pods, and that it always cleans up."""

import json
import re

import pytest

from clusterproof.answers import Node, NotAllowed, Reply
from clusterproof.checks import camp, detection
from clusterproof.checks.detection import ATTACKS, Observation, canary, interpret
from clusterproof.cluster import Cluster
from clusterproof.model import Verdict

# A real alert line from Falco 0.45.2 with its default text output, recorded in the lab.
ALERT = (
    "10:53:59.126653295: Warning Netcat runs inside container that allows remote code execution | "
    "evt_type=execve user=<NA> user_uid=65532 process=nc proc_exepath=/bin/busybox parent=sh "
    "command=nc -w 1 127.0.0.1 9 -e /bin/true {tag} terminal=0 container_id=ad6eb5ea88"
)

# Recorded from a Falco whose link to Falcosidekick was cut.
STUCK = 'Wed Dec 23 14:42:19 2026: "http" output timeout, all output channels are blocked'
# Recorded from a Falco whose Falcosidekick had no running pod.
REFUSED = "Wed Dec 23 16:58:07 2026: libcurl failed to perform call: Couldn't connect to server"


def log_of(script: str, noisy: bool = False) -> str:
    """What Falco logs about this script: 250 ms after each attack, stamped by the node."""
    attacks = [c for c in script.split("; ") if c.startswith(("nc", "find", "cp"))]
    attacks += [c for c in script.split("; ") if noisy and c.startswith("cat")]
    return "\n".join(
        f"2026-12-23T14:28:06.250000001Z {ALERT.format(tag=command)}" for command in attacks
    )


def own_log_of(script: str) -> str:
    """What the canary itself prints."""
    shots = [c.removeprefix("echo ") for c in script.split("; ") if c.startswith("echo ")]
    return "\n".join(f"2026-12-23T14:28:06.000000001Z {shot}" for shot in shots)


def script_of(manifest: dict) -> str:
    return manifest["spec"]["containers"][0]["command"][-1]


def seen(**changes) -> Observation:
    """A healthy node where Falco reported both attacks, with some facts changed."""
    healthy = {
        "node": "worker",
        "falco_pod": "falco-abc",
        "falco_elsewhere": 2,
        "alerts": {name: ALERT.format(tag=name) for name in ATTACKS},
        "others_reported": True,
    }
    return Observation(**{**healthy, **changes})


@pytest.mark.parametrize(
    ("changes", "verdict", "words"),
    [
        ({}, Verdict.PROVEN, "reported 3 of 3"),
        ({"alerts": {"keys": "line"}}, Verdict.PROVEN, "missed: netcat"),
        ({"falco_pod": None, "taints": ("dedicated=gpu:NoSchedule",)}, Verdict.FAILED, "gpu"),
        ({"falco_down": "CrashLoopBackOff, restarted 2 times"}, Verdict.FAILED, "CrashLoopBackOff"),
        ({"alerts": {}}, Verdict.FAILED, "reported none"),
        ({"alerts": {}, "others_reported": False}, Verdict.INCONCLUSIVE, "stdout_output"),
        ({"quiet_alert": "line"}, Verdict.INCONCLUSIVE, "ordinary action"),
        ({"log_readable": False}, Verdict.INCONCLUSIVE, "get pods/log"),
        ({"problem": "ErrImagePull (no such image)"}, Verdict.INCONCLUSIVE, "ErrImagePull"),
        ({"alerts": {"netcat": "line"}, "held_up": STUCK}, Verdict.FAILED, "1 of 3"),
        ({"alerts": {}, "held_up": STUCK}, Verdict.FAILED, "holds back every alert"),
        ({"alerts": {}, "held_up": REFUSED}, Verdict.FAILED, "holds back every alert"),
        ({"held_up": REFUSED}, Verdict.PROVEN, "delays alerts"),
        # The last attack was reported, so the first one is not waiting: Falco has no rule for it.
        (
            {"alerts": {"keys": "line", "dropped": "line"}, "held_up": REFUSED},
            Verdict.PROVEN,
            "missed: netcat",
        ),
    ],
)
def test_verdict_for_what_was_seen(changes: dict, verdict: Verdict, words: str) -> None:
    result = interpret(seen(**changes))
    assert result.verdict is verdict
    assert words in result.reason
    assert (result.fix is not None) == (verdict is Verdict.FAILED)


def test_a_canary_needs_no_root_and_reaches_reserved_nodes() -> None:
    pod = canary("run-1", "gpu-1", "busybox")
    spec, container = pod["spec"], pod["spec"]["containers"][0]
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert container["securityContext"]["allowPrivilegeEscalation"] is False
    assert spec["automountServiceAccountToken"] is False
    assert spec["tolerations"] == [{"operator": "Exists"}]
    assert "gpu-1" in json.dumps(spec["affinity"])
    assert spec["activeDeadlineSeconds"] <= camp.LIFETIME


def test_every_test_action_carries_its_own_tag() -> None:
    script = canary("run-1", "n", "busybox")["spec"]["containers"][0]["command"][-1]
    assert set(re.findall(r"run-1-(\w+)", script)) == {*ATTACKS, "quiet"}


def test_the_reaction_time_is_the_slowest_one_and_never_a_guess() -> None:
    def at(seconds: str) -> str:
        return f"2026-12-23T14:28:{seconds}Z some text"

    started = {"netcat": at("06.100000001"), "keys": at("06.200000001")}
    reported = {"netcat": at("06.350000001"), "keys": at("06.900000001")}
    assert detection.reaction_ms(started, reported) == 700
    assert detection.reaction_ms({}, reported) is None  # the canary's own log was not readable
    assert detection.reaction_ms(started, {"netcat": "no time here"}) is None
    assert detection.reaction_ms(started, {"netcat": at("05.000000001")}) is None  # impossible


def falco_pod(node: str, **changes) -> dict:
    pod = {
        "metadata": {"name": f"falco-{node}", "namespace": "falco"},
        "spec": {"nodeName": node},
        "status": {
            "phase": "Running",
            "containerStatuses": [{"name": "falco", "restartCount": 0, "state": {"running": {}}}],
        },
    }
    for part, values in changes.items():
        pod[part].update(values)
    return pod


def test_pods_on_their_way_out_do_not_count_as_falco() -> None:
    pods = [
        falco_pod("a"),
        falco_pod("b", metadata={"deletionTimestamp": "2026-12-22T10:00:00Z"}),
        falco_pod("c", status={"phase": "Failed", "reason": "Evicted"}),
    ]
    assert set(detection._live_by_node(pods)) == {"a"}


def test_a_crashing_falco_is_described_in_kubernetes_words() -> None:
    waiting = {"waiting": {"reason": "CrashLoopBackOff"}}
    status = {"containerStatuses": [{"name": "falco", "restartCount": 2, "state": waiting}]}
    assert detection._down(falco_pod("a", status=status)) == "CrashLoopBackOff, restarted 2 times"
    assert detection._down(falco_pod("a")) is None


class FakeCluster:
    """Two nodes; Falco runs on the first and reports what runs there."""

    def __init__(self, crash: bool = False) -> None:
        self.crash, self.created, self.deleted = crash, [], []

    def nodes(self) -> list[Node]:
        return [Node("one", ()), Node("two", ("dedicated=gpu:NoSchedule",))]

    find_pods = Cluster.find_pods

    def pods(self, selector: str = "", namespace: str | None = None) -> list[dict]:
        if selector:
            return [falco_pod("one")]
        names = [m["metadata"]["name"] for m in self.created]
        return [{"metadata": {"name": n}, "status": {"phase": "Succeeded"}} for n in names]

    def create_namespace(self, name: str, labels: dict) -> Reply:
        assert labels["pod-security.kubernetes.io/enforce"] == "restricted"
        return Reply(allowed=True, status=201)

    def create_pod(self, namespace: str, manifest: dict) -> Reply:
        self.created.append(manifest)
        return Reply(allowed=True, status=201)

    def pod_log(self, namespace: str, pod: str, container: str, since: int) -> str:
        if self.crash:
            raise RuntimeError("the connection broke")
        if container == "canary":
            return self.canary_log(pod)
        return log_of(script_of(self.created[0]))

    def last_log_line(self, namespace: str, pod: str, container: str) -> str:
        return "2026-12-23T14:40:00Z Opening 'syscall' source with modern BPF probe."

    def canary_log(self, pod: str) -> str | None:
        """None for a pod that does not exist, like the real one."""
        logs = {m["metadata"]["name"]: own_log_of(script_of(m)) for m in self.created}
        return logs.get(pod)

    def delete_namespace(self, name: str) -> None:
        self.deleted.append(name)

    def delete_pod(self, namespace: str, name: str) -> None:
        self.deleted.append(f"{namespace}/{name}")


class Clock:
    """Stands in for the time module: sleeping moves it forward at once."""

    now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def fast_clock(monkeypatch) -> None:
    for module in (camp, detection):
        monkeypatch.setattr(module, "time", Clock())


def test_check_judges_each_node_and_removes_its_namespace() -> None:
    cluster = FakeCluster()
    results = {r.scope: r for r in detection.check(cluster)}
    assert results["node/one"].verdict is Verdict.PROVEN
    assert results["node/one"].latency_ms == 250
    assert results["node/two"].verdict is Verdict.FAILED
    assert len(cluster.deleted) == 1


def test_the_namespace_is_removed_even_when_the_check_breaks() -> None:
    cluster = FakeCluster(crash=True)
    with pytest.raises(RuntimeError):
        detection.check(cluster)
    assert len(cluster.deleted) == 1


def test_without_falco_the_check_is_skipped(monkeypatch) -> None:
    cluster = FakeCluster()
    monkeypatch.setattr(cluster, "pods", lambda *args, **kwargs: [])
    assert [r.verdict for r in detection.check(cluster)] == [Verdict.SKIPPED]
    assert cluster.created == []


class SharedKernel(FakeCluster):
    """Falco runs on both nodes, as in kind, where every Falco sees every node's processes. The one
    on node two is frozen and silent, although node one's Falco reports node two's canary."""

    noisy = False

    def pods(self, selector: str = "", namespace: str | None = None) -> list[dict]:
        if selector:
            return [falco_pod("one"), falco_pod("two")]
        return super().pods(selector, namespace)

    def pod_log(self, namespace: str, pod: str, container: str, since: int) -> str:
        if container == "canary":
            return self.canary_log(pod)
        if pod == "falco-two":
            return ""
        return "\n".join(log_of(script_of(m), self.noisy) for m in self.created)


def test_a_falco_that_was_stuck_before_the_run_is_recognized(monkeypatch) -> None:
    cluster = SharedKernel()  # nothing new in the log of falco-two
    last_words = {"falco-two": f"2026-12-23T14:42:19Z {STUCK}"}
    monkeypatch.setattr(cluster, "last_log_line", lambda ns, pod, container: last_words.get(pod))
    results = {r.scope: r for r in detection.check(cluster)}
    assert results["node/one"].verdict is Verdict.PROVEN
    assert "holds back every alert" in results["node/two"].reason
    assert "14:42:19" in results["node/two"].evidence[0].detail  # since when


def test_only_the_falco_on_the_same_node_counts() -> None:
    results = {r.scope: r for r in detection.check(SharedKernel())}
    assert results["node/one"].verdict is Verdict.PROVEN
    assert results["node/two"].verdict is Verdict.FAILED
    assert "reported none" in results["node/two"].reason


def test_a_falco_that_alerts_on_everything_proves_nothing(monkeypatch) -> None:
    monkeypatch.setattr(SharedKernel, "noisy", True)
    results = {r.scope: r for r in detection.check(SharedKernel())}
    assert results["node/one"].verdict is Verdict.INCONCLUSIVE


def test_a_refused_canary_proves_nothing(monkeypatch) -> None:
    refusal = Reply(allowed=False, status=403, message="exceeded quota: full")
    monkeypatch.setattr(SharedKernel, "create_pod", lambda *args: refusal)
    for result in detection.check(SharedKernel()):
        assert result.verdict is Verdict.INCONCLUSIVE
        assert "quota" in result.reason


def test_logs_that_may_not_be_read_are_given_up_soon(monkeypatch) -> None:
    cluster = FakeCluster()
    monkeypatch.setattr(cluster, "pod_log", lambda *args: None)
    result = detection.check(cluster)[0]
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "get pods/log" in result.reason
    assert detection.time.now < 10


def test_extra_labels_reach_the_canaries_and_their_namespace(monkeypatch) -> None:
    cluster, seen = FakeCluster(), []
    create = cluster.create_namespace
    monkeypatch.setattr(
        cluster,
        "create_namespace",
        lambda name, labels: seen.append(labels) or create(name, labels),
    )
    detection.check(cluster, labels={"team": "web", "clusterproof/role": "mine"})
    seen += [manifest["metadata"]["labels"] for manifest in cluster.created]
    assert [labels["team"] for labels in seen] == ["web"] * 3
    assert seen[1]["clusterproof/role"] == "canary"  # the checks need their own


def test_in_a_given_namespace_only_the_canaries_are_removed(monkeypatch) -> None:
    cluster = FakeCluster()

    def refuse(*args):
        raise AssertionError("the given namespace must be left alone")

    monkeypatch.setattr(cluster, "create_namespace", refuse)
    monkeypatch.setattr(cluster, "delete_namespace", refuse)
    results = {r.scope: r.verdict for r in detection.check(cluster, namespace="clusterproof")}
    assert results == {"node/one": Verdict.PROVEN, "node/two": Verdict.FAILED}
    names = [manifest["metadata"]["name"] for manifest in cluster.created]
    assert sorted(cluster.deleted) == sorted(f"clusterproof/{name}" for name in names)


def test_a_limited_account_still_finds_falco_in_its_usual_namespace(monkeypatch) -> None:
    cluster = FakeCluster()
    everything = cluster.pods

    def limited(selector: str = "", namespace: str | None = None) -> list[dict]:
        if namespace is None:
            raise NotAllowed("this account may not list pods")
        assert not selector or namespace == "falco"
        return everything(selector, namespace)

    monkeypatch.setattr(cluster, "pods", limited)
    assert detection.check(cluster)[0].verdict is Verdict.PROVEN
