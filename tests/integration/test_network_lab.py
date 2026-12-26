"""Network policies on a healthy network plugin, and on one that is frozen on a single node."""

import subprocess
import sys
import time
from signal import SIGINT

import pytest

from .conftest import CONTEXT, KUBECONFIG, check, kubectl, run

NODES = ("control-plane", "worker", "worker2")
WAYS = ("ingress", "egress")


def traffic(tmp_path) -> dict[tuple[str, str], dict]:
    """Results by (node, direction)."""
    image = "docker.io/library/alpine:3.22"
    results = check(tmp_path, "-n", "kube-node-lease", "--canaries", "--canary-image", image)
    return {
        (scope.removeprefix("node/clusterproof-lab-"), name[len("network/") : -len("-policy")]): r
        for (name, scope), r in results.items()
        if name.startswith("network/")
    }


def signal(which: str) -> None:
    """Freeze (STOP) or thaw (CONT) the network plugin on the node 'worker'."""
    command = f"pgrep -x kindnetd | xargs -r kill -{which}"
    assert run("docker", "exec", "clusterproof-lab-worker", "sh", "-c", command).returncode == 0


def test_ctrl_c_in_the_middle_leaves_nothing_behind() -> None:
    def ours() -> str:
        label = "app.kubernetes.io/managed-by=clusterproof"
        return kubectl("get", "namespaces", "--selector", label, "--output", "name")

    def wait_until(done, seconds: float) -> None:
        deadline = time.monotonic() + seconds
        while not done():
            assert time.monotonic() < deadline
            time.sleep(0.2)

    wait_until(lambda: not ours(), 60)  # those of earlier tests are still being deleted
    command = [sys.executable, "-m", "clusterproof", "check", "--canaries"]
    process = subprocess.Popen([*command, "--kubeconfig", KUBECONFIG, "--context", CONTEXT])
    wait_until(ours, 60)
    for _ in range(3):  # people are impatient
        process.send_signal(SIGINT)
        time.sleep(0.2)
    assert process.wait(timeout=30) == 128 + SIGINT
    wait_until(lambda: not ours(), 60)


@pytest.fixture
def frozen_plugin():
    signal("STOP")
    yield
    signal("CONT")


def test_a_healthy_network_plugin_is_proven_everywhere(tmp_path) -> None:
    found = {key: result["verdict"] for key, result in traffic(tmp_path).items()}
    assert found == {(node, way): "proven" for node in NODES for way in WAYS}


def test_a_frozen_plugin_is_caught_on_its_node_although_it_is_running(
    frozen_plugin, tmp_path
) -> None:
    results = traffic(tmp_path)
    failed = {key for key, result in results.items() if result["verdict"] == "failed"}
    assert failed == {("worker", way) for way in WAYS}
    look = results["worker", "ingress"]["fix"]["snippet"].splitlines()[-1]
    [plugin] = [line for line in kubectl(*look.split()[1:]).splitlines() if " kindnet-" in line]
    assert plugin.split()[2:4] == ["1/1", "Running"]
