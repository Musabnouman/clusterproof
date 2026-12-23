"""Network policies on a healthy network plugin, and on one that is frozen on a single node."""

import pytest

from .conftest import check, kubectl, run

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
