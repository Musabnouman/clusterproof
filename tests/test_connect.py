"""Which cluster and account `Cluster.connect` picks, and whether a namespace is really there."""

import pytest

from clusterproof import cluster
from clusterproof.answers import ClusterError
from clusterproof.cluster import Cluster

KUBECONFIG = """apiVersion: v1
kind: Config
current-context: prod
contexts:
  - {name: prod, context: {cluster: c, user: u}}
  - {name: test, context: {cluster: c, user: u}}
clusters: [{name: c, cluster: {server: "https://prod.example:6443"}}]
users: [{name: u, user: {token: not-a-real-token}}]
"""


@pytest.fixture
def in_a_pod(monkeypatch, tmp_path):
    """As in a pod: Kubernetes sets these variables, and there is no kubeconfig."""
    monkeypatch.setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
    monkeypatch.setenv("KUBERNETES_SERVICE_PORT", "443")
    missing = str(tmp_path / "missing.yaml")
    monkeypatch.setattr(cluster.kube_config, "KUBE_CONFIG_DEFAULT_LOCATION", missing)

    def load_incluster_config(client_configuration) -> None:
        client_configuration.host = "https://10.96.0.1:443"

    monkeypatch.setattr(cluster.config, "load_incluster_config", load_incluster_config)


def test_in_a_pod_the_pods_own_account_is_used(in_a_pod) -> None:
    assert Cluster.connect().context == "https://10.96.0.1:443"


def test_a_kubeconfig_wins_even_in_a_pod(in_a_pod, tmp_path) -> None:
    file = tmp_path / "config.yaml"
    file.write_text(KUBECONFIG, encoding="utf-8")
    assert Cluster.connect(file).context == "prod"
    assert Cluster.connect(file, "test").context == "test"


def test_a_named_context_is_never_replaced_by_the_pods_account(in_a_pod) -> None:
    with pytest.raises(ClusterError, match="kubeconfig"):
        Cluster.connect(context="prod")


def test_outside_a_pod_a_missing_kubeconfig_is_an_error(in_a_pod, monkeypatch) -> None:
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST")
    with pytest.raises(ClusterError, match="kubeconfig"):
        Cluster.connect()


def test_namespaces_that_are_being_deleted_are_told_apart(monkeypatch) -> None:
    # A run that starts right after another one sees the first one's own namespace disappear.
    leaving = {"name": "clusterproof-6d78cbd3", "deletionTimestamp": "2026-12-24T12:57:11Z"}
    answer = {"items": [{"metadata": {"name": "shop"}}, {"metadata": leaving}]}
    monkeypatch.setattr(Cluster, "_request", lambda self, *asked: (200, None, answer))
    assert Cluster(None, "prod").namespaces() == (["shop"], ["clusterproof-6d78cbd3"])


@pytest.mark.parametrize(("status", "there"), [(200, True), (404, False)])
def test_a_single_namespace_can_be_looked_up(status: int, there: bool, monkeypatch) -> None:
    asked = []
    monkeypatch.setattr(
        Cluster, "_request", lambda self, method, path: asked.append(path) or (status, None, {})
    )
    assert Cluster(None, "prod").exists("shop/../pods") is there
    assert asked == ["/api/v1/namespaces/shop%2F..%2Fpods"]  # a name never becomes another address


def test_not_being_allowed_to_look_is_not_an_answer(monkeypatch) -> None:
    monkeypatch.setattr(Cluster, "_request", lambda self, method, path: (403, None, {}))
    with pytest.raises(ClusterError, match="may not see whether the namespace 'shop' exists"):
        Cluster(None, "prod").exists("shop")
