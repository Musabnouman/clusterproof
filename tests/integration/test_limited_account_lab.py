"""deploy/limited-account.yaml: as good as an admin for ClusterProof, and little use to a thief."""

from pathlib import Path

import pytest

from .conftest import CONTEXT, check, kubectl, run
from .test_delivery_lab import SIDEKICK, receiver  # noqa: F401  (receiver is a fixture)
from .test_detection_lab import falco_repo, install  # noqa: F401  (falco_repo is a fixture)

DEPLOY = Path(__file__).parents[2] / "deploy"
FILES = [
    arg for name in ("", "-falco") for arg in ("-f", str(DEPLOY / f"limited-account{name}.yaml"))
]
LIMITED = "clusterproof"  # the kubeconfig context for the limited account
IMAGE = "docker.io/library/alpine:3.22"


@pytest.fixture(scope="module", autouse=True)
def account(falco_repo, receiver):  # noqa: F811
    install(*SIDEKICK)
    kubectl("apply", *FILES)
    kubectl("create", "namespace", "gt-guarded")
    label = "pod-security.kubernetes.io/enforce=baseline"
    kubectl("label", "namespace", "gt-guarded", label)
    token = kubectl("create", "token", "clusterproof", "--namespace", "clusterproof").strip()
    cluster = CONTEXT  # kind gives the cluster and the context the same name
    run("kubectl", "config", "set-credentials", LIMITED, f"--token={token}")
    run("kubectl", "config", "set-context", LIMITED, f"--cluster={cluster}", f"--user={LIMITED}")
    yield
    run("kubectl", "config", "delete-context", LIMITED)
    run("kubectl", "config", "delete-user", LIMITED)
    kubectl("delete", *FILES)
    kubectl("delete", "namespace", "gt-guarded", "--wait=false")


def test_it_gets_the_same_answers_as_an_admin(tmp_path) -> None:
    what = ("-n", "default", "-n", "gt-guarded", "--canaries", "--canary-image", IMAGE)
    admin = check(tmp_path, *what)
    limited = check(tmp_path, *what, "--canary-namespace", "clusterproof", context=LIMITED)
    assert {verdict["verdict"] for verdict in admin.values()} == {"proven", "failed"}
    assert ("detection/alert-delivery", "destination/webhook") in admin

    def answers(results: dict) -> dict:
        return {
            key: (result["verdict"], result["reason"], result["latency_ms"] is None)
            for key, result in results.items()
        }

    assert answers(limited) == answers(admin)
    assert kubectl("get", "pods", "-n", "clusterproof", "-o", "name") == ""


@pytest.mark.parametrize(
    ("where", "extra", "refused_by"),
    [
        ("default", (), "may only create pods as dry runs"),
        ("clusterproof", ("--privileged",), 'violates PodSecurity "restricted'),
    ],
)
def test_a_thief_cannot_run_what_they_want(where: str, extra: tuple, refused_by: str) -> None:
    pod = ("run", "gt-evil", f"--image={IMAGE}", "--namespace", where, *extra)
    attempt = run("kubectl", "--context", LIMITED, *pod)
    assert attempt.returncode != 0
    assert refused_by in attempt.stderr


@pytest.mark.parametrize(
    "question",
    [
        ("get", "secrets", "--all-namespaces"),
        ("list", "pods", "--all-namespaces"),
        ("delete", "namespaces"),
        ("create", "deployments", "--namespace", "clusterproof"),
        ("create", "pods", "--subresource=exec", "--namespace", "clusterproof"),
        ("create", "serviceaccounts", "--subresource=token", "--namespace", "clusterproof"),
    ],
    ids=" ".join,
)
def test_a_thief_may_not(question: tuple) -> None:
    def may(context: str) -> str:
        return run("kubectl", "--context", context, "auth", "can-i", *question).stdout.strip()

    assert (may(LIMITED), may(CONTEXT)) == ("no", "yes")  # the admin's yes shows we asked it right
