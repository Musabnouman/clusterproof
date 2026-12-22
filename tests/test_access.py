"""The access check: its verdicts, and that it asks the right questions."""

import pytest

from clusterproof.checks import access
from clusterproof.checks.access import Controls, interpret, others_for
from clusterproof.cluster import Review
from clusterproof.model import Verdict

YES, NO = Review(True), Review(False)
SURE = Controls(admin=YES, nobody=NO)

# Answers recorded from a real API server (Kubernetes 1.36.4).
CLUSTER_WIDE = Review(
    True,
    'RBAC: allowed by ClusterRoleBinding "legacy-admin" of ClusterRole "secret-reader" '
    'to ServiceAccount "default/shop"',
)
IN_PAY = Review(
    True,
    'RBAC: allowed by RoleBinding "shop-reads-pay/gt-pay" of ClusterRole "secret-reader" '
    'to ServiceAccount "default/gt-shop"',
)


def test_no_grant_is_proof() -> None:
    result = interpret("shop", {}, 3, SURE)
    assert result.verdict is Verdict.PROVEN
    assert "in 3 other namespaces" in result.reason


def test_a_cluster_wide_grant_is_named_with_its_fix() -> None:
    result = interpret("shop", {"": CLUSTER_WIDE}, 3, SURE)
    assert result.verdict is Verdict.FAILED
    assert "every Secret in the cluster" in result.reason
    assert result.decided_by == "ClusterRoleBinding legacy-admin"
    assert "kubectl delete clusterrolebinding legacy-admin\n" in result.fix.snippet


def test_a_grant_in_another_namespace_is_found_and_fixed_there() -> None:
    result = interpret("gt-shop", {"gt-pay": IN_PAY}, 3, SURE)
    assert "all Secrets in gt-pay" in result.reason
    assert "kubectl delete rolebinding shop-reads-pay --namespace gt-pay\n" in result.fix.snippet


def test_a_yes_without_a_named_grant_still_fails() -> None:
    # Cloud clusters can answer through an authorizer of their own, with its own wording.
    result = interpret("shop", {"": Review(True, "granted by the cloud")}, 3, SURE)
    assert result.verdict is Verdict.FAILED
    assert "granted by the cloud" in result.fix.snippet


@pytest.mark.parametrize(
    ("sure", "words"),
    [
        (Controls(admin=None, nobody=None), "may not ask"),
        (Controls(admin=YES, nobody=YES), "RBAC"),  # access control is switched off
        (Controls(admin=NO, nobody=NO), "administrators"),
    ],
)
def test_untrustworthy_answers_prove_nothing(sure: Controls, words: str) -> None:
    result = interpret("shop", {"": CLUSTER_WIDE}, 3, sure)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert words in result.reason


class FakeCluster:
    """Says yes to the given (verb, namespace) pairs and remembers every question."""

    def __init__(self, *granted: tuple[str, str]) -> None:
        self.granted, self.asked = granted, []

    def review(self, user, groups, verb, resource, namespace) -> Review:
        self.asked.append((user, groups, verb, namespace))
        return IN_PAY if (verb, namespace) in self.granted else NO


def test_every_place_and_both_verbs_are_asked_about() -> None:
    cluster = FakeCluster()
    assert access.check(cluster, "shop", ["kube-system", "pay"], SURE).verdict is Verdict.PROVEN
    assert {(verb, place) for _, _, verb, place in cluster.asked} == {
        (verb, place) for verb in ("list", "get") for place in ("", "shop", "kube-system", "pay")
    }
    user, groups, *_ = cluster.asked[0]
    assert user == "system:serviceaccount:shop:default"
    assert set(groups) == {
        "system:serviceaccounts",
        "system:serviceaccounts:shop",
        "system:authenticated",
    }


def test_reading_single_secrets_by_name_counts_too() -> None:
    result = access.check(FakeCluster(("get", "pay")), "shop", ["pay"], SURE)
    assert result.verdict is Verdict.FAILED


def test_nothing_is_asked_when_answers_cannot_be_trusted() -> None:
    cluster = FakeCluster()
    access.check(cluster, "shop", ["pay"], Controls(admin=YES, nobody=YES))
    assert cluster.asked == []


def test_large_clusters_ask_only_about_kube_system_besides_their_own() -> None:
    assert others_for("shop", ["pay", "shop"]) == ["kube-system", "pay"]
    many = [f"team-{n}" for n in range(access.CROSS_LIMIT + 1)]
    assert others_for("team-0", many) == ["kube-system"]
