"""The access check: its verdicts, and that it asks the right questions."""

import pytest

from clusterproof.checks import access
from clusterproof.checks.access import Controls, check_strangers, interpret, others_for
from clusterproof.cluster import Review
from clusterproof.model import CheckResult, Verdict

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
    """Says yes to the given "verb resource" and namespace pairs, for one user or for everyone, and
    remembers every question."""

    def __init__(self, *granted: tuple[str, str], user: str | None = None) -> None:
        self.granted, self.user, self.asked = granted, user, []

    def review(self, user, groups, verb, resource, namespace, subresource="", group="") -> Review:
        what = f"{verb} {resource}" + (f"/{subresource}" if subresource else "")
        self.asked.append((user, groups, what, namespace))
        yes = (what, namespace) in self.granted and self.user in (None, user)
        return IN_PAY if yes else NO


def secrets(cluster: FakeCluster, others: list[str], sure: Controls = SURE) -> CheckResult:
    return access.check(cluster, "shop", others, sure)[0]


def power(cluster: FakeCluster, sure: Controls = SURE) -> CheckResult:
    return access.check(cluster, "shop", [], sure)[1]


def test_every_place_and_both_verbs_are_asked_about() -> None:
    cluster = FakeCluster()
    assert secrets(cluster, ["kube-system", "pay"]).verdict is Verdict.PROVEN
    assert {(what, place) for _, _, what, place in cluster.asked if "secrets" in what} == {
        (f"{verb} secrets", place)
        for verb in ("list", "get")
        for place in ("", "shop", "kube-system", "pay")
    }
    user, groups, *_ = cluster.asked[0]
    assert user == "system:serviceaccount:shop:default"
    assert set(groups) == {
        "system:serviceaccounts",
        "system:serviceaccounts:shop",
        "system:authenticated",
    }


def test_reading_single_secrets_by_name_counts_too() -> None:
    assert secrets(FakeCluster(("get secrets", "pay")), ["pay"]).verdict is Verdict.FAILED


def test_nothing_is_asked_when_answers_cannot_be_trusted() -> None:
    cluster, doubt = FakeCluster(), Controls(admin=YES, nobody=YES)
    results = [secrets(cluster, ["pay"], doubt), power(cluster, doubt)]
    results.append(check_strangers(cluster, ["shop"], doubt))
    assert {result.verdict for result in results} == {Verdict.INCONCLUSIVE}
    assert cluster.asked == []


@pytest.mark.parametrize(
    ("what", "words"),
    [
        ("create pods", "start pods"),
        ("create pods/exec", "run commands in other pods"),
        ("create serviceaccounts/token", "get a token"),
        ("impersonate serviceaccounts", "act as any other account"),
        ("bind clusterroles", "hand out any role"),
        ("escalate roles", "widen its own role"),
    ],
)
def test_each_way_to_more_rights_is_found(what: str, words: str) -> None:
    result = power(FakeCluster((what, "shop")))
    assert result.verdict is Verdict.FAILED
    assert f"in this namespace: {words}" in result.reason
    assert "whole cluster" not in result.reason
    assert "kubectl delete rolebinding" in result.fix.snippet


def test_a_way_in_the_whole_cluster_is_not_confused_with_one_here() -> None:
    result = power(FakeCluster(("create pods", ""), ("create pods/exec", "shop")))
    assert "in the whole cluster: start pods" in result.reason
    assert "in this namespace: run commands in other pods" in result.reason


def test_no_way_to_more_rights_is_proof() -> None:
    assert power(FakeCluster(("list secrets", "shop"))).verdict is Verdict.PROVEN


@pytest.mark.parametrize(
    ("user", "words", "group"),
    [
        ("system:anonymous", "Someone without a login", "system:unauthenticated"),
        ("clusterproof-visitor", "Someone with just any login", "system:authenticated"),
    ],
)
def test_strangers_with_rights_are_found(user: str, words: str, group: str) -> None:
    cluster = FakeCluster(("list pods", "shop"), ("list secrets", "pay"), user=user)
    result = check_strangers(cluster, ["pay", "shop"], SURE)
    assert result.verdict is Verdict.FAILED
    assert words in result.reason
    assert "read Secrets and see the pods (in pay, shop)" in result.reason
    assert group in result.fix.summary
    assert result.scope is None


def test_strangers_without_rights_are_proof_only_for_the_places_asked_about() -> None:
    result = check_strangers(FakeCluster(), ["pay", "shop"], SURE)
    assert result.verdict is Verdict.PROVEN
    assert "in kube-system, pay and shop or across the cluster" in result.reason


def test_large_clusters_ask_only_about_kube_system_besides_their_own() -> None:
    assert others_for("shop", ["pay", "shop"]) == ["kube-system", "pay"]
    many = [f"team-{n}" for n in range(access.CROSS_LIMIT + 1)]
    assert others_for("team-0", many) == ["kube-system"]
