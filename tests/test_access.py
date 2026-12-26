"""The access checks: their verdicts, and that they ask the right questions."""

import shlex

import pytest

from clusterproof.answers import ClusterError, NotAllowed, Review
from clusterproof.checks import access
from clusterproof.checks.access import Controls, check_strangers, controls, fix_for, others_for
from clusterproof.model import CheckResult, Verdict

SURE = Controls(admin=True, nobody=False, minor=37)
RBAC = "rbac.authorization.k8s.io"

# Answers recorded from a real API server (Kubernetes 1.36.4).
CLUSTER_WIDE = (
    'RBAC: allowed by ClusterRoleBinding "legacy-admin" of ClusterRole "secret-reader" '
    'to ServiceAccount "default/shop"'
)
IN_PAY = (
    'RBAC: allowed by RoleBinding "shop-reads-pay/gt-pay" of ClusterRole "secret-reader" '
    'to ServiceAccount "default/gt-shop"'
)


class FakeCluster:
    """Says yes to the given (right, namespace) pairs, for one user or for everyone, and gives no
    answer at all to the ones in `silent`. Remembers every question."""

    def __init__(
        self,
        *granted: tuple[str, str],
        user: str | None = None,
        silent: tuple[tuple[str, str], ...] = (),
        grant: str = IN_PAY,
    ) -> None:
        self.granted, self.user, self.silent, self.grant = granted, user, silent, grant
        self.asked = []

    def review(self, user, groups, right, namespace) -> Review:
        self.asked.append((user, groups, right, namespace))
        if (right, namespace) in self.silent:
            raise ClusterError("the API server did not answer within 30 seconds")
        yes = (right, namespace) in self.granted and self.user in (None, user)
        return Review(yes, self.grant if yes else "")


def secrets(cluster: FakeCluster, others: tuple[str, ...] = (), sure=SURE) -> CheckResult:
    return access.check(cluster, "shop", list(others), sure)[0]


def power(cluster: FakeCluster, sure: Controls = SURE) -> CheckResult:
    return access.check(cluster, "shop", [], sure)[1]


def test_no_grant_is_proof() -> None:
    result = secrets(FakeCluster(), ("a", "b", "c"))
    assert result.verdict is Verdict.PROVEN
    assert "not in 3 other namespaces" in result.reason


def test_a_cluster_wide_grant_is_named_with_its_fix() -> None:
    cluster = FakeCluster(("list secrets", ""), ("list secrets", "pay"), grant=CLUSTER_WIDE)
    result = secrets(cluster, ("pay",))
    assert result.verdict is Verdict.FAILED
    assert "every Secret in the cluster" in result.reason
    assert result.decided_by == "ClusterRoleBinding legacy-admin"
    assert "kubectl delete clusterrolebinding legacy-admin\n" in result.fix.snippet
    assert [proof.summary for proof in result.evidence] == [
        "list secrets in all namespaces: allowed"
    ]


def test_a_grant_in_another_namespace_is_found_and_fixed_there() -> None:
    result = secrets(FakeCluster(("list secrets", "gt-pay")), ("gt-pay",))
    assert "all Secrets in gt-pay" in result.reason
    assert "kubectl delete rolebinding shop-reads-pay --namespace gt-pay\n" in result.fix.snippet


def test_a_yes_without_a_named_grant_still_fails() -> None:
    # Cloud clusters can answer through an authorizer of their own, with its own wording.
    result = secrets(FakeCluster(("get secrets", "shop"), grant="granted\nby the cloud"))
    assert result.verdict is Verdict.FAILED
    assert result.fix.snippet == "# granted by the cloud"  # one line, or it would be a command


@pytest.mark.parametrize(
    "name", ["x; touch owned", "$(touch owned)", "x\\ny", "x | sh", "x'y", "--all"]
)
def test_a_grant_with_an_unusual_name_never_becomes_a_command(name: str) -> None:
    fix = fix_for(f'RBAC: allowed by RoleBinding "{name}/shop" of ClusterRole "a" to Group "b"')
    commands = [line for line in fix.snippet.splitlines() if not line.startswith("#")]
    assert commands == ["kubectl get rolebindings,clusterrolebindings --all-namespaces"]


def test_usual_names_of_grants_do_become_commands() -> None:
    name = "system:controller:shop.reader_2"
    fix = fix_for(f'RBAC: allowed by ClusterRoleBinding "{name}" of ClusterRole "a" to Group "b"')
    lines = [line for line in fix.snippet.splitlines() if not line.startswith("#")]
    assert shlex.split(lines[-1]) == ["kubectl", "delete", "clusterrolebinding", name]


@pytest.mark.parametrize(
    ("sure", "words"),
    [
        (Controls(problem="This account may not ask."), "may not ask"),
        (Controls(admin=True, nobody=True), "RBAC"),  # access control is switched off
        (Controls(admin=False, nobody=False), "administrators"),
    ],
)
def test_untrustworthy_answers_prove_nothing(sure: Controls, words: str) -> None:
    cluster = FakeCluster(("list secrets", ""))
    results = [secrets(cluster, ("pay",), sure), power(cluster, sure)]
    results.append(check_strangers(cluster, ["shop"], sure))
    assert {result.verdict for result in results} == {Verdict.INCONCLUSIVE}
    assert all(words in result.reason for result in results)
    assert cluster.asked == []


class Speaking(FakeCluster):
    """Knows its version and its administrators."""

    def version(self) -> str:
        return "v1.34.2-gke.100"

    def review(self, user, groups, right, namespace) -> Review:
        return Review("system:masters" in groups)


def test_the_controls_know_the_version_and_what_went_wrong(monkeypatch) -> None:
    assert controls(Speaking()) == Controls(admin=True, nobody=False, minor=34)

    def refuse(*args) -> None:
        raise NotAllowed("this account may not ask what other accounts can do")

    monkeypatch.setattr(Speaking, "review", refuse)
    assert controls(Speaking()).problem == "This account may not ask what other accounts can do."


# The right that got no answer -> the check it belongs to.
@pytest.mark.parametrize("place", ["", "shop"])
@pytest.mark.parametrize("right", ["list secrets", "deletecollection secrets", "create pods"])
def test_an_unanswered_question_proves_nothing(right: str, place: str) -> None:
    ask = secrets if "secrets" in right else power
    result = ask(FakeCluster(silent=((right, place),)))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "The API server did not answer within 30 seconds." in result.reason
    assert ask(FakeCluster()).verdict is Verdict.PROVEN


def test_a_yes_counts_even_if_a_later_question_gets_no_answer() -> None:
    cluster = FakeCluster(("create pods", "shop"), silent=(("create pods/exec", ""),))
    assert power(cluster).verdict is Verdict.FAILED


def test_an_overloaded_server_is_not_asked_everything() -> None:
    cluster = FakeCluster(silent=(("get secrets", ""),))
    secrets(cluster, ("pay",))
    assert sum("secrets" in right for _, _, right, _ in cluster.asked) == 1


def test_every_place_and_every_right_that_shows_secrets_is_asked_about() -> None:
    cluster = FakeCluster()
    assert secrets(cluster, ("kube-system", "pay")).verdict is Verdict.PROVEN
    assert {(right, place) for _, _, right, place in cluster.asked if "secrets" in right} == {
        (f"{verb} secrets", place)
        for verb in ("get", "list", "watch", "patch", "deletecollection")
        for place in ("", "shop", "kube-system", "pay")
    }
    user, groups, *_ = cluster.asked[0]
    assert user == "system:serviceaccount:shop:default"
    assert set(groups) == {
        "system:serviceaccounts",
        "system:serviceaccounts:shop",
        "system:authenticated",
    }


@pytest.mark.parametrize("verb", ["get", "watch", "patch", "deletecollection"])
def test_each_right_that_shows_secrets_counts_on_its_own(verb: str) -> None:
    result = secrets(FakeCluster((f"{verb} secrets", "pay")), ("pay",))
    assert result.verdict is Verdict.FAILED
    assert result.evidence[0].summary == f"{verb} secrets in pay: allowed"


@pytest.mark.parametrize(
    ("right", "words"),
    [
        ("create pods", "start pods"),
        ("create deployments.apps", "start pods"),
        ("patch deployments.apps", "start pods"),
        ("create jobs.batch", "start pods"),
        ("update cronjobs.batch", "start pods"),
        ("create replicationcontrollers", "start pods"),
        ("create pods/exec", "run commands in other pods"),
        ("patch pods/ephemeralcontainers", "run commands in other pods"),
        ("patch pods", "run commands in other pods"),
        ("create serviceaccounts/token", "get a token"),
        ("impersonate serviceaccounts", "act as any other account"),
    ],
)
def test_each_way_to_more_rights_is_found(right: str, words: str) -> None:
    result = power(FakeCluster((right, "shop")))
    assert result.verdict is Verdict.FAILED
    assert f"in this namespace: {words}" in result.reason
    assert "whole cluster" not in result.reason
    assert "kubectl delete rolebinding" in result.fix.snippet
    assert result.evidence[0].summary == f"{right} in shop: allowed"


@pytest.mark.parametrize(
    ("first", "second", "place", "words"),
    [
        ("bind clusterroles", "create rolebindings", "shop", "hand out rights"),
        ("bind roles", "patch rolebindings", "shop", "hand out rights"),
        ("bind clusterroles", "create clusterrolebindings", "", "hand out rights"),
        ("escalate roles", "patch roles", "shop", "widen its own role"),
        ("escalate clusterroles", "update clusterroles", "", "widen its own role"),
    ],
)
def test_some_rights_are_dangerous_only_together(
    first: str, second: str, place: str, words: str
) -> None:
    one, two = (f"{first}.{RBAC}", place), (f"{second}.{RBAC}", place)
    assert power(FakeCluster(one)).verdict is Verdict.PROVEN
    assert power(FakeCluster(two)).verdict is Verdict.PROVEN
    assert words in power(FakeCluster(one, two)).reason


def test_to_update_a_pod_it_must_be_read_first() -> None:
    update, read = ("update pods", "shop"), ("list pods", "shop")
    assert power(FakeCluster(update)).verdict is Verdict.PROVEN
    result = power(FakeCluster(update, read))
    assert "run commands in other pods" in result.reason
    assert result.evidence[0].summary == "update pods and list pods in shop: allowed"


@pytest.mark.parametrize("right", ["get nodes/proxy", "create nodes/proxy", "impersonate users"])
def test_rights_about_the_whole_cluster_mean_nothing_in_a_namespace(right: str) -> None:
    # A RoleBinding can name them, and the API server then says yes, but they have no effect there.
    assert power(FakeCluster((right, "shop"))).verdict is Verdict.PROVEN
    assert "in the whole cluster" in power(FakeCluster((right, ""))).reason


def test_reading_pods_exec_opened_a_shell_only_before_1_35() -> None:
    cluster = FakeCluster(("get pods/exec", "shop"))
    for minor, verdict in ((34, Verdict.FAILED), (35, Verdict.PROVEN), (0, Verdict.INCONCLUSIVE)):
        assert power(cluster, Controls(admin=True, minor=minor)).verdict is verdict
    assert power(FakeCluster(), Controls(admin=True)).verdict is Verdict.PROVEN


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


def test_what_strangers_may_do_everywhere_is_not_repeated_for_every_place() -> None:
    cluster = FakeCluster(*[("list pods", place) for place in ("", "kube-system", "shop")])
    result = check_strangers(cluster, ["shop"], SURE)
    assert "can see the pods (in all namespaces)" in result.reason
    assert len(result.evidence) == 1


def test_strangers_without_rights_are_proof_only_for_the_places_asked_about() -> None:
    result = check_strangers(FakeCluster(), ["pay", "shop"], SURE)
    assert result.verdict is Verdict.PROVEN
    assert "in kube-system, pay and shop or across the cluster" in result.reason


def test_an_unanswered_question_about_strangers_proves_nothing() -> None:
    silent = FakeCluster(silent=(("list pods", "shop"),))
    assert check_strangers(silent, ["shop"], SURE).verdict is Verdict.INCONCLUSIVE


def test_large_clusters_ask_only_about_kube_system_besides_their_own() -> None:
    assert others_for("shop", ["pay", "shop"]) == ["kube-system", "pay"]
    many = [f"team-{n}" for n in range(access.CROSS_LIMIT + 1)]
    assert others_for("team-0", many) == ["kube-system"]
