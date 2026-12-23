"""What may an ordinary pod do, and what may a stranger do?

A pod that names no service account gets its namespace's `default` one, so whatever that account may
do, every such pod may do. These checks ask the API server three things about it and about people
who are nobody in particular:

- May the default account read Secrets, in its own namespace, in others, or everywhere?
- May it do something that leads to more rights, such as starting pods or using other accounts?
- May someone use the cluster without a login, or with just any login?

Nothing is read or changed. The API server only answers yes or no, and names the grant behind a yes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:
    from clusterproof.cluster import Cluster, Review

SECRETS = ("access/secret-read", "Ordinary pods cannot read Secrets")
POWER = ("access/more-power", "Ordinary pods cannot get themselves more rights")
STRANGERS = ("access/strangers", "Strangers cannot use the cluster")
EVERYWHERE = ""  # how an access review says "in all namespaces"
RBAC = "rbac.authorization.k8s.io"
# Listing Secrets returns their contents too; getting alone is enough to read one by name.
VERBS = ("list", "get")
# Asking about every pair of namespaces grows fast: about 4 seconds for 20 of them, 15 for 40 (at
# 4 ms per question, measured in the lab). Above this many, each account is asked about its own
# namespace, kube-system and the whole cluster only.
CROSS_LIMIT = 20


@dataclass(frozen=True)
class Question:
    """May someone do this? `words` completes the sentence "They can ..."."""

    words: str
    verb: str
    resource: str
    subresource: str = ""
    group: str = ""


# Each of these leads to more rights than the account was given.
LADDERS = (
    Question("start pods, which can use any account there", "create", "pods"),
    Question("run commands in other pods", "create", "pods", "exec"),
    Question("get a token of any other account", "create", "serviceaccounts", "token"),
    Question("act as any other account", "impersonate", "serviceaccounts"),
    Question("hand out any role", "bind", "clusterroles", group=RBAC),
    Question("widen its own role", "escalate", "roles", group=RBAC),
)
# What nobody in particular should be able to do.
INTRUSIONS = (
    Question("read Secrets", "list", "secrets"),
    Question("see the pods", "list", "pods"),
    Question("start pods", "create", "pods"),
    Question("run commands in pods", "create", "pods", "exec"),
    Question("read configuration (ConfigMaps)", "list", "configmaps"),
)
# The groups Kubernetes itself puts a visitor into. Managed clusters may let anyone with an account
# at that cloud provider log in, so "any login" can mean the whole world.
VISITORS = {
    "without a login": ("system:anonymous", ("system:unauthenticated",)),
    "with just any login": ("clusterproof-visitor", ("system:authenticated",)),
}

# For example: RBAC: allowed by RoleBinding "reads-pay/pay" of ClusterRole "reader" to ...
GRANT = re.compile(r'allowed by (RoleBinding|ClusterRoleBinding) "([^"/]+)(?:/([^"]+))?" of')


@dataclass(frozen=True)
class Controls:
    """The same question asked about two users whose answer is known."""

    admin: Review | None  # the cluster's administrators: must be yes
    nobody: Review | None  # a user that does not exist: must be no


def controls(cluster: Cluster) -> Controls:
    def ask(groups: tuple[str, ...]) -> Review | None:
        return cluster.review("clusterproof-control", groups, "list", "secrets", EVERYWHERE)

    return Controls(admin=ask(("system:masters",)), nobody=ask(()))


def distrust(sure: Controls) -> str | None:
    """Why the API server's answers cannot be used here; None when they can."""
    if sure.admin is None or sure.nobody is None:
        return (
            "This account may not ask what other accounts can do "
            "(it needs to create subjectaccessreviews)."
        )
    if sure.nobody.allowed:
        return (
            "The API server says yes even to an unknown user, so its answers mean nothing. "
            "Check that authorization (RBAC) is switched on."
        )
    if not sure.admin.allowed:
        return "The API server says no even to the cluster's administrators."
    return None


def fix_for(reason: str, who: str = "the default account") -> Fix:
    if not (match := GRANT.search(reason)):
        return Fix(summary="Take this right away where it was granted", snippet=f"# {reason}")
    kind, name, namespace = match[1], match[2], match[3]
    target = f"{kind.lower()} {name}" + (f" --namespace {namespace}" if namespace else "")
    return Fix(
        summary=f"Remove {who} from {kind} {name}",
        snippet=(
            "# Look first: this grant may serve other accounts too\n"
            f"kubectl describe {target}\n"
            f"# If only {who} uses it:\n"
            f"kubectl delete {target}\n"
            "# Then test again: only one grant is named at a time, and another may remain"
        ),
    )


def _base(which: tuple[str, str], sure: Controls) -> dict:
    """What all results of one access check have in common."""
    return {
        "check_id": which[0],
        "title": which[1],
        "control": Control.ACCESS,
        "positive_control": PositiveControl(
            description="The same question gets yes for cluster admins and no for an unknown user",
            passed=distrust(sure) is None,
        ),
    }


def interpret(
    namespace: str, allowed: dict[str, Review], others: int, sure: Controls
) -> CheckResult:
    """Turn the answers into a verdict. `allowed` holds only the places where the answer was yes."""
    doubt = distrust(sure)
    base = _base(SECRETS, sure) | {"scope": f"namespace/{namespace}"}
    if doubt:
        return CheckResult(**base, verdict=Verdict.INCONCLUSIVE, reason=doubt)
    if not allowed:
        elsewhere = f"in {others} other namespace{'s' * (others != 1)}"
        return CheckResult(
            **base,
            verdict=Verdict.PROVEN,
            reason="Pods with this namespace's default account cannot read Secrets here, "
            f"{elsewhere}, or across the cluster.",
        )
    if EVERYWHERE in allowed:
        what = "every Secret in the cluster"
    else:
        what = f"all Secrets in {', '.join(sorted(allowed))}"
    first = next(iter(allowed.values())).reason
    grant = GRANT.search(first)
    return CheckResult(
        **base,
        verdict=Verdict.FAILED,
        reason=f"Any pod with this namespace's default account can read {what}.",
        decided_by=f"{grant[1]} {grant[2]}" if grant else None,
        evidence=[
            Evidence(
                kind="access-review",
                summary=f"read Secrets in {place or 'all namespaces'}: allowed",
                detail=review.reason or None,
            )
            for place, review in allowed.items()
        ],
        fix=fix_for(first),
    )


def _account(namespace: str) -> tuple[str, tuple[str, ...]]:
    """The default account's full name, and the groups Kubernetes puts it into."""
    return f"system:serviceaccount:{namespace}:default", (
        "system:serviceaccounts",
        f"system:serviceaccounts:{namespace}",
        "system:authenticated",
    )


def check(cluster: Cluster, namespace: str, others: list[str], sure: Controls) -> list[CheckResult]:
    return [
        _check_secrets(cluster, namespace, others, sure),
        _check_power(cluster, namespace, sure),
    ]


def _check_secrets(
    cluster: Cluster, namespace: str, others: list[str], sure: Controls
) -> CheckResult:
    user, groups = _account(namespace)
    allowed: dict[str, Review] = {}
    if distrust(sure) is None:
        for place in (EVERYWHERE, namespace, *others):
            for verb in VERBS:
                review = cluster.review(user, groups, verb, "secrets", place)
                if review and review.allowed:
                    allowed[place] = review
                    break
            if EVERYWHERE in allowed:
                break  # that includes every other place
    return interpret(namespace, allowed, len(others), sure)


def _yes(
    cluster: Cluster,
    user: str,
    groups: tuple[str, ...],
    questions: tuple[Question, ...],
    places: tuple[str, ...],
) -> dict[Question, dict[str, Review]]:
    """The questions that got a yes, and in which places. A yes for everywhere covers the rest."""
    found: dict[Question, dict[str, Review]] = {}
    for question in questions:
        for place in places:
            review = cluster.review(
                user,
                groups,
                question.verb,
                question.resource,
                place,
                question.subresource,
                question.group,
            )
            if review and review.allowed:
                found.setdefault(question, {})[place] = review
                if place == EVERYWHERE:
                    break
    return found


def _listed(words: list[str]) -> str:
    return " and ".join([", ".join(words[:-1]), words[-1]] if words[1:] else words)


def _first_grant(found: dict[Question, dict[str, Review]]) -> str:
    """The API server's words for the first yes."""
    return next(iter(next(iter(found.values())).values())).reason


def _reviews(found: dict[Question, dict[str, Review]]) -> list[Evidence]:
    return [
        Evidence(
            kind="access-review",
            summary=f"{question.words} in {place or 'all namespaces'}: allowed",
            detail=review.reason or None,
        )
        for question, places in found.items()
        for place, review in places.items()
    ]


def _check_power(cluster: Cluster, namespace: str, sure: Controls) -> CheckResult:
    base = _base(POWER, sure) | {"scope": f"namespace/{namespace}"}
    if doubt := distrust(sure):
        return CheckResult(**base, verdict=Verdict.INCONCLUSIVE, reason=doubt)
    found = _yes(cluster, *_account(namespace), LADDERS, (EVERYWHERE, namespace))
    if not found:
        return CheckResult(
            **base,
            verdict=Verdict.PROVEN,
            reason="Pods with this namespace's default account cannot start pods, use other "
            "accounts, or hand out rights.",
        )
    # Say exactly where: a right in the whole cluster is far worse than one in this namespace.
    can = [
        f"{where}: {_listed(words)}"
        for where, wanted in (
            ("in the whole cluster", EVERYWHERE),
            ("in this namespace", namespace),
        )
        if (words := [q.words for q, places in found.items() if wanted in places])
    ]
    first = _first_grant(found)
    grant = GRANT.search(first)
    return CheckResult(
        **base,
        verdict=Verdict.FAILED,
        reason=f"Any pod with this namespace's default account can, {'; '.join(can)}.",
        decided_by=f"{grant[1]} {grant[2]}" if grant else None,
        evidence=_reviews(found),
        fix=fix_for(first),
    )


def check_strangers(cluster: Cluster, chosen: list[str], sure: Controls) -> CheckResult:
    """One result for the whole cluster."""
    base = _base(STRANGERS, sure)
    if doubt := distrust(sure):
        return CheckResult(**base, verdict=Verdict.INCONCLUSIVE, reason=doubt)
    places = (EVERYWHERE, *others_for(EVERYWHERE, chosen))
    for login, (user, groups) in VISITORS.items():
        found = _yes(cluster, user, groups, INTRUSIONS, places)
        if found:
            seen = sorted(
                {place or "all namespaces" for places in found.values() for place in places}
            )
            first = _first_grant(found)
            grant = GRANT.search(first)
            return CheckResult(
                **base,
                verdict=Verdict.FAILED,
                reason=f"Someone {login} can {_listed([q.words for q in found])} "
                f"(in {', '.join(seen)}).",
                decided_by=f"{grant[1]} {grant[2]}" if grant else None,
                evidence=_reviews(found),
                fix=fix_for(first, f"the group {groups[0]}"),
            )
    return CheckResult(
        **base,
        verdict=Verdict.PROVEN,
        reason="Without a login, or with one that has no rights of its own, nobody can see or "
        f"start pods, or read Secrets or ConfigMaps, in {_listed(list(places[1:]))} or across the "
        "cluster.",
    )


def others_for(namespace: str, chosen: list[str]) -> list[str]:
    """The other namespaces to ask about; always kube-system, where the cluster keeps its own."""
    neighbours = chosen if len(chosen) <= CROSS_LIMIT else []
    return [name for name in sorted({*neighbours, "kube-system"}) if name != namespace]
