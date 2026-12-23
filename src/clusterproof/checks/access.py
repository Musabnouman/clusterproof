"""Can an ordinary pod read Secrets?

A pod that names no service account gets its namespace's `default` one, so whatever that account may
do, every such pod may do. This check asks the API server whether it may read Secrets: in its own
namespace, in the other ones, and in the whole cluster. Nothing is read; the API server only answers
yes or no, and names the grant behind a yes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:
    from clusterproof.cluster import Cluster, Review

CHECK_ID = "access/secret-read"
TITLE = "Ordinary pods cannot read Secrets"
EVERYWHERE = ""  # how an access review says "in all namespaces"
# Listing Secrets returns their contents too; getting alone is enough to read one by name.
VERBS = ("list", "get")
# Asking about every pair of namespaces grows fast: about 4 seconds for 20 of them, 15 for 40 (at
# 4 ms per question, measured in the lab). Above this many, each account is asked about its own
# namespace, kube-system and the whole cluster only.
CROSS_LIMIT = 20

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


def fix_for(reason: str) -> Fix:
    if not (match := GRANT.search(reason)):
        return Fix(summary="Take this right away where it was granted", snippet=f"# {reason}")
    kind, name, namespace = match[1], match[2], match[3]
    target = f"{kind.lower()} {name}" + (f" --namespace {namespace}" if namespace else "")
    return Fix(
        summary=f"Remove the default account from {kind} {name}",
        snippet=(
            "# Look first: this grant may serve other accounts too\n"
            f"kubectl describe {target}\n"
            "# If only the default account uses it:\n"
            f"kubectl delete {target}\n"
            "# Then test again: only one grant is named at a time, and another may remain"
        ),
    )


def interpret(
    namespace: str, allowed: dict[str, Review], others: int, sure: Controls
) -> CheckResult:
    """Turn the answers into a verdict. `allowed` holds only the places where the answer was yes."""
    doubt = distrust(sure)
    base = {
        "check_id": CHECK_ID,
        "title": TITLE,
        "control": Control.ACCESS,
        "scope": f"namespace/{namespace}",
        "positive_control": PositiveControl(
            description="The same question gets yes for cluster admins and no for an unknown user",
            passed=doubt is None,
        ),
    }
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


def check(cluster: Cluster, namespace: str, others: list[str], sure: Controls) -> CheckResult:
    user = f"system:serviceaccount:{namespace}:default"
    groups = (
        "system:serviceaccounts",
        f"system:serviceaccounts:{namespace}",
        "system:authenticated",
    )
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


def others_for(namespace: str, chosen: list[str]) -> list[str]:
    """The other namespaces to ask about; always kube-system, where the cluster keeps its own."""
    neighbours = chosen if len(chosen) <= CROSS_LIMIT else []
    return [name for name in sorted({*neighbours, "kube-system"}) if name != namespace]
