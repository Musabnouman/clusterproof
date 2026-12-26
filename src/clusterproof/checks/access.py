"""What may an ordinary pod do, and what may a stranger do?

A pod that names no service account gets its namespace's `default` one, so whatever that account may
do, every such pod may do. These checks ask the API server three things about it and about people
who are nobody in particular:

- May the default account read Secrets, in its own namespace, in others, or everywhere?
- May it do something that leads to more rights, such as starting pods or using other accounts?
- May someone use the cluster without a login, or with just any login?

Nothing is read or changed. The API server only answers yes or no, and names the grant behind a yes.

There is often more than one right for the same thing. Which ones really work was tried out, one by
one, on Kubernetes 1.31 to 1.37: see research/04-single-rights.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from clusterproof.answers import ClusterError
from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:
    from clusterproof.cluster import Cluster

SECRETS = ("access/secret-read", "Ordinary pods cannot read Secrets")
POWER = ("access/more-power", "Ordinary pods cannot get themselves more rights")
STRANGERS = ("access/strangers", "Strangers cannot use the cluster")
EVERYWHERE = ""  # how an access review says "in all namespaces"
RBAC = "rbac.authorization.k8s.io"
# Asking about every pair of namespaces grows fast. Above this many, each account is asked about its
# own namespace, kube-system and the whole cluster only.
CROSS_LIMIT = 20


@dataclass(frozen=True)
class Way:
    """A right that is enough to do something, such as "create deployments.apps"."""

    right: str
    along_with: tuple[str, ...] = ()  # when it is useless alone: one of these must come with it
    cluster_only: bool = False  # it is about something that belongs to no namespace
    until: int | None = None  # the last Kubernetes 1.x in which it was enough


def _rights(verbs: str, *things: str) -> tuple[str, ...]:
    return tuple(f"{verb} {thing}" for thing in things for verb in verbs.split())


def _ways(verbs: str, *things: str, **facts) -> tuple[Way, ...]:
    return tuple(Way(right, **facts) for right in _rights(verbs, *things))


@dataclass(frozen=True)
class Question:
    """May someone do this, in any of these ways? `words` completes "They can ..."."""

    words: str
    ways: tuple[Way, ...]


# The answer to each of these holds the whole object. For the last two that is little known, and it
# is true even for a dry run, which changes and deletes nothing.
SEE = "get list watch patch deletecollection"
READ_SECRETS = Question("read Secrets", _ways(SEE, "secrets"))
# These make pods from a template, so whoever may change the template can start pods too.
TEMPLATES = (
    "deployments.apps",
    "daemonsets.apps",
    "statefulsets.apps",
    "replicasets.apps",
    "replicationcontrollers",
    "cronjobs.batch",
)
START = _ways("create", "pods", "jobs.batch") + _ways("create update patch", *TEMPLATES)
ENTER = (
    *_ways("create", "pods/exec", "pods/attach"),
    *_ways("get", "pods/exec", "pods/attach", until=34),
    *_ways("update patch", "pods/ephemeralcontainers"),  # adds a container
    *_ways("patch", "pods"),  # changes the image; an update must repeat the whole pod for that
    *_ways("update", "pods", along_with=_rights("get list watch", "pods")),
    *_ways("create get", "nodes/proxy", cluster_only=True),  # past the API server, to the kubelet
)

# Each of these leads to more rights than the account was given.
LADDERS = (
    Question("start pods, which can use any account there", START),
    Question("run commands in other pods", ENTER),
    Question("get a token of any other account", _ways("create", "serviceaccounts/token")),
    Question(
        "act as any other account",
        _ways("impersonate", "serviceaccounts") + _ways("impersonate", "users", cluster_only=True),
    ),
    Question(
        "hand out rights that it does not have",
        (
            *_ways(
                "bind",
                f"clusterroles.{RBAC}",
                f"roles.{RBAC}",
                along_with=_rights("create update patch", f"rolebindings.{RBAC}"),
            ),
            *_ways(
                "bind",
                f"clusterroles.{RBAC}",
                along_with=_rights("create update patch", f"clusterrolebindings.{RBAC}"),
                cluster_only=True,
            ),
        ),
    ),
    Question(
        "widen its own role",
        (
            *_ways(
                "escalate",
                f"roles.{RBAC}",
                along_with=_rights("update patch", f"roles.{RBAC}"),
            ),
            *_ways(
                "escalate",
                f"clusterroles.{RBAC}",
                along_with=_rights("update patch", f"clusterroles.{RBAC}"),
                cluster_only=True,
            ),
        ),
    ),
)
# What nobody in particular should be able to do.
INTRUSIONS = (
    READ_SECRETS,
    Question("see the pods", _ways(SEE, "pods")),
    Question("start pods", START),
    Question("run commands in pods", ENTER),
    Question("read configuration (ConfigMaps)", _ways(SEE, "configmaps")),
)
# The groups Kubernetes itself puts a visitor into. Managed clusters may let anyone with an account
# at that cloud provider log in, so "any login" can mean the whole world.
VISITORS = {
    "without a login": ("system:anonymous", ("system:unauthenticated",)),
    "with just any login": ("clusterproof-visitor", ("system:authenticated",)),
}

# For example: RBAC: allowed by RoleBinding "reads-pay/pay" of ClusterRole "reader" to ...
GRANT = re.compile(r'allowed by (RoleBinding|ClusterRoleBinding) "([^"/]+)(?:/([^"]+))?" of')
# Kubernetes lets a grant have almost any name, such as "x; rm -r ~" or "--all". A command in a
# report gets copied into a shell, so only harmless names may appear in one.
HARMLESS = re.compile(r"[A-Za-z0-9][A-Za-z0-9:._-]*")


@dataclass(frozen=True)
class Controls:
    """What must be known about the API server before its answers mean anything: the same question,
    asked about two users whose answer is certain."""

    admin: bool = False  # the cluster's administrators: must be yes
    nobody: bool = False  # a user that does not exist: must be no
    problem: str | None = None  # why there was no answer
    minor: int = 0  # the 37 in Kubernetes 1.37; 0 when it is not known


def controls(cluster: Cluster) -> Controls:
    def ask(groups: tuple[str, ...]) -> bool:
        return cluster.review("clusterproof-control", groups, "list secrets", EVERYWHERE).allowed

    try:
        version = re.match(r"v1\.(\d+)", cluster.version() or "")
        return Controls(
            admin=ask(("system:masters",)),
            nobody=ask(()),
            minor=int(version[1]) if version else 0,
        )
    except ClusterError as error:
        return Controls(problem=error.sentence())


def distrust(sure: Controls) -> str | None:
    """Why the API server's answers cannot be used here; None when they can."""
    if sure.problem:
        return sure.problem
    if sure.nobody:
        return (
            "The API server says yes even to an unknown user, so its answers mean nothing. "
            "Check that authorization (RBAC) is switched on."
        )
    if not sure.admin:
        return "The API server says no even to the cluster's administrators."
    return None


@dataclass(frozen=True)
class Yes:
    """Someone may do this, in this place."""

    question: Question
    place: str
    right: str  # the right that allows it
    grant: str  # where that comes from, in the API server's own words


@dataclass
class Answers:
    """Every yes, and why the rest is unknown if not every question got an answer."""

    yes: list[Yes] = field(default_factory=list)
    unknown: str | None = None

    def everywhere(self, question: Question) -> bool:
        return any(yes.question is question and yes.place == EVERYWHERE for yes in self.yes)


def _ask(
    cluster: Cluster,
    who: tuple[str, tuple[str, ...]],
    questions: tuple[Question, ...],
    places: tuple[str, ...],
    sure: Controls,
) -> Answers:
    answers = Answers()
    if distrust(sure):
        return answers
    try:
        for question in questions:
            for place in places:
                if answers.everywhere(question):
                    break  # that includes every other place
                if yes := _first_way(cluster, who, question, place, sure):
                    answers.yes.append(yes)
    except ClusterError as error:  # an error is not a "no"
        answers.unknown = error.sentence()
    return answers


def _first_way(
    cluster: Cluster,
    who: tuple[str, tuple[str, ...]],
    question: Question,
    place: str,
    sure: Controls,
) -> Yes | None:
    for way in question.ways:
        if (way.cluster_only and place != EVERYWHERE) or (way.until and sure.minor > way.until):
            continue
        review = cluster.review(*who, way.right, place)
        if not review.allowed:
            continue
        if way.until and not sure.minor:
            raise ClusterError(
                f"whether '{way.right}' is dangerous depends on the version of Kubernetes, which "
                "this account may not see"
            )
        if not way.along_with:
            return Yes(question, place, way.right, review.reason)
        for second in way.along_with:
            if cluster.review(*who, second, place).allowed:
                return Yes(question, place, f"{way.right} and {second}", review.reason)
    return None


def fix_for(grant: str, who: str = "the default account") -> Fix:
    if not (match := GRANT.search(grant)):
        words = " ".join(grant.split())  # one line, so that all of it stays a comment
        return Fix(summary="Take this right away where it was granted", snippet=f"# {words}")
    kind, name, namespace = match[1], match[2], match[3]
    summary = f"Remove {who} from {kind} {name}"
    if not HARMLESS.fullmatch(name):
        return Fix(
            summary=summary,
            snippet=(
                "# This grant has an unusual name that a shell could take for a command, so there\n"
                "# is none here. Look for it in this list:\n"
                "kubectl get rolebindings,clusterrolebindings --all-namespaces"
            ),
        )
    target = f"{kind.lower()} {name}" + (f" --namespace {namespace}" if namespace else "")
    return Fix(
        summary=summary,
        snippet=(
            "# Look first: this grant may serve other accounts too\n"
            f"kubectl describe {target}\n"
            f"# If only {who} uses it:\n"
            f"kubectl delete {target}\n"
            "# Then test again: only one grant is named at a time, and another may remain"
        ),
    )


def _judge(
    check: tuple[str, str],
    scope: str | None,
    sure: Controls,
    answers: Answers,
    failed: Callable[[list[Yes]], str],
    proven: str,
    who: str = "the default account",
) -> CheckResult:
    """Turn the answers into a verdict. No cluster needed."""
    doubt = distrust(sure)

    def result(verdict: Verdict, reason: str, **more) -> CheckResult:
        return CheckResult(
            check_id=check[0],
            title=check[1],
            control=Control.ACCESS,
            scope=scope,
            verdict=verdict,
            reason=reason,
            positive_control=PositiveControl(
                description="The same question gets yes for cluster admins and no for an unknown "
                "user",
                passed=doubt is None,
            ),
            **more,
        )

    if doubt:
        return result(Verdict.INCONCLUSIVE, doubt)
    if answers.yes:
        grant = answers.yes[0].grant
        found = GRANT.search(grant)
        return result(
            Verdict.FAILED,
            failed(answers.yes),
            decided_by=f"{found[1]} {found[2]}" if found else None,
            evidence=[
                Evidence(
                    kind="access-review",
                    summary=f"{yes.right} in {yes.place or 'all namespaces'}: allowed",
                    detail=yes.grant or None,
                )
                for yes in answers.yes
            ],
            fix=fix_for(grant, who),
        )
    if answers.unknown:
        return result(Verdict.INCONCLUSIVE, f"Not every question got an answer. {answers.unknown}")
    return result(Verdict.PROVEN, proven)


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
    places = (EVERYWHERE, namespace, *others)

    def failed(found: list[Yes]) -> str:
        what = f"all Secrets in {', '.join(sorted(yes.place for yes in found))}"
        if found[0].place == EVERYWHERE:
            what = "every Secret in the cluster"
        return f"Any pod with this namespace's default account can read {what}."

    elsewhere = f"in {len(others)} other namespace{'s' * (len(others) != 1)}"
    return _judge(
        SECRETS,
        f"namespace/{namespace}",
        sure,
        _ask(cluster, _account(namespace), (READ_SECRETS,), places, sure),
        failed,
        "Pods with this namespace's default account have no general right to read Secrets: not "
        f"here, not {elsewhere}, and not across the cluster.",
    )


def _listed(words: Iterable[str]) -> str:
    *most, last = words
    return f"{', '.join(most)} and {last}" if most else last


def _check_power(cluster: Cluster, namespace: str, sure: Controls) -> CheckResult:
    def failed(found: list[Yes]) -> str:
        # Say exactly where: a right in the whole cluster is far worse than one in this namespace.
        can = [
            f"{where}: {_listed(words)}"
            for where, wanted in (
                ("in the whole cluster", EVERYWHERE),
                ("in this namespace", namespace),
            )
            if (words := [yes.question.words for yes in found if yes.place == wanted])
        ]
        return f"Any pod with this namespace's default account can, {'; '.join(can)}."

    return _judge(
        POWER,
        f"namespace/{namespace}",
        sure,
        _ask(cluster, _account(namespace), LADDERS, (EVERYWHERE, namespace), sure),
        failed,
        "Pods with this namespace's default account have no general right to start pods, use other "
        "accounts, or hand out rights.",
    )


def check_strangers(
    cluster: Cluster, chosen: list[str], sure: Controls, each: Callable = map
) -> CheckResult:
    """One result for the whole cluster. `each` is a map function, such as the one of a thread
    pool: there is a lot to ask."""
    places = (EVERYWHERE, *others_for(EVERYWHERE, chosen))
    unknown = None
    for login, who in VISITORS.items():
        parts = list(
            each(lambda place, who=who: _ask(cluster, who, INTRUSIONS, (place,), sure), places)
        )
        # A yes for everywhere covers the same question about every single place.
        yes = [
            y
            for part in parts
            for y in part.yes
            if not y.place or not parts[0].everywhere(y.question)
        ]
        unknown = unknown or next((part.unknown for part in parts if part.unknown), None)
        if yes:
            return _judge(
                STRANGERS,
                None,
                sure,
                Answers(yes),
                lambda found, login=login: _intrusion(login, found),
                proven="",
                who=f"the group {who[1][0]}",
            )
    return _judge(
        STRANGERS,
        None,
        sure,
        Answers(unknown=unknown),
        lambda found: "",
        "Without a login, or with one that has no rights of its own, nobody has a general right to "
        f"see or start pods, or to read Secrets or ConfigMaps, in {_listed(places[1:])} or across "
        "the cluster.",
    )


def _intrusion(login: str, found: list[Yes]) -> str:
    can = _listed(dict.fromkeys(yes.question.words for yes in found))
    where = ", ".join(sorted({yes.place or "all namespaces" for yes in found}))
    return f"Someone {login} can {can} (in {where})."


def others_for(namespace: str, chosen: list[str]) -> list[str]:
    """The other namespaces to ask about; always kube-system, where the cluster keeps its own."""
    neighbours = chosen if len(chosen) <= CROSS_LIMIT else []
    return [name for name in sorted({*neighbours, "kube-system"}) if name != namespace]
