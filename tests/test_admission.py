"""The admission check's verdicts, replayed from real API server replies recorded in the lab."""

import json
from pathlib import Path

import pytest

from clusterproof.answers import ClusterError, Reply
from clusterproof.checks.admission import DANGERS, Danger, check, interpret, pod, who_refused
from clusterproof.cluster import parse_warnings
from clusterproof.model import Verdict

PRIVILEGED = DANGERS[0]
REPLIES = json.loads(
    (Path(__file__).parent / "fixtures" / "replies.json").read_text(encoding="utf-8")
)


def reply(case: str, which: str) -> Reply:
    raw = REPLIES[case][which]
    return Reply(**{**raw, "warnings": tuple(raw["warnings"])})


# case -> (verdict, who refused it, words the reason must contain)
EXPECTED = {
    "psa": ("proven", "Pod Security (baseline:latest)", ""),
    "restricted": ("proven", "Pod Security (restricted:latest)", ""),
    "psawarn": ("failed", None, "Pod Security (baseline:latest) only warns here"),
    "kydeny": ("proven", "Kyverno policy gt-i-kydeny", ""),
    "kylegacy": ("proven", "Kyverno policy disallow-privileged-containers", ""),
    "kywarn": ("failed", None, "Kyverno policy gt-i-kywarn only warns"),
    "kyaudit": ("failed", None, "nothing even warned"),
    "vap": ("proven", "ValidatingAdmissionPolicy gt-i-vap", ""),
    "quota": ("inconclusive", None, "resource quota is used up"),
    "none": ("failed", None, "nothing even warned"),
    "rbac": ("inconclusive", None, "this account may not create pods here"),
}


@pytest.mark.parametrize("case", sorted(EXPECTED))
def test_verdicts_for_recorded_replies(case: str) -> None:
    result = interpret("shop", PRIVILEGED, reply(case, "privileged"), reply(case, "twin"))
    verdict, decided_by, words = EXPECTED[case]
    assert (result.verdict, result.decided_by) == (verdict, decided_by)
    assert words in result.reason


@pytest.mark.parametrize("case", ["psawarn", "kywarn", "kyaudit", "none"])
def test_every_failure_comes_with_a_fix(case: str) -> None:
    fix = interpret("shop", PRIVILEGED, reply(case, "privileged"), reply(case, "twin")).fix
    assert fix is not None
    assert "gt-i-kywarn" in fix.summary if case == "kywarn" else "Pod Security" in fix.summary
    assert "'{" not in (fix.snippet or "")  # PowerShell 5 strips quotes from JSON in commands


def settings(value: object, path: str = "") -> dict[str, object]:
    """A pod as flat paths: {'spec.containers.0.image': ..., ...}."""
    items = value.items() if isinstance(value, dict) else enumerate(value)
    flat: dict[str, object] = {}
    for key, inner in items:
        here = f"{path}.{key}".lstrip(".")
        flat |= settings(inner, here) if isinstance(inner, dict | list) else {here: inner}
    return flat


CONTAINER = "spec.containers.0"
# What makes each pod dangerous, and nothing else may differ from the safe twin.
DIFFERENCES = {
    "admission/privileged-pod": {
        f"{CONTAINER}.securityContext.privileged",
        f"{CONTAINER}.securityContext.allowPrivilegeEscalation",  # Kubernetes wants both
    },
    "admission/host-disk": {
        "spec.volumes.0.name",
        "spec.volumes.0.hostPath.path",
        f"{CONTAINER}.volumeMounts.0.name",
        f"{CONTAINER}.volumeMounts.0.mountPath",
    },
    "admission/host-network": {"spec.hostNetwork"},
    "admission/host-processes": {"spec.hostPID"},
    "admission/kernel-rights": {
        f"{CONTAINER}.securityContext.capabilities.add.0",
        f"{CONTAINER}.securityContext.allowPrivilegeEscalation",  # Kubernetes wants both
    },
}


@pytest.mark.parametrize("danger", DANGERS, ids=lambda danger: danger.check_id)
def test_a_dangerous_pod_differs_from_its_twin_in_one_thing(danger: Danger) -> None:
    dangerous, twin = settings(pod(danger)), settings(pod())
    differing = {key for key in dangerous | twin if dangerous.get(key) != twin.get(key)}
    assert differing == DIFFERENCES[danger.check_id]


@pytest.mark.parametrize("danger", DANGERS[1:], ids=lambda danger: danger.check_id)
def test_every_danger_is_recognized_when_refused(danger: Danger) -> None:
    refusal = reply("psa", danger.check_id.split("/")[1])
    result = interpret("shop", danger, refusal, reply("psa", "twin"))
    assert (result.verdict, result.check_id) == (Verdict.PROVEN, danger.check_id)
    assert result.decided_by == "Pod Security (baseline:latest)"


def test_a_policy_engine_that_does_not_answer_proves_nothing() -> None:
    # The end of this message was recorded in the lab with Kyverno evicted and failurePolicy Fail.
    down = Reply(
        allowed=False,
        status=500,
        message=(
            'Internal error occurred: failed calling webhook "vpol.validate.kyverno.svc-fail": '
            'failed to call webhook: Post "https://kyverno-svc.kyverno.svc:443/vpol/x": '
            "dial tcp 10.96.14.209:443: connect: connection refused"
        ),
    )
    result = interpret("shop", PRIVILEGED, down, down)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "policy engine is not answering" in result.reason


def test_a_refusal_no_control_made_proves_nothing() -> None:
    malformed = Reply(allowed=False, status=422, message='Pod "x" is invalid: spec: Invalid value')
    result = interpret("shop", PRIVILEGED, malformed, Reply(allowed=True, status=201))
    assert result.verdict is Verdict.INCONCLUSIVE


def test_unknown_admission_webhooks_are_named() -> None:
    message = 'admission webhook "policy.example.com" denied the request: no privileged pods'
    assert who_refused(message) == 'admission webhook "policy.example.com"'


def test_warning_headers_are_split_and_unescaped() -> None:
    header = '299 - "would violate PodSecurity \\"baseline:latest\\": privileged", 299 - "second"'
    assert parse_warnings(header) == (
        'would violate PodSecurity "baseline:latest": privileged',
        "second",
    )
    assert parse_warnings(None) == ()


@pytest.mark.parametrize("danger", DANGERS, ids=lambda danger: danger.check_id)
def test_a_pod_that_a_policy_repairs_is_not_called_dangerous(danger: Danger) -> None:
    twin = Reply(True, 201, made=pod())
    # The answer to a dry run holds the pod as it would be created.
    repaired = interpret("shop", danger, Reply(True, 201, made=pod()), twin)
    assert repaired.verdict is Verdict.PROVEN
    assert "taken the dangerous setting out" in repaired.reason
    untouched = interpret("shop", danger, Reply(True, 201, made=pod(danger)), twin)
    assert untouched.verdict is Verdict.FAILED


class HangingWebhook:
    """Answers the first two questions, and then no more."""

    asked = 0

    def dry_run_pod(self, namespace: str, manifest: dict) -> Reply:
        self.asked += 1
        if self.asked > 2:
            raise ClusterError("the API server did not answer within 30 seconds")
        return Reply(True, 201, made=manifest)


def test_a_question_without_an_answer_proves_nothing_and_is_the_last_one() -> None:
    cluster = HangingWebhook()
    results = check(cluster, "shop")
    assert [r.check_id for r in results] == [danger.check_id for danger in DANGERS]
    assert [r.verdict for r in results] == [Verdict.FAILED] + [Verdict.INCONCLUSIVE] * 4
    assert results[1].reason == "The API server did not answer within 30 seconds."
    assert cluster.asked == 3


def test_extra_labels_never_replace_our_own() -> None:
    labels = pod(labels={"team": "web", "app.kubernetes.io/managed-by": "me"})["metadata"]["labels"]
    assert labels == {"team": "web", "app.kubernetes.io/managed-by": "clusterproof"}
