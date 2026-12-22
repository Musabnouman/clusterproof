"""The admission check's verdicts, replayed from real API server replies recorded in the lab."""

import json
from pathlib import Path

import pytest

from clusterproof.checks.admission import interpret, pod, who_refused
from clusterproof.cluster import Reply, parse_warnings
from clusterproof.model import Verdict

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
    result = interpret("shop", reply(case, "privileged"), reply(case, "twin"))
    verdict, decided_by, words = EXPECTED[case]
    assert (result.verdict, result.decided_by) == (verdict, decided_by)
    assert words in result.reason


@pytest.mark.parametrize("case", ["psawarn", "kywarn", "kyaudit", "none"])
def test_every_failure_comes_with_a_fix(case: str) -> None:
    fix = interpret("shop", reply(case, "privileged"), reply(case, "twin")).fix
    assert fix is not None
    assert "gt-i-kywarn" in fix.summary if case == "kywarn" else "Pod Security" in fix.summary
    assert "'{" not in (fix.snippet or "")  # PowerShell 5 strips quotes from JSON in commands


def test_the_two_pods_differ_only_in_being_privileged() -> None:
    dangerous, twin = pod(privileged=True), pod(privileged=False)
    one = dangerous["spec"]["containers"][0].pop("securityContext")
    other = twin["spec"]["containers"][0].pop("securityContext")
    assert dangerous == twin
    assert {key for key in one if one[key] != other[key]} == {
        "privileged",
        "allowPrivilegeEscalation",  # must be true for a privileged container
    }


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
    result = interpret("shop", down, down)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "policy engine is not answering" in result.reason


def test_a_refusal_no_control_made_proves_nothing() -> None:
    malformed = Reply(allowed=False, status=422, message='Pod "x" is invalid: spec: Invalid value')
    result = interpret("shop", malformed, Reply(allowed=True, status=201))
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
