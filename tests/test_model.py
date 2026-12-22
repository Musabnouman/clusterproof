"""The result format must refuse results that would mislead a reader."""

import json

import pytest
from pydantic import ValidationError

from clusterproof.model import CheckResult, Control, PositiveControl, Report, Verdict


def _result(verdict: Verdict, control_passed: bool) -> CheckResult:
    return CheckResult(
        check_id="network/default-deny",
        title="Traffic into payroll is blocked",
        control=Control.NETWORK,
        verdict=verdict,
        reason="test",
        positive_control=PositiveControl(
            description="works without the policy", passed=control_passed
        ),
    )


@pytest.mark.parametrize("verdict", [Verdict.PROVEN, Verdict.FAILED])
def test_a_failed_positive_control_forbids_proven_and_failed(verdict: Verdict) -> None:
    with pytest.raises(ValidationError, match="must be 'inconclusive'"):
        _result(verdict, control_passed=False)


@pytest.mark.parametrize("verdict", [Verdict.PROVEN, Verdict.FAILED])
def test_a_missing_positive_control_forbids_proven_and_failed(verdict: Verdict) -> None:
    with pytest.raises(ValidationError, match="needs a positive control"):
        CheckResult(
            check_id="access/secret-read",
            title="t",
            control=Control.ACCESS,
            verdict=verdict,
            reason="r",
        )


@pytest.mark.parametrize("verdict", [Verdict.INCONCLUSIVE, Verdict.SKIPPED])
def test_no_control_is_needed_when_nothing_is_claimed(verdict: Verdict) -> None:
    result = CheckResult(
        check_id="access/secret-read",
        title="t",
        control=Control.ACCESS,
        verdict=verdict,
        reason="r",
    )
    assert result.positive_control is None


def test_a_failed_positive_control_allows_inconclusive() -> None:
    assert _result(Verdict.INCONCLUSIVE, control_passed=False).verdict is Verdict.INCONCLUSIVE


def test_a_passed_positive_control_allows_any_verdict() -> None:
    for verdict in Verdict:
        assert _result(verdict, control_passed=True).verdict is verdict


def test_the_sample_report_survives_a_round_trip(sample_report: Report) -> None:
    assert Report.model_validate_json(sample_report.model_dump_json()) == sample_report


def test_counts_by_verdict(sample_report: Report) -> None:
    counts = {verdict: sample_report.count(verdict) for verdict in Verdict}
    assert counts == {
        Verdict.PROVEN: 2,
        Verdict.FAILED: 2,
        Verdict.INCONCLUSIVE: 1,
        Verdict.SKIPPED: 1,
    }


def test_a_timestamp_without_a_time_zone_is_refused(sample_path) -> None:
    data = json.loads(sample_path.read_text(encoding="utf-8"))
    data["started_at"] = "2026-12-19T10:00:00"  # which zone? A reader cannot know.
    with pytest.raises(ValidationError):
        Report.model_validate(data)


def test_an_unknown_schema_version_is_refused(sample_path) -> None:
    data = json.loads(sample_path.read_text(encoding="utf-8"))
    data["schema_version"] = "2"
    with pytest.raises(ValidationError):
        Report.model_validate(data)
