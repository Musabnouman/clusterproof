"""What counts as worse than an earlier report."""

import pytest

from clusterproof.compare import worse
from clusterproof.model import CheckResult, PositiveControl, Report, Verdict

P, F, U, S = Verdict.PROVEN, Verdict.FAILED, Verdict.INCONCLUSIVE, Verdict.SKIPPED


def report(sample: Report, *results: tuple[str, str | None, Verdict]) -> Report:
    made = [
        CheckResult(
            check_id=check_id,
            title=check_id,
            control="admission",
            scope=scope,
            verdict=verdict,
            reason="because",
            positive_control=PositiveControl(description="twin", passed=verdict in (P, F)),
        )
        for check_id, scope, verdict in results
    ]
    return sample.model_copy(update={"results": made})


@pytest.mark.parametrize(
    ("before", "now", "is_news"),
    [
        (P, P, False),
        (P, F, True),
        (P, U, True),  # protection that can no longer be shown
        (P, S, True),
        (F, F, False),  # known and accepted
        (F, P, False),
        (F, U, False),
        (U, F, True),
        (U, U, False),
        (S, F, True),
        (S, S, False),
        (None, F, True),  # a new namespace without protection
        (None, P, False),
        (None, U, False),
    ],
)
def test_one_place_before_and_now(sample_report: Report, before, now, is_news: bool) -> None:
    earlier = [("a", "namespace/shop", before)] if before else []
    news = worse(
        report(sample_report, ("a", "namespace/shop", now)), report(sample_report, *earlier)
    )
    assert bool(news) == is_news


def test_a_falco_that_disappeared_is_news(sample_report: Report) -> None:
    # Before, every node had a result of its own. Now there is one: "no Falco pods found".
    baseline = report(sample_report, ("falco", "node/a", P), ("falco", "node/b", F))
    now = report(sample_report, ("falco", None, S))
    assert worse(now, baseline) == now.results


def test_a_falco_that_was_never_there_is_not(sample_report: Report) -> None:
    baseline = report(sample_report, ("falco", None, S), ("other", "node/a", P))
    assert worse(report(sample_report, ("falco", None, S)), baseline) == []


def test_places_and_checks_are_not_mixed_up(sample_report: Report) -> None:
    baseline = report(sample_report, ("a", "namespace/shop", F), ("b", "namespace/pay", F))
    now = report(sample_report, ("a", "namespace/pay", F), ("b", "namespace/shop", F))
    assert len(worse(now, baseline)) == 2


def test_a_deleted_namespace_or_node_is_not_news(sample_report: Report) -> None:
    baseline = report(sample_report, ("a", "namespace/old", P), ("a", "namespace/shop", P))
    assert worse(report(sample_report, ("a", "namespace/shop", P)), baseline) == []
