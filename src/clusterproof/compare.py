"""What got worse since an earlier report?

This is how ClusterProof can run every hour without repeating what is already known and accepted:
the earlier report, the baseline, says what is normal here.
"""

from clusterproof.model import CheckResult, Report, Verdict


def worse(now: Report, baseline: Report) -> list[CheckResult]:
    """The results that are bad news compared with the baseline.

    A failure is news, unless the same check already failed in the same place. A result that says
    nothing (inconclusive or skipped) is news if there was proof before: in the same place, or
    anywhere when it is about the whole cluster, as when Falco has disappeared.
    """
    then = {(result.check_id, result.scope): result.verdict for result in baseline.results}
    once_proven = {r.check_id for r in baseline.results if r.verdict is Verdict.PROVEN}

    def is_news(result: CheckResult) -> bool:
        before = then.get((result.check_id, result.scope))
        if result.verdict is Verdict.PROVEN:
            return False
        if result.verdict is Verdict.FAILED:
            return before is not Verdict.FAILED
        whole_cluster = result.scope is None and result.check_id in once_proven
        return before is Verdict.PROVEN or whole_cluster

    return [result for result in now.results if is_news(result)]
