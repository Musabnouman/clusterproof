"""The delivery check: what the counts mean, and what can never be claimed from them."""

import pytest

from clusterproof.checks import delivery, detection
from clusterproof.checks.delivery import PORT, SELECTOR
from clusterproof.model import CheckResult, Control, Evidence, PositiveControl, Verdict

# Lines recorded from Falcosidekick 2.35.1 in the lab, and the same counts as 2.29 names them.
NEW = (
    "# TYPE falcosecurity_falcosidekick_inputs_total counter\n"
    'falcosecurity_falcosidekick_inputs_total{{source="requests",status="accepted"}} {received}\n'
    'falcosecurity_falcosidekick_inputs_total{{source="requests",status="rejected"}} 1\n'
    'falcosecurity_falcosidekick_outputs_total{{destination="webhook",status="ok"}} {ok}\n'
    'falcosecurity_falcosidekick_outputs_total{{destination="webhook",status="error"}} {errors}\n'
)
OLD = NEW.replace("falcosecurity_", "").replace("_total", "")
UNKNOWN = "# TYPE go_goroutines gauge\ngo_goroutines 12\n"
START = "2026/12/24 13:24:50 [INFO]  : Enabled Outputs: [{}]\n"


def page(received: int = 0, ok: int = 0, errors: int = 0, names: str = NEW) -> str:
    return names.format(received=received, ok=ok, errors=errors)


def detected(verdict: Verdict = Verdict.PROVEN, alerts: int = 2) -> CheckResult:
    """A result of the detection check, with one piece of evidence per alert."""
    control = PositiveControl(description="an ordinary action raised no alert", passed=True)
    skipped = verdict is Verdict.SKIPPED
    return CheckResult(
        check_id="detection/test-attacks",
        title="Falco notices test attacks",
        control=Control.RUNTIME_DETECTION,
        verdict=verdict,
        reason="recorded",
        positive_control=None if skipped else control,
        evidence=[Evidence(kind="alert", summary=f"alert {n}") for n in range(alerts)],
    )


class FakeCluster:
    """One Falcosidekick pod, whose metrics page changes from one reading to the next."""

    def __init__(self, *pages: str | None, restarts: tuple[int, ...] = (0,), ready="True") -> None:
        self.pages, self.restarts, self.ready = list(pages), list(restarts), ready
        self.installed, self.asked = True, []
        self.log = START.format("Webhook")

    def find_pods(self, selector: str, usually_in: str) -> list[dict]:
        assert selector == SELECTOR
        if not self.pages:
            return []
        restarts = self.restarts.pop(0) if len(self.restarts) > 1 else self.restarts[0]
        return [
            {
                "metadata": {"name": "sidekick-1", "namespace": "security"},
                "status": {
                    "conditions": [{"type": "Ready", "status": self.ready}],
                    "containerStatuses": [{"restartCount": restarts}],
                },
            }
        ]

    def deployment_exists(self, selector: str, usually_in: str) -> bool:
        return self.installed

    def log_start(self, namespace: str, pod: str, container: str) -> str | None:
        assert (namespace, pod, container) == ("security", "sidekick-1", "falcosidekick")
        return self.log

    def pod_get(self, namespace: str, pod: str, port: int, path: str) -> str | None:
        assert (namespace, pod, port) == ("security", "sidekick-1", PORT)
        self.asked.append(path)
        if path == "/":
            return None  # it answers 400, as the real one does
        return self.pages.pop(0) if len(self.pages) > 1 else self.pages[0]


class Clock:
    """Stands in for the time module: sleeping moves it forward at once."""

    now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture(autouse=True)
def fast_clock(monkeypatch) -> None:
    monkeypatch.setattr(delivery, "time", Clock())


def judge(cluster: FakeCluster, *found: CheckResult) -> list[CheckResult]:
    before = delivery.start(cluster)
    return delivery.check(cluster, before, list(found or [detected()]))


@pytest.mark.parametrize("names", [NEW, OLD], ids=["2.30 and later", "before 2.30"])
def test_only_what_happened_during_the_test_counts(names: str) -> None:
    old_errors = page(received=50, ok=40, errors=10, names=names)
    [result] = judge(FakeCluster(old_errors, page(52, 42, 10, names)))
    assert (result.verdict, result.scope) == (Verdict.PROVEN, "destination/webhook")
    assert "accepted all 2" in result.reason


@pytest.mark.parametrize(
    ("after", "verdict", "words"),
    [
        (page(received=2, ok=1, errors=1), Verdict.FAILED, "1 of 2 alerts did not get through"),
        (page(received=0), Verdict.FAILED, "only 0 arrived"),
        (page(received=1, ok=1), Verdict.FAILED, "only 1 arrived"),
        (page(received=2), Verdict.INCONCLUSIVE, "counted nothing for this destination"),
        (None, Verdict.INCONCLUSIVE, "could not be read"),
    ],
)
def test_verdict_for_what_was_counted(after: str | None, verdict: Verdict, words: str) -> None:
    [result] = judge(FakeCluster(page(), after))
    assert result.verdict is verdict
    assert words in result.reason
    assert (result.fix is not None) == (verdict is Verdict.FAILED)
    if result.fix:
        assert "--namespace security" in result.fix.snippet


def test_a_healthy_destination_costs_no_waiting() -> None:
    judge(FakeCluster(page(), page(2, 2)))
    assert delivery.time.now < 5


def test_a_destination_that_does_not_answer_is_waited_for() -> None:
    # Falcosidekick counts the failure only after 30 seconds. ClusterProof once stopped after a few
    # and said that there was no destination.
    silent, late = [page(received=2)] * 15, page(received=2, errors=1)
    [result] = judge(FakeCluster(page(), *silent, late))
    assert (result.verdict, result.scope) == (Verdict.FAILED, "destination/webhook")
    assert "1 of 1 alerts did not get through" in result.reason


@pytest.mark.parametrize("line", [START, START.replace("Outputs:", "Outputs :")])
def test_a_working_destination_does_not_hide_a_silent_one(line: str) -> None:
    cluster = FakeCluster(page(), page(2, 2))
    cluster.log = line.format("Webhook EventHub")
    silent, working = judge(cluster)
    assert (working.verdict, working.scope) == (Verdict.PROVEN, "destination/webhook")
    assert (silent.verdict, silent.scope) == (Verdict.INCONCLUSIVE, "destination/azureeventhub")
    assert "does not answer" in silent.reason


@pytest.mark.parametrize(
    ("log", "words"),
    [
        (START.format(""), "it has no destination"),
        ("2026/12/24 13:25:09 [INFO]  : Webhook - POST OK (200)\n", "no longer shows"),
        (None, "no longer shows"),
    ],
)
def test_nothing_sent_and_nothing_named(log: str | None, words: str) -> None:
    cluster = FakeCluster(page(), page(received=2))
    cluster.log = log
    [result] = judge(cluster)
    assert (result.verdict, result.scope) == (Verdict.INCONCLUSIVE, None)
    assert words in result.reason


def test_without_the_names_every_failure_still_gets_its_time() -> None:
    cluster = FakeCluster(page(), *[page(received=2)] * 15, page(received=2, errors=2))
    cluster.log = None
    [result] = judge(cluster)
    assert result.verdict is Verdict.FAILED


def test_unknown_names_are_never_read_as_zero() -> None:
    [result] = judge(FakeCluster(UNKNOWN))
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "could not be read" in result.reason


@pytest.mark.parametrize(
    ("component", "is_it"), [("core", True), (None, True), ("ui", False), ("ui-redis", False)]
)
def test_its_web_interface_is_not_mistaken_for_it(component: str | None, is_it: bool) -> None:
    # The labels that chart 9.2.2 of Falco sets; other ways to install it set only the name.
    labels = {"app.kubernetes.io/name": "falcosidekick", "app.kubernetes.io/component": component}

    def holds(part: str) -> bool:
        key, unequal, value = part.partition("!=")
        if unequal:
            return labels.get(key) != value
        key, _, value = part.partition("=")
        return labels.get(key) == value

    assert all(map(holds, SELECTOR.split(","))) is is_it


def test_a_restart_during_the_test_proves_nothing() -> None:
    # Pods are listed twice at the start, once to see whether any is ready, then for each reading.
    cluster = FakeCluster(page(received=9, ok=9), page(), restarts=(0, 0, 0, 1))
    [result] = judge(cluster)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "restarted" in result.reason


def test_counts_are_read_only_once_they_stop_changing() -> None:
    cluster = FakeCluster(page(), page(1, 1), page(2, 1), page(2, 2), page(2, 2))
    [result] = judge(cluster)
    assert result.verdict is Verdict.PROVEN


def test_the_control_request_is_sent_once_and_before_the_first_reading() -> None:
    cluster = FakeCluster(page(), page(2, 2))
    judge(cluster)
    assert cluster.asked[:2] == ["/", "/metrics"]
    assert cluster.asked.count("/") == 1


def test_installed_but_not_running_is_a_failure() -> None:
    [result] = judge(FakeCluster(page(), ready="False"))
    assert result.verdict is Verdict.FAILED
    assert "none of its pods is ready" in result.reason


@pytest.mark.parametrize(
    ("found", "verdicts"),
    [
        (detected(Verdict.SKIPPED, alerts=0), []),  # no Falco at all
        (detected(Verdict.FAILED, alerts=0), [Verdict.INCONCLUSIVE]),  # Falco raised nothing
    ],
)
def test_without_alerts_nothing_is_claimed(found: CheckResult, verdicts: list) -> None:
    results = judge(FakeCluster(page()), found)
    assert [result.verdict for result in results] == verdicts


def stuck(complaint: str = detection.HELD_UP[0]) -> CheckResult:
    """What the detection check says about a Falco whose first test alert is still waiting."""
    warning = Evidence(kind="log", summary="Falco's own complaint", detail=complaint)
    return detected(Verdict.FAILED, alerts=0).model_copy(update={"evidence": [warning]})


@pytest.mark.parametrize("complaint", detection.HELD_UP)
def test_a_stuck_falco_delivers_nothing_and_that_is_a_failure(complaint: str) -> None:
    cluster = FakeCluster(page())
    seen = [stuck(complaint), detected(alerts=0)]
    [result] = delivery.check(cluster, delivery.start(cluster), seen)
    assert result.verdict is Verdict.FAILED
    assert "No test alert left Falco" in result.reason
    assert "Falco itself says that alerts are waiting" in result.positive_control.description
    assert "--namespace security" in result.fix.snippet


def test_a_destination_is_not_proven_while_alerts_from_some_nodes_are_held_back() -> None:
    # Seen on k3s: the Falcos on two of three nodes could not reach Falcosidekick.
    cluster = FakeCluster(page(), page(received=2, ok=2))
    [result] = judge(cluster, stuck(), detected(alerts=2), stuck())
    assert (result.verdict, result.scope) == (Verdict.FAILED, "destination/webhook")
    assert "accepted all 2" in result.reason
    assert "those from 2 nodes are held back in Falco" in result.reason
    assert "http_output" in result.fix.summary


def test_a_missing_falcosidekick_explains_more_than_a_stuck_falco() -> None:
    cluster = FakeCluster(page(), ready="False")
    [result] = delivery.check(cluster, delivery.start(cluster), [stuck()])
    assert result.verdict is Verdict.FAILED
    assert "none of its pods is ready" in result.reason


def test_without_falcosidekick_the_check_is_skipped() -> None:
    cluster = FakeCluster()
    cluster.installed = False
    assert [result.verdict for result in judge(cluster)] == [Verdict.SKIPPED]


def test_a_falcosidekick_that_was_still_starting_proves_nothing() -> None:
    cluster = FakeCluster(page(2, 2))
    [result] = delivery.check(cluster, {}, [detected()])
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "not ready yet" in result.reason
