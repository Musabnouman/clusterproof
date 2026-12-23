"""deploy/schedule.yaml for real: the image runs in the cluster with the limited account. It stays
quiet while nothing changes, and warns when a protection breaks or when it cannot run."""

import json
from pathlib import Path

import pytest
import yaml

from .conftest import check, kubectl, run
from .test_delivery_lab import receiver  # noqa: F401  (a fixture)
from .test_detection_lab import falco_repo  # noqa: F401  (a fixture)
from .test_limited_account_lab import account  # noqa: F401  (a fixture)

ROOT = Path(__file__).parents[2]
SCHEDULE = ROOT / "deploy" / "schedule.yaml"
IN_IT = ("--namespace", "clusterproof")
CANARY_IMAGE = "docker.io/library/alpine:3.22"
METRIC = "kube_cronjob_status_last_successful_time"
PROMETHEUS = "docker.io/prom/prometheus:v3.17.0"

# A chat server in one line of shell: it prints every request and answers "OK".
CHAT = (
    "while :; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n'"
    " | nc -l -p 8080; echo; done"
)


@pytest.fixture(scope="module", autouse=True)
def schedule(account, tmp_path_factory):  # noqa: F811
    manifest = SCHEDULE.read_text(encoding="utf-8")
    [image] = {line.split()[-1] for line in manifest.splitlines() if " image: " in line}
    for command in (
        ("docker", "build", "--tag", image, str(ROOT)),
        ("kind", "load", "docker-image", image, "--name", "clusterproof-lab"),
    ):
        done = run(*command)
        assert done.returncode == 0, done.stderr[-800:]

    chat = ("chat", "--namespace", "gt-alerts")
    kubectl("run", *chat, f"--image={CANARY_IMAGE}", "--port=8080", "--", "sh", "-c", CHAT)
    kubectl("expose", "pod", *chat, "--port=8080")
    kubectl("wait", "pod", *chat, "--for=condition=Ready", "--timeout=60s")
    address = "http://chat.gt-alerts:8080/T000/B000/not-a-real-secret"
    kubectl(
        "create",
        "secret",
        "generic",
        "clusterproof-webhook",
        *IN_IT,
        f"--from-literal=address={address}",
    )
    accept(tmp_path_factory.mktemp("accepted"))
    # The lab's nodes cannot always download the usual canary image, so name the lab's own.
    named = "                - --canaries\n"
    assert manifest.count(named) == 1
    more = f"{named}                - --canary-image={CANARY_IMAGE}\n"
    kubectl("apply", "-f", "-", stdin=manifest.replace(named, more))
    yield
    # Everything else lives in the namespace, which goes away with the limited account.


def accept(folder: Path) -> None:
    """Say what is normal, as the guide describes it."""
    check(folder, "--canaries", "--canary-image", CANARY_IMAGE)
    run("kubectl", "delete", "configmap", "clusterproof-accepted", *IN_IT, "--ignore-not-found")
    report = f"--from-file=report.json={folder / 'report.json'}"
    kubectl("create", "configmap", "clusterproof-accepted", *IN_IT, report)


def run_job(which: str, name: str, ends: str) -> str:
    """Start a scheduled job by hand and wait for it to end as expected. Returns its log."""
    kubectl("create", "job", name, *IN_IT, f"--from=cronjob/clusterproof-{which}")
    done = run(
        "kubectl", "wait", f"job/{name}", *IN_IT, f"--for=condition={ends}", "--timeout=180s"
    )
    log = run("kubectl", "logs", f"job/{name}", *IN_IT).stdout
    about = kubectl("describe", "job,pod", *IN_IT, "--selector", f"job-name={name}")
    assert done.returncode == 0, f"{log}\n{about[-1500:]}"
    return log


def messages() -> list[str]:
    log = kubectl("logs", "chat", "--namespace", "gt-alerts")
    return [json.loads(line)["text"] for line in log.splitlines() if line.startswith('{"text"')]


@pytest.mark.parametrize("which", ["hourly", "daily"])
def test_a_run_without_news_is_good_and_quiet(which: str) -> None:
    before = len(messages())
    assert "Nothing is worse than in the report of" in run_job(which, f"quiet-{which}", "Complete")
    assert len(messages()) == before
    last = "jsonpath={.status.lastSuccessfulTime}"  # what the alert rule relies on
    assert kubectl("get", "cronjob", f"clusterproof-{which}", *IN_IT, "-o", last)


def test_a_protection_that_breaks_fails_the_run_and_warns_the_chat() -> None:
    label = "pod-security.kubernetes.io/enforce"
    kubectl("label", "namespace", "gt-guarded", f"{label}-")  # someone loses the label
    log = run_job("hourly", "news", "Failed")
    assert "5 worse than in the report of" in log
    assert "FAILED  Privileged containers are refused (namespace/gt-guarded)" in log
    warning = messages()[-1]
    assert "5 worse than in the accepted report" in warning
    assert "- FAILED: Privileged containers are refused (namespace/gt-guarded)" in warning
    kubectl("label", "namespace", "gt-guarded", f"{label}=baseline")
    assert "Nothing is worse" in run_job("hourly", "repaired", "Complete")


def test_a_run_without_an_accepted_report_says_so_in_the_chat() -> None:
    kubectl("delete", "configmap", "clusterproof-accepted", *IN_IT)
    log = run_job("hourly", "nothing-accepted", "Failed")
    assert "/accepted/report.json cannot be read" in log
    assert "could not run its checks" in messages()[-1]


def test_the_alert_rule_finds_its_metric_and_fires_only_when_it_should(tmp_path) -> None:
    # This one goes last: its new namespace would be news to every run after it.
    chart = ("kube-state-metrics", "--repo", "https://prometheus-community.github.io/helm-charts")
    place = ("--namespace", "gt-metrics", "--create-namespace", "--wait")
    done = run("helm", "install", "ksm", *chart, "--version", "9.2.0", *place)
    assert done.returncode == 0, done.stderr
    service = "/api/v1/namespaces/gt-metrics/services/ksm-kube-state-metrics:8080/proxy/metrics"
    found = [line for line in kubectl("get", "--raw", service).splitlines() if METRIC in line]
    for name in ("clusterproof-hourly", "clusterproof-daily"):
        labels = f'{METRIC}{{namespace="clusterproof",cronjob="{name}"}} '
        assert any(line.startswith(labels) for line in found), found

    rule = yaml.safe_load((ROOT / "deploy" / "schedule-alert.yaml").read_text(encoding="utf-8"))
    (tmp_path / "rules.yaml").write_text(yaml.safe_dump(rule["spec"]), encoding="utf-8")
    alert = {"severity": "warning", "namespace": "clusterproof"}
    hourly, daily = ({**alert, "cronjob": f"clusterproof-{n}"} for n in ("hourly", "daily"))

    def series(name: str, values: str) -> dict:
        labels = f'{{namespace="clusterproof",cronjob="clusterproof-{name}"}}'
        return {"series": f"{METRIC}{labels}", "values": values}

    def expect(at: str, *firing: dict) -> dict:
        texts = rule["spec"]["groups"][0]["rules"][0]["annotations"]
        return {
            "eval_time": at,
            "alertname": "ClusterProofHasNoGoodRun",
            "exp_alerts": [
                {
                    "exp_labels": labels,
                    "exp_annotations": {
                        **texts,
                        "summary": f"{labels['cronjob']} had no good run for too long",
                    },
                }
                for labels in firing
            ],
        }

    tests = [
        {  # both ran well once, at time 0, and never again
            "interval": "5m",
            "input_series": [series("hourly", "0x400"), series("daily", "0x400")],
            "alert_rule_test": [
                expect("2h"),
                expect("3h", hourly),
                expect("26h", hourly, daily),
            ],
        },
        {  # the hourly job does not exist, or never had a good run
            "interval": "5m",
            "input_series": [series("daily", "0x20")],
            "alert_rule_test": [expect("10m"), expect("1h", hourly)],
        },
    ]
    plan = {"rule_files": ["rules.yaml"], "evaluation_interval": "5m", "tests": tests}
    (tmp_path / "plan.yaml").write_text(yaml.safe_dump(plan), encoding="utf-8")
    tmp_path.chmod(0o755)  # Prometheus' image runs as another user
    tool = ("--entrypoint", "promtool", "--volume", f"{tmp_path}:/rules:ro", "--workdir", "/rules")
    done = run("docker", "run", "--rm", *tool, PROMETHEUS, "test", "rules", "plan.yaml")
    assert done.returncode == 0, done.stdout + done.stderr
