"""deploy/schedule.yaml, its alert and its guide: consistent, and as locked down as promised."""

from pathlib import Path

import pytest
import typer.main
import yaml

from clusterproof import __version__
from clusterproof.cli import app

ROOT = Path(__file__).parents[1]
GUIDE = (ROOT / "docs" / "schedule.md").read_text(encoding="utf-8")
SCHEDULE = (ROOT / "deploy" / "schedule.yaml").read_text(encoding="utf-8")
JOBS = {job["metadata"]["name"]: job for job in yaml.safe_load_all(SCHEDULE)}


def pod_of(job: dict) -> dict:
    return job["spec"]["jobTemplate"]["spec"]["template"]["spec"]


@pytest.fixture(params=JOBS)
def pod(request) -> dict:
    return pod_of(JOBS[request.param])


def test_the_two_jobs_differ_only_in_when_and_what() -> None:
    hourly, daily = yaml.safe_load_all(SCHEDULE)
    for job in (hourly, daily):
        del job["metadata"]["name"], job["spec"]["schedule"]
        del pod_of(job)["containers"][0]["args"]
    assert hourly == daily


def test_the_options_exist_and_only_the_daily_job_runs_real_pods() -> None:
    check = typer.main.get_command(app).commands["check"]
    chosen = {}
    for name, job in JOBS.items():
        [container] = pod_of(job)["containers"]
        command, *options = container["args"]
        assert command == "check"
        chosen[name] = check.make_context("check", options).params
    assert [p["canaries"] for p in chosen.values()] == [False, True]
    assert {p["exit_code"] for p in chosen.values()} == {1}
    assert chosen["clusterproof-daily"]["canary_namespace"] == "clusterproof"


def test_the_pods_have_no_more_rights_than_they_need(pod: dict) -> None:
    [container] = pod["containers"]
    assert container["securityContext"] == {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    assert pod["securityContext"]["runAsNonRoot"] is True
    assert not {"hostNetwork", "hostPID", "hostIPC"} & pod.keys()


def test_the_account_is_the_limited_one(pod: dict) -> None:
    limited = (ROOT / "deploy" / "limited-account.yaml").read_text(encoding="utf-8")
    accounts = [d for d in yaml.safe_load_all(limited) if d["kind"] == "ServiceAccount"]
    assert [a["metadata"]["name"] for a in accounts] == [pod["serviceAccountName"]]
    assert {job["metadata"]["namespace"] for job in JOBS.values()} == {"clusterproof"}


def test_the_guide_creates_exactly_what_the_pods_look_for(pod: dict) -> None:
    [container], [volume] = pod["containers"], pod["volumes"]
    accepted = volume["configMap"]["name"]
    assert f"kubectl create configmap {accepted} --namespace clusterproof" in GUIDE
    [baseline] = [arg for arg in container["args"] if arg.startswith("--baseline=")]
    folder, file = baseline.removeprefix("--baseline=").rsplit("/", 1)
    assert container["volumeMounts"][0]["mountPath"] == folder
    assert f"--from-file={file}=" in GUIDE
    [variable] = container["env"]
    secret = variable["valueFrom"]["secretKeyRef"]
    assert variable["name"] == "CLUSTERPROOF_WEBHOOK"
    assert f"kubectl create secret generic {secret['name']} --namespace clusterproof" in GUIDE
    assert f"--from-literal={secret['key']}=" in GUIDE


def test_a_missing_report_or_webhook_does_not_keep_the_pod_from_starting(pod: dict) -> None:
    # Kubernetes would let such a pod wait forever, without a word to anyone.
    assert pod["volumes"][0]["configMap"]["optional"] is True
    assert pod["containers"][0]["env"][0]["valueFrom"]["secretKeyRef"]["optional"] is True


def test_the_image_is_the_one_of_this_version(pod: dict) -> None:
    version = __version__.partition(".dev")[0]
    assert pod["containers"][0]["image"] == f"ghcr.io/musabnouman/clusterproof:{version}"


def test_the_alert_watches_both_jobs() -> None:
    rule = yaml.safe_load((ROOT / "deploy" / "schedule-alert.yaml").read_text(encoding="utf-8"))
    [alert] = rule["spec"]["groups"][0]["rules"]
    for name in JOBS:
        assert alert["expr"].count(f'cronjob="{name}"') == 2  # too old, or never
