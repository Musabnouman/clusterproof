"""Ground truth: Kyverno 1.20 in the lab.

What a dry run shows for each policy setting, whether Audit leaves any trace, and what happens
to admission during two kinds of Kyverno outage: evicted with no room to restart, and scaled to
zero. Every policy setting gets its own namespace, so all are tested at the same time.
Needs Kyverno installed from lab/kyverno-values.yaml (see docs/lab.md). Research evidence, not
product code. Cleans up what it creates and always scales Kyverno back up.
Run: python research/01-lab-ground-truth/kyverno.py   (about 90 seconds; Kyverno restarts twice)
"""

import json
import time
from concurrent.futures import ThreadPoolExecutor

from labkit import check, kubectl

# setting -> extra spec lines for a policy that refuses privileged containers
SETTINGS = {
    "default": "",  # nothing about actions, and failurePolicy left out (Fail)
    "warn": "  validationActions: [Warn]\n",
    "audit": "  validationActions: [Audit]\n",
    "deny": "  validationActions: [Deny]\n",
    "ignore": "  failurePolicy: Ignore\n",
}
NO_POLICY = "none"  # a namespace with no policy: the control for "is the API itself fine?"
WEBHOOK_CONFIG = "kyverno-resource-validating-webhook-cfg"
ADMISSION = ("-n", "kyverno", "deploy/kyverno-admission-controller")

# The classic policy type, as written for Kyverno 1.19 and earlier.
LEGACY = """
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {name: gt-legacy}
spec:
  rules:
    - name: no-privileged
      match: {any: [{resources: {kinds: [Pod], namespaces: [gt-kv-default]}}]}
      validate:
        failureAction: Enforce
        message: Privileged containers are not allowed.
        pattern: {spec: {containers: [{=(securityContext): {=(privileged): "false"}}]}}
"""

POD = """
apiVersion: v1
kind: Pod
metadata: {name: gt-pod}
spec:
  containers:
    - name: c
      image: docker.io/library/alpine:3.22
      imagePullPolicy: Never
      command: ["sleep", "3600"]
      securityContext: {privileged: %s}
"""


def ns(setting):
    return f"gt-kv-{setting}"


def policy(setting):
    """A ValidatingPolicy limited to its own namespace, named after it."""
    return f"""
apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata: {{name: {ns(setting)}}}
spec:
{SETTINGS[setting]}  matchConstraints:
    resourceRules:
      - {{apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods]}}
    namespaceSelector: {{matchLabels: {{kubernetes.io/metadata.name: {ns(setting)}}}}}
  validations:
    - expression: "object.spec.containers.all(c, !(has(c.securityContext) && has(c.securityContext.privileged) && c.securityContext.privileged))"
      message: Privileged containers are not allowed.
---"""


def dry_run(setting, privileged):
    """Send the pod to the setting's namespace as a dry run. Returns (verdict, reply text)."""
    code, out, err = kubectl(
        "create",
        "--dry-run=server",
        "-n",
        ns(setting),
        "-f",
        "-",
        stdin=POD % str(privileged).lower(),
    )
    return ("refused" if code else "allowed"), (out + err).strip()


def until(condition, limit):
    """Seconds until `condition()` is true, or None after `limit` seconds."""
    start = time.monotonic()
    while time.monotonic() - start < limit:
        if condition():
            return round(time.monotonic() - start, 1)
        time.sleep(0.5)
    return None


def audit_results(kind):
    """Results recorded for the Audit policy in the given kind of report."""
    _, out, _ = kubectl("get", kind, "-n", ns("audit"), "-o", "json")
    found = []
    for report in json.loads(out or '{"items": []}')["items"]:
        results = report.get("results") or report.get("spec", {}).get("results") or []
        found += [r.get("result") for r in results if r.get("policy") == ns("audit")]
    return found


def kyverno_webhooks():
    """How many validating webhook configurations Kyverno has registered right now."""
    _, out, _ = kubectl("get", "validatingwebhookconfigurations", "-o", "name")
    return sum(1 for name in out.split() if "/kyverno-" in name)


def during_outage(pool):
    """Dry runs while Kyverno is down: the safe twin where the policy says Fail and where there is
    no policy, and the privileged pod where the policy says Ignore."""
    cases = {"default": False, "ignore": True, NO_POLICY: False}
    replies = dict(zip(cases, pool.map(lambda s: dry_run(s, cases[s]), cases), strict=True))
    for s, (verdict, text) in replies.items():
        print(f"    {s}: {verdict} | {text.splitlines()[-1][-160:]}")
    return {s: verdict for s, (verdict, _) in replies.items()}


def wait_ready(started):
    kubectl("rollout", "status", *ADMISSION, "--timeout=180s")
    until(lambda: kyverno_webhooks() > 0, 60)
    print(f"    back after {round(time.monotonic() - started, 1)} s")


def scale_admission(replicas):
    """Scale Kyverno's admission controller; return the seconds until it is gone or ready."""
    start = time.monotonic()
    kubectl("scale", *ADMISSION, f"--replicas={replicas}")
    if replicas:
        kubectl("rollout", "status", *ADMISSION, "--timeout=180s")
    else:
        kubectl(
            "-n",
            "kyverno",
            "wait",
            "--for=delete",
            "pod",
            "--timeout=120s",
            "-l",
            "app.kubernetes.io/component=admission-controller",
        )
    return round(time.monotonic() - start, 1)


def main():
    settings = [*SETTINGS, NO_POLICY]
    kubectl(
        "apply",
        "-f",
        "-",
        stdin="".join(
            f"\napiVersion: v1\nkind: Namespace\nmetadata: {{name: {ns(s)}}}\n---" for s in settings
        ),
    )
    results = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        try:
            print("== Legacy policy type")
            code, _, err = kubectl("apply", "-f", "-", stdin=LEGACY)
            print("   ", err.strip().splitlines()[-1][:200])
            results.append(
                check(
                    "K1 Kyverno 1.20 refuses a legacy ClusterPolicy",
                    code != 0 and "removed execution of legacy" in err,
                    True,
                )
            )

            print("== ValidatingPolicy: what a dry run shows per setting")
            kubectl("apply", "-f", "-", stdin="".join(policy(s) for s in SETTINGS))
            loud = [s for s in SETTINGS if s != "audit"]  # settings whose reply names the policy
            took = until(
                lambda: all(
                    list(pool.map(lambda s: f"Policy {ns(s)} failed" in dry_run(s, True)[1], loud))
                ),
                40,
            )
            print(f"    all loud settings active after {took} s")
            real_pod = (POD % "true").replace("gt-pod", "gt-real")  # not a dry run, so its own name
            kubectl("create", "-n", ns("audit"), "-f", "-", stdin=real_pod)
            report_started = time.monotonic()
            privileged = dict(
                zip(settings, pool.map(lambda s: dry_run(s, True), settings), strict=True)
            )
            twins = dict(
                zip(settings, pool.map(lambda s: dry_run(s, False), settings), strict=True)
            )
            expected = {
                "default": "refused",
                "warn": "allowed",
                "audit": "allowed",
                "deny": "refused",
                "ignore": "refused",
                NO_POLICY: "allowed",
            }
            results.append(
                check(
                    "K2 privileged pod, verdict per setting",
                    {s: v for s, (v, _) in privileged.items()},
                    expected,
                )
            )
            results.append(
                check(
                    "K2 reply names the policy, per setting",
                    {s: f"Policy {ns(s)} failed" in t for s, (_, t) in privileged.items()},
                    {
                        "default": True,
                        "warn": True,
                        "audit": False,
                        "deny": True,
                        "ignore": True,
                        NO_POLICY: False,
                    },
                )
            )
            results.append(
                check(
                    "K2 positive control: the twin is allowed everywhere",
                    {v for v, _ in twins.values()},
                    {"allowed"},
                )
            )
            print("    refusal:", privileged["default"][1].splitlines()[-1][-150:])

            _, out, _ = kubectl(
                "get", "validatingwebhookconfiguration", WEBHOOK_CONFIG, "-o", "json"
            )
            scopes = {
                w.get("namespaceSelector", {})
                .get("matchLabels", {})
                .get("kubernetes.io/metadata.name")
                for w in json.loads(out)["webhooks"]
                if w["name"].startswith("vpol.")
            }
            results.append(
                check(
                    "K3 each policy's webhook covers only that policy's namespace",
                    scopes,
                    {ns(s) for s in SETTINGS},
                )
            )

            waited = until(
                lambda: "fail" in audit_results("ephemeralreports.reports.kyverno.io"), 15
            )
            print(f"    Audit: intermediate report 'fail' {waited} s after the pod was created")
            results.append(
                check(
                    "K4 Audit left a trace: an intermediate report saying 'fail'",
                    waited is not None,
                    True,
                )
            )

            print("== Outage 1: evicted, no node will take Kyverno")
            nodes = kubectl("get", "nodes", "-o", "name")[1].split()
            kubectl("cordon", *nodes)
            started = time.monotonic()
            kubectl(
                "-n",
                "kyverno",
                "delete",
                "pod",
                "-l",
                "app.kubernetes.io/component=admission-controller",
                "--wait=true",
            )
            time.sleep(2)
            print(
                f"    gone after {round(time.monotonic() - started - 2, 1)} s;"
                f" webhook configurations left: {kyverno_webhooks()}"
            )
            results.append(check("K5 the webhooks stay registered", kyverno_webhooks() > 0, True))
            results.append(
                check(
                    "K5 verdicts: Fail refuses even the safe twin; Ignore admits the "
                    "privileged pod; no policy unaffected",
                    during_outage(pool),
                    {"default": "refused", "ignore": "allowed", NO_POLICY: "allowed"},
                )
            )
            kubectl("uncordon", *nodes)
            wait_ready(started)

            final = audit_results("policyreports.wgpolicyk8s.io")
            print(
                f"    final PolicyReport {round(time.monotonic() - report_started)} s after the pod"
                f" was created: {final or 'not written yet'} (information only: its delay varies)"
            )

            print("== Outage 2: the admission controller is scaled to zero")
            started = time.monotonic()
            print(
                f"    gone after {scale_admission(0)} s; webhook configurations left:"
                f" {kyverno_webhooks()}"
            )
            results.append(check("K6 Kyverno deleted its own webhooks", kyverno_webhooks(), 0))
            results.append(
                check(
                    "K6 verdicts: every policy is off, even Fail, with no error",
                    during_outage(pool),
                    {"default": "allowed", "ignore": "allowed", NO_POLICY: "allowed"},
                )
            )
            kubectl("scale", *ADMISSION, "--replicas=1")
            wait_ready(started)
            recovered = until(lambda: dry_run("default", True)[0] == "refused", 30)
            results.append(
                check("K7 Kyverno back: privileged refused again", recovered is not None, True)
            )
        finally:
            kubectl("uncordon", *kubectl("get", "nodes", "-o", "name")[1].split())
            kubectl("scale", *ADMISSION, "--replicas=1")
            kubectl("delete", "validatingpolicy", *[ns(s) for s in SETTINGS], "--ignore-not-found")
            kubectl("delete", "namespace", *[ns(s) for s in settings], "--wait=false")

    print(f"\n{sum(results)}/{len(results)} findings match expectations")


if __name__ == "__main__":
    main()
