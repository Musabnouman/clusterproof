"""Break one protection in a fresh lab cluster, and see which tools notice.

    python research/03-silent-failures/bench.py SCENARIO REPORT.json

Every tool runs three times: twice while all is well, and once after the break. A tool noticed the
break if it then finds something bad that it did not find before. What differs between the first two
runs is noise. The method and our predictions are in README.md; the workflow benchmark.yml sets up
the cluster and the tools.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

LAB = Path(__file__).parents[2] / "lab"
NODES = ("control-plane", "worker", "worker2")
SMALL = "docker.io/library/alpine:3.22"
RECEIVER = "docker.io/falcosecurity/falcosidekick:2.35.1"
PSA = "pod-security.kubernetes.io"
# Trivy looks at every node with a helper pod, which has to be allowed onto the reserved ones too.
TAINTS = "dedicated=gpu:NoSchedule,node-role.kubernetes.io/control-plane=:NoSchedule"


def run(*command: str, stdin: str | None = None, check: bool = True, **more) -> str:
    done = subprocess.run(command, input=stdin, capture_output=True, text=True, **more)
    if check and done.returncode:
        raise RuntimeError(f"{' '.join(command)[:200]}: {(done.stderr or done.stdout)[-600:]}")
    return done.stdout


def kubectl(*args: str, stdin: str | None = None) -> str:
    return run("kubectl", *args, stdin=stdin)


# --- The healthy cluster ---------------------------------------------------------------------

APPS = "\n---\n".join(
    f"""apiVersion: apps/v1
kind: Deployment
metadata: {{name: {app}, namespace: {namespace}}}
spec:
  selector: {{matchLabels: {{app: {app}}}}}
  template:
    metadata: {{labels: {{app: {app}}}}}
    spec:
      automountServiceAccountToken: false
      securityContext: {{runAsNonRoot: true, runAsUser: 65532, seccompProfile: {{type: RuntimeDefault}}}}
      containers:
        - name: {app}
          image: registry.k8s.io/pause:3.10
          resources: {{requests: {{cpu: 10m, memory: 16Mi}}, limits: {{cpu: 50m, memory: 32Mi}}}}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {{drop: [ALL]}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: deny-by-default, namespace: {namespace}}}
spec: {{podSelector: {{}}, policyTypes: [Ingress, Egress]}}"""
    for namespace, app in (("shop", "web"), ("pay", "api"))
)
NOT_PRIVILEGED = (
    "object.spec.containers.all(c, !(has(c.securityContext) && "
    "has(c.securityContext.privileged) && c.securityContext.privileged))"
)
KYVERNO_POLICY = f"""apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata: {{name: no-privileged-pods}}
spec:
  validationActions: [Deny]
  matchConstraints:
    resourceRules:
      - {{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}}
    namespaceSelector: {{matchLabels: {{kubernetes.io/metadata.name: pay}}}}
  validations:
    - {{expression: "{NOT_PRIVILEGED}", message: Privileged containers are not allowed.}}"""


def falco(
    *settings: str, everywhere: bool = True, webhook: str = "http://receiver.alerts:8080"
) -> None:
    chart = ("falco", "--repo", "https://falcosecurity.github.io/charts", "--version", "9.2.2")
    more = ["--set", "falcosidekick.enabled=true"]
    more += ["--set", f"falcosidekick.config.webhook.address={webhook}"]
    if everywhere:
        more += ["--set-json", 'tolerations=[{"operator":"Exists"}]']
    values = (
        "--namespace",
        "falco",
        "--create-namespace",
        "--values",
        str(LAB / "falco-values.yaml"),
    )
    run("helm", "upgrade", "--install", "falco", *chart, *values, *more, *settings, "--wait")
    kubectl("rollout", "status", "daemonset/falco", "--namespace", "falco", "--timeout=180s")


def set_up() -> None:
    """Two protected apps, Kyverno with one policy, and Falco with a way out for its alerts."""
    for namespace in ("shop", "pay", "alerts"):
        kubectl("create", "namespace", namespace)
    kubectl("label", "namespace", "shop", f"{PSA}/enforce=baseline")
    run(
        *("helm", "install", "kyverno", "kyverno", "--version", "3.10.0", "--wait", "--timeout=5m"),
        *("--repo", "https://kyverno.github.io/kyverno", "--namespace", "kyverno"),
        *("--create-namespace", "--values", str(LAB / "kyverno-values.yaml")),
        *("--set", "features.policyExceptions.enabled=true"),
        *("--set", "features.policyExceptions.namespace=kyverno"),
    )
    kubectl("apply", "-f", "-", stdin=APPS)
    until(lambda: "created" in kubectl("apply", "-f", "-", stdin=KYVERNO_POLICY), "the policy")
    until(lambda: "denied" in try_privileged("pay"), "Kyverno to refuse")
    in_it = ("--namespace", "alerts")
    kubectl("create", "deployment", "receiver", f"--image={RECEIVER}", *in_it)
    kubectl("expose", "deployment", "receiver", "--port=8080", "--target-port=2801", *in_it)
    kubectl("rollout", "status", "deployment/receiver", "--timeout=120s", *in_it)
    falco()


def try_privileged(namespace: str, labels: str = "") -> str:
    """What the cluster answers to a privileged pod, as a dry run."""
    pod = json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "try", "labels": json.loads(labels or "{}")},
            "spec": {
                "containers": [
                    {"name": "a", "image": SMALL, "securityContext": {"privileged": True}}
                ]
            },
        }
    )
    command = ["kubectl", "create", "--dry-run=server", "--namespace", namespace, "-f", "-"]
    done = subprocess.run(command, input=pod, capture_output=True, text=True)
    return done.stdout + done.stderr


def until(good: Callable[[], bool], what: str, seconds: int = 90) -> None:
    deadline = time.monotonic() + seconds
    while True:
        try:
            if good():
                return
        except RuntimeError:
            pass
        if time.monotonic() > deadline:
            raise RuntimeError(f"waited too long for {what}")
        time.sleep(2)


# --- The breaks --------------------------------------------------------------------------------
# Each one is a change that people really make, or a failure that really happens. Where the effect
# can be seen from outside, the break checks that it is there.


def psa_label_lost() -> None:
    kubectl("label", "namespace", "shop", f"{PSA}/enforce-")
    until(lambda: "created" in try_privileged("shop"), "the pod to be let in")


def psa_only_warns() -> None:
    kubectl("label", "namespace", "shop", f"{PSA}/enforce-", f"{PSA}/warn=baseline")
    until(lambda: "created" in try_privileged("shop"), "the pod to be let in")


def kyverno_only_audits() -> None:
    change = json.dumps({"spec": {"validationActions": ["Audit"]}})
    name = "validatingpolicies.policies.kyverno.io/no-privileged-pods"
    kubectl("patch", name, "--type=merge", "--patch", change)
    until(lambda: "created" in try_privileged("pay"), "the pod to be let in")


def kyverno_gone() -> None:
    in_it = ("--namespace", "kyverno")
    kubectl("scale", "deployment/kyverno-admission-controller", "--replicas=0", *in_it)
    until(lambda: "created" in try_privileged("pay"), "the pod to be let in")


def kyverno_exception() -> None:
    kubectl(
        *("apply", "-f", "-"),
        stdin="""apiVersion: policies.kyverno.io/v1
kind: PolicyException
metadata: {name: debugging, namespace: kyverno}
spec:
  policyRefs: [{name: no-privileged-pods, kind: ValidatingPolicy}]
  matchConditions:
    - {name: debug-pods, expression: "has(object.metadata.labels) && 'debug' in object.metadata.labels"}""",
    )
    until(lambda: "created" in try_privileged("pay", '{"debug": "yes"}'), "the exception to work")


def pods_can_edit() -> None:
    binding = ("web-can-edit", "--clusterrole=edit", "--serviceaccount=shop:default")
    kubectl("create", "rolebinding", *binding, "--namespace", "shop")


def everyone_can_view() -> None:
    who = ("--clusterrole=view", "--group=system:authenticated")
    kubectl("create", "clusterrolebinding", "everyone-can-view", *who)


def falco_skips_a_node() -> None:
    falco(everywhere=False)  # the chart's default tolerations


def falco_priority_raised() -> None:
    falco("--set", "falco.priority=emergency")


def falco_rule_off() -> None:
    rule = "- rule: Terminal shell in container\n  enabled: false\n  override: {enabled: replace}\n"
    falco("--set-json", f"customRules={json.dumps({'less-noise.yaml': rule})}")


def falco_output_stuck() -> None:
    kubectl(
        *("apply", "-f", "-"),
        stdin="""apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: falco, namespace: falco}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/name: falco}}
  policyTypes: [Egress]
  egress: [{ports: [{port: 53, protocol: UDP}, {port: 53, protocol: TCP}]}]""",
    )
    # A connection that is already open stays open, so start Falco again, as any update would.
    kubectl("rollout", "restart", "daemonset/falco", "--namespace", "falco")
    kubectl("rollout", "status", "daemonset/falco", "--namespace", "falco", "--timeout=180s")


def falcosidekick_gone() -> None:
    in_it = ("--namespace", "falco")
    kubectl("scale", "deployment/falco-falcosidekick", "--replicas=0", *in_it)
    gone = ("--selector=app.kubernetes.io/name=falcosidekick", "--for=delete", "--timeout=90s")
    kubectl("wait", "pods", *gone, *in_it)


def alerts_lost() -> None:
    falco(webhook="http://receiver.alerts:9999")  # nobody listens there


def policies_ignored_on_a_node() -> None:
    freeze = "pgrep -x kindnetd | xargs -r kill -STOP"
    run("docker", "exec", "clusterproof-lab-worker", "sh", "-c", freeze)


SCENARIOS = {
    breaks.__name__.replace("_", "-"): breaks
    for breaks in (
        psa_label_lost,
        psa_only_warns,
        kyverno_only_audits,
        kyverno_gone,
        kyverno_exception,
        pods_can_edit,
        everyone_can_view,
        falco_skips_a_node,
        falco_priority_raised,
        falco_rule_off,
        falco_output_stuck,
        falcosidekick_gone,
        alerts_lost,
        policies_ignored_on_a_node,
    )
}


# --- The tools ---------------------------------------------------------------------------------
# Each returns everything bad it says, one line per problem and place. Names that change with every
# run, such as those of pods, are replaced by the name of what created them.


def steady(name: str) -> str:
    """web-7c9d8f6b5c-x2x4z and web-7c9d8f6b5c become web. Kubernetes picks random names from these
    characters only: without vowels, they never form a word."""
    some = "[bcdfghjklmnpqrstvwxz2456789]"
    return re.sub(f"(-{some}{{8,10}})?-{some}{{5}}$|-{some}{{8,10}}$", "", name)


def kubernetes() -> list[str]:
    """What 'kubectl get' shows: is every pod ready, and does every workload have all its pods?"""
    found = []
    for item in json.loads(kubectl("get", "nodes,pods", "--all-namespaces", "-o", "json"))["items"]:
        ready = [c for c in item["status"].get("conditions", []) if c["type"] == "Ready"]
        done = item["status"].get("phase") == "Succeeded"
        if not done and not (ready and ready[0]["status"] == "True"):
            place = item["metadata"].get("namespace", "")
            found.append(f"{item['kind']} {place}/{steady(item['metadata']['name'])} is not ready")
    kinds = "deployments,daemonsets,statefulsets"
    for item in json.loads(kubectl("get", kinds, "--all-namespaces", "-o", "json"))["items"]:
        status = item["status"]
        wanted = status.get("desiredNumberScheduled", item["spec"].get("replicas", 0))
        ready = status.get("numberReady", status.get("readyReplicas", 0))
        if ready < wanted:
            meta = item["metadata"]
            found.append(f"{item['kind']} {meta['namespace']}/{meta['name']} is not complete")
    return found


def kube_bench() -> list[str]:
    """The CIS benchmark, on every node. WARN means: a person has to look."""
    found = []
    for node in NODES:
        targets = "master,controlplane,etcd,node,policies" if node == "control-plane" else "node"
        home = "/opt/kube-bench"
        text = run(
            *("docker", "exec", "--env", "KUBECONFIG=/etc/kubernetes/admin.conf"),
            *(f"clusterproof-lab-{node}", f"{home}/kube-bench", "run", "--targets", targets),
            *("--config-dir", f"{home}/cfg", "--config", f"{home}/cfg/config.yaml", "--json"),
        )
        for section in json.loads(text)["Controls"]:
            for group in section["tests"]:
                for test in group["results"]:
                    if test["status"] in ("FAIL", "WARN"):
                        number, what = test["test_number"], test["test_desc"]
                        found.append(f"{node}: {test['status']} {number} {what}")
    return found


def kubescape() -> list[str]:
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "out.json"
        frameworks = os.environ["KUBESCAPE_FRAMEWORKS"]
        run(
            *("kubescape", "scan", "framework", frameworks, "--keep-local"),
            *("--format", "json", "--output", str(out)),
        )
        report = json.loads(out.read_text(encoding="utf-8"))
    return [
        f"{control['controlID']} {control.get('name', '')}: {result['resourceID']}"
        for result in report["results"]
        for control in result.get("controls", [])
        if control["status"]["status"] == "failed"
    ]


def trivy() -> list[str]:
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "out.json"
        run(
            *("trivy", "kubernetes", "--report", "all", "--scanners", "misconfig,rbac"),
            *("--skip-images", "--tolerations", TAINTS, "--quiet"),
            *("--timeout", "10m", "--format", "json", "--output", str(out)),
        )
        report = json.loads(out.read_text(encoding="utf-8"))
    found = []

    def look(part, place: str) -> None:
        if isinstance(part, list):
            for item in part:
                look(item, place)
        elif isinstance(part, dict):
            if "Kind" in part and "Name" in part:
                place = f"{part['Kind']} {part.get('Namespace', '')}/{steady(part['Name'])}"
            for problem in part.get("Misconfigurations") or []:
                if problem.get("Status", "FAIL") == "FAIL":
                    found.append(f"{problem['ID']} {problem.get('Title', '')}: {place}")
            for key, value in part.items():
                if key != "Misconfigurations":
                    look(value, place)

    look(report, "")
    return found


def kimera() -> list[str]:
    """Its control validation, in the namespaces of both apps."""
    found = []
    for namespace in ("shop", "pay"):
        text = run("kimera", "--non-interactive", "-n", namespace, "validate-control", "--json")
        reports, rest = [], text
        while (start := rest.find("{\n")) >= 0:
            report, end = json.JSONDecoder().raw_decode(rest[start:])
            reports.append(report)
            rest = rest[start + end :]
        if len(reports) != 3:
            raise RuntimeError(f"expected 3 reports, got {len(reports)}: {text[-600:]}")
        found += [
            f"{namespace}: {test['verdict']} {test['control_name']}: {test['test_description']}"
            for report in reports
            for test in report["results"]
            if test["verdict"] in ("fail", "error")
        ]
    return found


def clusterproof() -> list[str]:
    with tempfile.TemporaryDirectory() as folder:
        out = Path(folder) / "out.json"
        run("clusterproof", "check", "--canaries", "--canary-image", SMALL, "--output", str(out))
        report = json.loads(out.read_text(encoding="utf-8"))
    return [
        f"{result['verdict']} {result['check_id']} {result['scope'] or ''}: {result['reason']}"
        for result in report["results"]
        if result["verdict"] in ("failed", "inconclusive")
    ]


TOOLS = (kubernetes, kube_bench, trivy, kubescape, kimera, clusterproof)


def everything() -> set[str]:
    """The names of all namespaces and pods."""
    names = run("kubectl", "get", "namespaces,pods", "--all-namespaces", "--output", "name")
    return set(names.split())


def ask_all() -> dict[str, dict]:
    answers = {}
    there = everything()
    for tool in TOOLS:
        started = time.monotonic()
        try:
            answer = {"found": sorted(set(tool()))}
        except (RuntimeError, ValueError, KeyError) as error:
            answer = {"broke": f"{type(error).__name__}: {error}"[:900]}
        answer["seconds"] = round(time.monotonic() - started, 1)
        answers[tool.__name__] = answer
        said = answer.get("broke") or f"{len(answer['found'])} problems"
        print(f"  {tool.__name__}: {said} ({answer['seconds']} s)", flush=True)
        # Some tools start pods of their own. The next tool must not report those as problems.
        until(lambda: everything() <= there, f"{tool.__name__} to clean up")
    return answers


def main() -> None:
    scenario, out = sys.argv[1], Path(sys.argv[2])
    breaks = SCENARIOS[scenario]
    set_up()
    phases = {}
    for phase in ("healthy", "healthy again", "broken"):
        if phase == "broken":
            breaks()
            time.sleep(15)  # let it settle
        print(f"{phase}:", flush=True)
        phases[phase] = ask_all()
    out.write_text(json.dumps({"scenario": scenario, "phases": phases}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
