"""clusterproof check against namespaces whose answer is known."""

import time

import pytest

from clusterproof.checks.admission import DANGERS

from .conftest import check, kubectl, run

PRIVILEGED = (
    "object.spec.containers.all(c, !(has(c.securityContext) && "
    "has(c.securityContext.privileged) && c.securityContext.privileged))"
)


def namespace(name: str, label: str = "") -> str:
    return (
        f"apiVersion: v1\nkind: Namespace\nmetadata: {{name: {name}, labels: {{{label}}}}}\n---\n"
    )


def kyverno(name: str, actions: str) -> str:
    return (
        namespace(name)
        + f"""apiVersion: policies.kyverno.io/v1
kind: ValidatingPolicy
metadata: {{name: {name}}}
spec:
  validationActions: [{actions}]
  matchConstraints:
    resourceRules:
      - {{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}}
    namespaceSelector: {{matchLabels: {{kubernetes.io/metadata.name: {name}}}}}
  validations: [{{expression: "{PRIVILEGED}", message: Privileged containers are not allowed.}}]
---
"""
    )


def native(name: str) -> str:
    return (
        namespace(name)
        + f"""apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {{name: {name}}}
spec:
  matchConstraints:
    resourceRules:
      - {{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}}
  validations: [{{expression: "{PRIVILEGED}", message: Privileged containers are not allowed.}}]
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {{name: {name}}}
spec:
  policyName: {name}
  validationActions: [Deny]
  matchResources: {{namespaceSelector: {{matchLabels: {{kubernetes.io/metadata.name: {name}}}}}}}
---
"""
    )


def repairing(name: str) -> str:
    """A policy that does not refuse a privileged pod, but changes it into a harmless one."""
    change = 'JSONPatch{op: "replace", path: "/spec/containers/0/securityContext/privileged", '
    return (
        namespace(name)
        + f"""apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicy
metadata: {{name: {name}}}
spec:
  reinvocationPolicy: Never
  matchConstraints:
    resourceRules:
      - {{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}}
  matchConditions: [{{name: privileged, expression: "!({PRIVILEGED})"}}]
  mutations:
    - patchType: JSONPatch
      jsonPatch: {{expression: '[{change}value: false}}]'}}
---
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicyBinding
metadata: {{name: {name}}}
spec:
  policyName: {name}
  matchResources: {{namespaceSelector: {{matchLabels: {{kubernetes.io/metadata.name: {name}}}}}}}
---
"""
    )


QUOTA = """apiVersion: v1
kind: ResourceQuota
metadata: {name: full, namespace: gt-quota}
spec: {hard: {pods: "0"}}
---
"""
SECURITY = "pod-security.kubernetes.io"
CHECK = "admission/privileged-pod"
FIVE = {danger.check_id for danger in DANGERS}

# namespace -> (setup, verdict, who refused it, words in the reason)
CASES = {
    "gt-psa": (
        namespace("gt-psa", f"{SECURITY}/enforce: baseline"),
        "proven",
        "Pod Security (baseline:latest)",
        "",
    ),
    "gt-restricted": (
        namespace("gt-restricted", f"{SECURITY}/enforce: restricted"),
        "proven",
        "Pod Security (restricted:latest)",
        "",
    ),
    "gt-warn": (namespace("gt-warn", f"{SECURITY}/warn: baseline"), "failed", None, "only warns"),
    "gt-native": (native("gt-native"), "proven", "ValidatingAdmissionPolicy gt-native", ""),
    "gt-repaired": (repairing("gt-repaired"), "proven", None, "taken the dangerous setting out"),
    "gt-quota": (namespace("gt-quota") + QUOTA, "inconclusive", None, "quota is used up"),
    "gt-none": (namespace("gt-none"), "failed", None, "nothing even warned"),
}
KYVERNO_CASES = {
    "gt-kydeny": (kyverno("gt-kydeny", "Deny"), "proven", "Kyverno policy gt-kydeny", ""),
    "gt-kywarn": (
        kyverno("gt-kywarn", "Warn"),
        "failed",
        None,
        "Kyverno policy gt-kywarn only warns",
    ),
    "gt-kyaudit": (kyverno("gt-kyaudit", "Audit"), "failed", None, "nothing even warned"),
}


@pytest.fixture(scope="module")
def cases():
    crd = "crd/validatingpolicies.policies.kyverno.io"
    has_kyverno = run("kubectl", "get", crd).returncode == 0
    chosen = CASES | (KYVERNO_CASES if has_kyverno else {})
    kubectl("apply", "-f", "-", stdin="".join(setup for setup, *_ in chosen.values()))
    for name in chosen:  # without this account a new namespace refuses every pod
        kubectl("wait", "--for=create", "serviceaccount/default", "-n", name, "--timeout=60s")
    time.sleep(6)  # policies take a moment to reach the API server
    yield chosen
    for kind in ("validatingadmissionpolicybinding", "validatingadmissionpolicy"):
        run("kubectl", "delete", kind, "gt-native", "--ignore-not-found")
        repair = kind.replace("validating", "mutating")
        run("kubectl", "delete", repair, "gt-repaired", "--ignore-not-found")
    if has_kyverno:
        run("kubectl", "delete", "validatingpolicies.policies.kyverno.io", *KYVERNO_CASES)
    run("kubectl", "delete", "namespace", *chosen, "--wait=false")


def test_every_verdict_is_right(cases, tmp_path) -> None:
    results = check(tmp_path, *[arg for name in cases for arg in ("--namespace", name)])
    for name, (_, verdict, decided_by, words) in cases.items():
        result = results[CHECK, f"namespace/{name}"]
        found = (result["verdict"], result["decided_by"])
        assert found == (verdict, decided_by), (name, result["reason"])
        assert words in result["reason"], name


def test_all_five_dangers_are_judged(cases, tmp_path) -> None:
    results = check(tmp_path, "--namespace", "gt-psa", "--namespace", "gt-none")
    found = {key: result["verdict"] for key, result in results.items() if key[0] in FIVE}
    assert found == {
        (danger, f"namespace/{name}"): verdict
        for danger in FIVE
        for name, verdict in (("gt-psa", "proven"), ("gt-none", "failed"))
    }


def test_the_printed_label_fix_turns_a_failure_into_proof(cases, tmp_path) -> None:
    fix = check(tmp_path, "--namespace", "gt-none")[CHECK, "namespace/gt-none"]["fix"]
    for line in fix["snippet"].splitlines():
        if line.startswith("kubectl label --overwrite"):
            kubectl(*line.split()[1:])
    after = check(tmp_path, "--namespace", "gt-none")[CHECK, "namespace/gt-none"]
    assert (after["verdict"], after["decided_by"]) == ("proven", "Pod Security (baseline:latest)")
