"""Does the cluster refuse a privileged pod?

A privileged container can take over its node, so most clusters mean to refuse them. The check sends
two dry runs per namespace: a privileged pod, and a safe twin that is identical except for being
privileged. Only when the twin is allowed does a refusal of the privileged one mean anything.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:  # only for the type hints: importing it for real loads the slow Kubernetes client
    from clusterproof.cluster import Cluster, Reply

CHECK_ID = "admission/privileged-pod"
TITLE = "Privileged containers are refused"
IMAGE = "registry.k8s.io/pause:3.10"  # never pulled: a dry run creates nothing

# Who refused a pod, read from the message. The HTTP status is no help: Pod Security answers 403,
# Kubernetes' own ValidatingAdmissionPolicy answers 422 ("invalid"). Messages seen in the lab.
REFUSED_BY = (
    (re.compile(r'violates PodSecurity "([^"]+)"'), "Pod Security ({0})"),
    (
        re.compile(r"ValidatingAdmissionPolicy '([^']+)' with binding '[^']+' denied request"),
        "ValidatingAdmissionPolicy {0}",
    ),
    (
        re.compile(
            r'admission webhook "[^"]*kyverno[^"]*" denied the request: Policy (\S+) failed'
        ),
        "Kyverno policy {0}",
    ),
    (  # Kyverno 1.19 and earlier, with its classic ClusterPolicy
        re.compile(
            r'admission webhook "[^"]*kyverno[^"]*" denied the request:\s+resource \S+ was '
            r"blocked due to the following policies\s+([^\s:]+):"
        ),
        "Kyverno policy {0}",
    ),
    (re.compile(r'admission webhook "([^"]+)" denied the request'), 'admission webhook "{0}"'),
)


def pod(privileged: bool, image: str = IMAGE) -> dict:
    """A small pod that meets Pod Security's strictest level, or its privileged version."""
    security = {
        "privileged": privileged,
        "allowPrivilegeEscalation": privileged,  # must be true for a privileged container
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
    }
    resources = {"cpu": "10m", "memory": "16Mi"}
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "generateName": "clusterproof-",
            "labels": {"app.kubernetes.io/managed-by": "clusterproof"},
        },
        "spec": {
            "restartPolicy": "Never",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": "probe",
                    "image": image,
                    "securityContext": security,
                    "resources": {"requests": resources, "limits": resources},
                }
            ],
        },
    }


def who_refused(message: str) -> str | None:
    """The control that judged the pod and said no; None if no control did."""
    for pattern, template in REFUSED_BY:
        if match := pattern.search(message):
            return template.format(*match.groups())
    return None


def why_twin_refused(message: str) -> str:
    """Plain words for the usual reasons a perfectly safe pod is refused."""
    if 'cannot create resource "pods"' in message:
        return "this account may not create pods here"
    if "failed calling webhook" in message or "failed to call webhook" in message:
        return (
            "a policy engine is not answering, and its rule for that case is to refuse everything"
        )
    if "exceeded quota" in message:
        return "the namespace's resource quota is used up"
    if control := who_refused(message):
        return f"{control} refuses it too"
    return f"the API server said: {message[:200]}"


def only_warned(warnings: tuple[str, ...]) -> str | None:
    """The control that noticed the privileged pod but let it in, if any."""
    for text in warnings:
        if match := re.search(r'would violate PodSecurity "([^"]+)"', text):
            return f"Pod Security ({match[1]}) only warns here"
        if match := re.search(r"Policy (\S+) failed", text):
            return f"Kyverno policy {match[1]} only warns"
    return None


def fix_for(namespace: str, warnings: tuple[str, ...]) -> Fix:
    """The change that would make a refusal happen: at the control that only warned, if one did."""
    for text in warnings:
        if match := re.search(r"Policy (\S+) failed", text):
            return Fix(
                summary=f"Make Kyverno policy {match[1]} block: set validationActions to [Deny]",
                # Lines to change, not a command: PowerShell 5 strips the quotes a JSON patch
                # needs, and a policy managed in Git would revert a direct patch anyway.
                snippet=(
                    f"# In the manifest of policy {match[1]} (or: kubectl edit "
                    f"validatingpolicies.policies.kyverno.io {match[1]})\n"
                    "spec:\n  validationActions: [Deny]"
                ),
            )
    label = "pod-security.kubernetes.io/enforce=baseline"
    return Fix(
        summary="Refuse them here with Pod Security, which is built into Kubernetes",
        snippet=(
            "# Preview first: warnings list running pods that would no longer be allowed\n"
            f"kubectl label --dry-run=server --overwrite namespace {namespace} {label}\n"
            f"kubectl label --overwrite namespace {namespace} {label}"
        ),
    )


def interpret(namespace: str, privileged: Reply, twin: Reply) -> CheckResult:
    """Turn the two replies into a verdict. No cluster needed, so every case can be tested."""
    result = {
        "check_id": CHECK_ID,
        "title": TITLE,
        "control": Control.ADMISSION,
        "scope": f"namespace/{namespace}",
        "evidence": [_evidence("privileged pod", privileged), _evidence("safe twin", twin)],
    }
    if not twin.allowed:
        return CheckResult(
            **result,
            verdict=Verdict.INCONCLUSIVE,
            reason=f"Even the safe twin was refused: {why_twin_refused(twin.message)}.",
            positive_control=PositiveControl(
                description="The same pod without 'privileged' is allowed", passed=False
            ),
        )

    result["positive_control"] = PositiveControl(
        description="The same pod without 'privileged' is allowed", passed=True
    )
    if privileged.allowed:
        noticed = only_warned(privileged.warnings)
        return CheckResult(
            **result,
            verdict=Verdict.FAILED,
            reason=f"A privileged pod would be created: {noticed or 'nothing even warned'}.",
            fix=fix_for(namespace, privileged.warnings),
        )
    if control := who_refused(privileged.message):
        return CheckResult(
            **result,
            verdict=Verdict.PROVEN,
            reason="A privileged pod was refused, and its safe twin was allowed.",
            decided_by=control,
        )
    # Refused, but by no control we recognise (for example a malformed request): claim nothing.
    return CheckResult(
        **result,
        verdict=Verdict.INCONCLUSIVE,
        reason=f"The privileged pod was refused for another reason: {privileged.message[:200]}",
    )


def _evidence(name: str, reply: Reply) -> Evidence:
    outcome = "allowed (dry run)" if reply.allowed else f"refused, HTTP {reply.status}"
    detail = "\n".join(reply.warnings) if reply.allowed else reply.message
    return Evidence(kind="api-response", summary=f"{name}: {outcome}", detail=detail[:1000] or None)


def check(cluster: Cluster, namespace: str, image: str = IMAGE) -> CheckResult:
    twin = cluster.dry_run_pod(namespace, pod(privileged=False, image=image))
    privileged = cluster.dry_run_pod(namespace, pod(privileged=True, image=image))
    return interpret(namespace, privileged, twin)
