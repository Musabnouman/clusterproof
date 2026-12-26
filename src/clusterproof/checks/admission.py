"""Does the cluster refuse dangerous pods?

Each of these pods could take over its node or spy on it, so most clusters mean to refuse them. The
check sends dry runs: a safe pod, and dangerous versions of it that differ in exactly one thing.
Only when the safe twin is allowed does the refusal of a dangerous one mean anything.

Some policies do not refuse a dangerous pod but repair it. The answer to a dry run holds the pod as
it would be created, so that can be told apart from a pod that really gets in.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from typing import TYPE_CHECKING

from clusterproof.answers import ClusterError, Reply, full_stop
from clusterproof.model import CheckResult, Control, Evidence, Fix, PositiveControl, Verdict

if TYPE_CHECKING:  # only for the type hints: importing it for real loads the slow Kubernetes client
    from clusterproof.cluster import Cluster

IMAGE = "registry.k8s.io/pause:3.10"  # never pulled: a dry run creates nothing


@dataclass(frozen=True)
class Danger:
    """One way in which a pod can be dangerous."""

    check_id: str
    title: str  # what a good cluster does
    pod: dict  # what changes in the pod's spec
    container: dict  # what changes in its container
    still_in: Callable[[dict], bool]  # does the spec of the pod that would be created have it?


def _security(spec: dict) -> list[dict]:
    """The security settings of every container: a policy may have added some."""
    return [container.get("securityContext") or {} for container in spec["containers"]]


DANGERS = (
    Danger(
        "admission/privileged-pod",
        "Privileged containers are refused",
        pod={},
        container={"securityContext": {"privileged": True, "allowPrivilegeEscalation": True}},
        still_in=lambda spec: any(own.get("privileged") for own in _security(spec)),
    ),
    Danger(
        "admission/host-disk",
        "Pods that open the node's disk are refused",
        pod={"volumes": [{"name": "host", "hostPath": {"path": "/"}}]},
        container={"volumeMounts": [{"name": "host", "mountPath": "/host"}]},
        still_in=lambda spec: any("hostPath" in volume for volume in spec.get("volumes") or []),
    ),
    Danger(
        "admission/host-network",
        "Pods that use the node's own network are refused",
        pod={"hostNetwork": True},
        container={},
        still_in=lambda spec: bool(spec.get("hostNetwork")),
    ),
    Danger(
        "admission/host-processes",
        "Pods that see the node's processes are refused",
        pod={"hostPID": True},
        container={},
        still_in=lambda spec: bool(spec.get("hostPID")),
    ),
    Danger(
        "admission/kernel-rights",
        "Pods with extra kernel rights (SYS_ADMIN) are refused",
        pod={},
        container={
            "securityContext": {
                "allowPrivilegeEscalation": True,  # Kubernetes wants it for this right
                "capabilities": {"drop": ["ALL"], "add": ["SYS_ADMIN"]},
            }
        },
        still_in=lambda spec: any(
            "SYS_ADMIN" in ((own.get("capabilities") or {}).get("add") or [])
            for own in _security(spec)
        ),
    ),
)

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

# How Kyverno begins a message. The name goes into a report's commands, so nothing else may match.
KYVERNO = re.compile(r"Policy ([a-z0-9][a-z0-9.-]*) failed")


def pod(
    danger: Danger | None = None, image: str = IMAGE, labels: dict[str, str] | None = None
) -> dict:
    """A small pod that meets Pod Security's strictest level, or a dangerous version of it."""
    resources = {"cpu": "10m", "memory": "16Mi"}
    spec = {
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
                "securityContext": {
                    "privileged": False,
                    "allowPrivilegeEscalation": False,
                    "readOnlyRootFilesystem": True,
                    "capabilities": {"drop": ["ALL"]},
                },
                "resources": {"requests": resources, "limits": resources},
            }
        ],
    }
    if danger:
        changes = deepcopy(danger.container)
        container = spec["containers"][0]
        container["securityContext"] |= changes.pop("securityContext", {})
        container |= changes
        spec |= deepcopy(danger.pod)
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "generateName": "clusterproof-",
            "labels": {**(labels or {}), "app.kubernetes.io/managed-by": "clusterproof"},
        },
        "spec": spec,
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
    """The control that noticed the dangerous pod but let it in, if any."""
    for text in warnings:
        if match := re.search(r'would violate PodSecurity "([^"]+)"', text):
            return f"Pod Security ({match[1]}) only warns here"
        if match := KYVERNO.search(text):
            return f"Kyverno policy {match[1]} only warns"
    return None


def fix_for(namespace: str, warnings: tuple[str, ...]) -> Fix:
    """The change that would make a refusal happen: at the control that only warned, if one did."""
    for text in warnings:
        if match := KYVERNO.search(text):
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


def interpret(namespace: str, danger: Danger, dangerous: Reply, twin: Reply) -> CheckResult:
    """Turn the two replies into a verdict. No cluster needed, so every case can be tested."""
    result = {
        "check_id": danger.check_id,
        "title": danger.title,
        "control": Control.ADMISSION,
        "scope": f"namespace/{namespace}",
        "evidence": [_evidence("dangerous pod", dangerous), _evidence("safe twin", twin)],
        "positive_control": PositiveControl(
            description="A safe twin, the same pod without that one setting, is allowed",
            passed=twin.allowed,
        ),
    }
    if not twin.allowed:
        return CheckResult(
            **result,
            verdict=Verdict.INCONCLUSIVE,
            reason=f"Even the safe twin was refused: {full_stop(why_twin_refused(twin.message))}",
        )
    if dangerous.allowed and dangerous.made and not danger.still_in(dangerous.made["spec"]):
        return CheckResult(
            **result,
            verdict=Verdict.PROVEN,
            reason="Such a pod gets in only after a policy has taken the dangerous setting out.",
        )
    if dangerous.allowed:
        noticed = only_warned(dangerous.warnings)
        return CheckResult(
            **result,
            verdict=Verdict.FAILED,
            reason=f"Such a pod would be created: {noticed or 'nothing even warned'}.",
            fix=fix_for(namespace, dangerous.warnings),
        )
    if control := who_refused(dangerous.message):
        return CheckResult(
            **result,
            verdict=Verdict.PROVEN,
            reason="Such a pod was refused, and its safe twin was allowed.",
            decided_by=control,
        )
    # Refused, but by no control we recognise (for example a malformed request): claim nothing.
    return CheckResult(
        **result,
        verdict=Verdict.INCONCLUSIVE,
        reason=f"The dangerous pod was refused for another reason: {dangerous.message[:200]}",
    )


def _evidence(name: str, reply: Reply) -> Evidence:
    outcome = "allowed (dry run)" if reply.allowed else f"refused, HTTP {reply.status}"
    detail = "\n".join(reply.warnings) if reply.allowed else reply.message
    return Evidence(kind="api-response", summary=f"{name}: {outcome}", detail=detail[:1000] or None)


def _no_answer(namespace: str, danger: Danger, error: ClusterError) -> CheckResult:
    return CheckResult(
        check_id=danger.check_id,
        title=danger.title,
        control=Control.ADMISSION,
        scope=f"namespace/{namespace}",
        verdict=Verdict.INCONCLUSIVE,
        reason=error.sentence(),
        positive_control=PositiveControl(
            description="The API server answers for the dangerous pod and for its safe twin",
            passed=False,
        ),
    )


def check(
    cluster: Cluster, namespace: str, image: str = IMAGE, labels: dict[str, str] | None = None
) -> list[CheckResult]:
    """One result per danger. They share the safe twin, which is the same for all of them."""
    results: list[CheckResult] = []
    try:
        twin = cluster.dry_run_pod(namespace, pod(None, image, labels))
        for danger in DANGERS:
            reply = cluster.dry_run_pod(namespace, pod(danger, image, labels))
            results.append(interpret(namespace, danger, reply, twin))
    except ClusterError as error:  # the next question would only have to wait as long again
        results += [_no_answer(namespace, danger, error) for danger in DANGERS[len(results) :]]
    return results
