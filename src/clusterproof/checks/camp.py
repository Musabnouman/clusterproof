"""Small pods for the tests that need real ones: no root, no permissions, and gone afterwards.

They live in a temporary namespace, or in a given one from which only they are removed again.
"""

from __future__ import annotations

import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from clusterproof.answers import full_stop
from clusterproof.checks.admission import why_twin_refused

if TYPE_CHECKING:
    from clusterproof.cluster import Cluster

IMAGE = (
    "registry.k8s.io/e2e-test-images/busybox:1.37.0-2"
    "@sha256:690925c6f3493b235eb590113f8c481564dcd4f1962cf7d5b321f185980721ef"
)
LIFETIME = 180  # seconds; a pod that is somehow left behind stops itself after that
OURS = {"app.kubernetes.io/managed-by": "clusterproof"}


class Refused(Exception):
    """The cluster refused the temporary namespace; the message says why."""


def tiny_pod(name: str, node: str, image: str, script: str, role: str = "canary") -> dict:
    """A pod that runs a shell script on one node, with nothing it does not need."""
    here = {"key": "metadata.name", "operator": "In", "values": [node]}
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "labels": {**OURS, "clusterproof/role": role}},
        "spec": {
            "restartPolicy": "Never",
            "activeDeadlineSeconds": LIFETIME,
            "automountServiceAccountToken": False,
            "terminationGracePeriodSeconds": 0,
            "tolerations": [{"operator": "Exists"}],  # reserved nodes need testing the most
            "affinity": {
                "nodeAffinity": {
                    "requiredDuringSchedulingIgnoredDuringExecution": {
                        "nodeSelectorTerms": [{"matchFields": [here]}]
                    }
                }
            },
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": 65532,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": role,
                    "image": image,
                    "command": ["sh", "-c", script],
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {
                        "requests": {"cpu": "10m", "memory": "16Mi"},
                        "limits": {"cpu": "100m", "memory": "32Mi"},
                    },
                }
            ],
        },
    }


@dataclass
class Camp:
    """Where one check's pods live. Everything it creates starts with this run's random tag."""

    cluster: Cluster
    run: str
    namespace: str
    labels: dict[str, str] = field(default_factory=dict)  # extra ones, which a policy may demand
    _pods: set[str] = field(default_factory=set)
    _policies: set[str] = field(default_factory=set)

    def start(self, pod: dict) -> str | None:
        """Create a pod. Returns why it was refused, or None if it was not."""
        name = pod["metadata"]["name"]
        pod["metadata"]["labels"] = {**self.labels, **pod["metadata"]["labels"]}
        self._pods.add(name)  # before asking: if the answer gets lost, the pod may be there anyway
        reply = self.cluster.create_pod(self.namespace, pod)
        if reply.allowed:
            return None
        self._pods.discard(name)
        return why_twin_refused(reply.message)

    def pods(self) -> dict[str, dict]:
        """The namespace's pods by name, as the cluster sees them now."""
        return {pod["metadata"]["name"]: pod for pod in self.cluster.pods(namespace=self.namespace)}

    def wait(self, names: set[str], done, seconds: float) -> dict[str, dict]:
        """The pods, once `done(pod)` holds for all of `names`, or when time is up."""
        deadline = time.monotonic() + seconds
        while True:
            pods = self.pods()
            if all(name in pods and done(pods[name]) for name in names):
                return pods
            if time.monotonic() > deadline:
                return pods
            time.sleep(1)

    def add_policy(self, name: str, spec: dict) -> str | None:
        """Create a network policy. Returns why it was refused, or None if it was not."""
        self._policies.add(name)
        reply = self.cluster.create_network_policy(self.namespace, name, spec)
        if reply.allowed:
            return None
        self._policies.discard(name)
        return why_twin_refused(reply.message)

    def remove_policy(self, name: str) -> None:
        self.cluster.delete_network_policy(self.namespace, name)

    def leave(self) -> None:
        """Remove everything; what is gone already does no harm."""
        for name in sorted(self._policies):
            self.cluster.delete_network_policy(self.namespace, name)
        for name in sorted(self._pods):
            self.cluster.delete_pod(self.namespace, name)


@contextmanager
def camp(
    cluster: Cluster, namespace: str | None = None, labels: dict[str, str] | None = None
) -> Iterator[Camp]:
    """A place for test pods that is cleaned up whatever happens."""
    run = f"clusterproof-{secrets.token_hex(4)}"
    if namespace:
        home = Camp(cluster, run, namespace, labels or {})
        try:
            yield home
        finally:
            home.leave()
        return
    # The strictest Pod Security level, for our own pods too.
    strict = {**(labels or {}), **OURS, "pod-security.kubernetes.io/enforce": "restricted"}
    refused = None
    try:
        created = cluster.create_namespace(run, strict)
        if created.allowed:
            yield Camp(cluster, run, run, labels or {})
        else:
            refused = why_twin_refused(created.message)
    finally:
        if not refused:  # also when the answer got lost: the namespace may be there anyway
            cluster.delete_namespace(run)
    if refused:
        raise Refused(f"The temporary namespace was refused: {full_stop(refused)}")


def problem(pod: dict | None, wanted: str) -> str | None:
    """Why a pod did not reach the phase `wanted`, in Kubernetes' own words; None when it did."""
    if pod is None:
        return "it disappeared"
    status = pod["status"]
    if status.get("phase") == wanted:
        return None
    for container in status.get("containerStatuses") or []:
        waiting = (container.get("state") or {}).get("waiting") or {}
        if waiting.get("reason"):
            return f"{waiting['reason']} ({waiting.get('message', 'no details')[:150]})"
    for condition in status.get("conditions") or []:
        if condition["type"] == "PodScheduled" and condition["status"] == "False":
            return f"it could not be scheduled ({condition.get('message', '')[:150]})"
    phase = status.get("phase", "Unknown")
    if phase in ("Pending", "Unknown"):
        return f"it was still {phase} when the time was up; is the node working?"
    return f"it ended as {phase}"
