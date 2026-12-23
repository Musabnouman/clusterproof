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
    _pods: set[str] = field(default_factory=set)
    _policies: set[str] = field(default_factory=set)

    def start(self, pod: dict) -> str | None:
        """Create a pod. Returns why it was refused, or None if it was not."""
        reply = self.cluster.create_pod(self.namespace, pod)
        if not reply.allowed:
            return why_twin_refused(reply.message)
        self._pods.add(pod["metadata"]["name"])
        return None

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
        reply = self.cluster.create_network_policy(self.namespace, name, spec)
        if not reply.allowed:
            return why_twin_refused(reply.message)
        self._policies.add(name)
        return None

    def remove_policy(self, name: str) -> None:
        self.cluster.delete_network_policy(self.namespace, name)
        self._policies.discard(name)

    def leave(self) -> None:
        """Remove everything that is still there."""
        for name in sorted(self._policies):
            self.cluster.delete_network_policy(self.namespace, name)
        for name in sorted(self._pods):
            self.cluster.delete_pod(self.namespace, name)


@contextmanager
def camp(cluster: Cluster, namespace: str | None = None) -> Iterator[Camp]:
    """A place for test pods that is cleaned up whatever happens."""
    run = f"clusterproof-{secrets.token_hex(4)}"
    if namespace:
        home = Camp(cluster, run, namespace)
        try:
            yield home
        finally:
            home.leave()
        return
    # The strictest Pod Security level, for our own pods too.
    created = cluster.create_namespace(
        run, {**OURS, "pod-security.kubernetes.io/enforce": "restricted"}
    )
    if not created.allowed:
        raise Refused(f"The temporary namespace was refused: {why_twin_refused(created.message)}.")
    try:
        yield Camp(cluster, run, run)
    finally:
        cluster.delete_namespace(run)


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
    return f"it ended as {status.get('phase', 'unknown')}"
