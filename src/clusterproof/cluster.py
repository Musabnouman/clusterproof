"""Talking to a Kubernetes cluster.

By default pods are only sent as dry runs: the API server puts them through every admission control
and answers as usual, but stores nothing. Only the detection check creates real pods, in a temporary
namespace of its own, and only when asked to.

Requests go through the official client's low-level interface, which handles every kubeconfig login
method (including cloud plugins). Its typed API module takes several seconds to load, and the few
requests here do not need it.
"""

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from kubernetes import config
from kubernetes.client.api_client import ApiClient
from kubernetes.client.configuration import Configuration
from kubernetes.config import kube_config
from urllib3.exceptions import HTTPError

TIMEOUT = 30  # seconds per request; a policy webhook may take up to 10 on its own


class ClusterError(Exception):
    """The cluster could not be reached or read; the message says why in plain words."""


@dataclass(frozen=True)
class Reply:
    """The API server's answer to a request to create something."""

    allowed: bool
    status: int  # the HTTP status; not enough on its own (see checks/admission.py)
    message: str = ""  # why it was refused
    warnings: tuple[str, ...] = ()  # sent along with an allowed request


@dataclass(frozen=True)
class Review:
    """The API server's answer to "may this user do that?"."""

    allowed: bool
    reason: str = ""  # names the grant behind a yes


@dataclass(frozen=True)
class Node:
    name: str
    taints: tuple[str, ...]  # "reserved" signs, such as dedicated=gpu:NoSchedule


def parse_warnings(header: str | None) -> tuple[str, ...]:
    """Split a Warning header, e.g. '299 - "would violate ..."', into plain texts."""
    found = re.findall(r'\b299 \S+ "((?:[^"\\]|\\.)*)"', header or "")
    return tuple(text.replace('\\"', '"') for text in found)


def _in_a_pod() -> bool:
    return "KUBERNETES_SERVICE_HOST" in os.environ


def _kubeconfig_exists() -> bool:
    files = kube_config.KUBE_CONFIG_DEFAULT_LOCATION.split(os.pathsep)
    return any(Path(file).expanduser().is_file() for file in files if file)


class Cluster:
    """One connection, with only the calls the checks need."""

    def __init__(self, api: ApiClient, context: str) -> None:
        self.context = context
        self._api = api

    @classmethod
    def connect(cls, kubeconfig: Path | None = None, context: str | None = None) -> "Cluster":
        """Use the given context, or the kubeconfig's current one, like kubectl does. In a pod
        without a kubeconfig, use the pod's own account."""
        if not (kubeconfig or context or _kubeconfig_exists()) and _in_a_pod():
            own = Configuration()
            config.load_incluster_config(client_configuration=own)
            return cls(ApiClient(own), own.host)
        file = str(kubeconfig) if kubeconfig else None
        try:
            contexts, active = config.list_kube_config_contexts(config_file=file)
            name = context or active["name"]
            if name not in {c["name"] for c in contexts}:
                raise ClusterError(f"there is no context '{name}' in the kubeconfig")
            return cls(config.new_client_from_config(config_file=file, context=name), name)
        except config.ConfigException as error:
            raise ClusterError(f"the kubeconfig could not be used: {error}") from error

    def _send(
        self,
        method: str,
        path: str,
        query: tuple[tuple[str, str], ...] = (),
        body: dict | None = None,
    ) -> tuple[int, str | None, bytes]:
        """Send one request. Returns (HTTP status, Warning header, raw answer)."""
        request = self._api.param_serialize(
            method, path, query_params=list(query), body=body, auth_settings=["BearerToken"]
        )
        try:
            response = self._api.call_api(*request, _request_timeout=TIMEOUT)
            return response.status, response.headers.get("Warning"), response.read() or b""
        except HTTPError as error:
            raise ClusterError(f"the API server did not answer ({type(error).__name__})") from error

    def _request(
        self,
        method: str,
        path: str,
        query: tuple[tuple[str, str], ...] = (),
        body: dict | None = None,
    ) -> tuple[int, str | None, dict]:
        """Like _send, for the usual case of a JSON answer."""
        status, warning, raw = self._send(method, path, query, body)
        try:
            return status, warning, json.loads(raw or b"{}")
        except ValueError as error:
            raise ClusterError("the API server's answer was not JSON") from error

    def _create(self, path: str, manifest: dict, dry_run: bool) -> Reply:
        query = (("dryRun", "All"),) if dry_run else ()
        status, warning, answer = self._request("POST", path, query, manifest)
        if 200 <= status < 300:
            return Reply(allowed=True, status=status, warnings=parse_warnings(warning))
        return Reply(allowed=False, status=status, message=answer.get("message", f"HTTP {status}"))

    def version(self) -> str:
        status, _, answer = self._request("GET", "/version")
        if status != 200:
            raise ClusterError(
                f"the API server refused the request: {answer.get('message', status)}"
            )
        return answer["gitVersion"]

    def node_count(self) -> int | None:
        """None when this account may not list nodes; the report simply leaves it out."""
        # Ask for one node; the API says how many more there are.
        status, _, answer = self._request("GET", "/api/v1/nodes", (("limit", "1"),))
        if status != 200:
            return None
        return len(answer["items"]) + (answer["metadata"].get("remainingItemCount") or 0)

    def namespaces(self) -> tuple[list[str], list[str]]:
        """The ones to test, and the ones being deleted, where nothing can start any more."""
        status, _, answer = self._request("GET", "/api/v1/namespaces")
        if status != 200:
            raise ClusterError(
                "this account may not list namespaces; name the ones to test with --namespace"
            )
        staying, leaving = [], []
        for item in answer["items"]:
            meta = item["metadata"]
            (leaving if "deletionTimestamp" in meta else staying).append(meta["name"])
        return sorted(staying), leaving

    def exists(self, namespace: str) -> bool:
        """For accounts that may not list namespaces. Raises ClusterError if it cannot be known."""
        status, _, _ = self._request("GET", f"/api/v1/namespaces/{quote(namespace, safe='')}")
        if status not in (200, 404):
            raise ClusterError(
                f"this account may not see whether the namespace '{namespace}' exists; "
                "it needs the right to get or list namespaces"
            )
        return status == 200

    def dry_run_pod(self, namespace: str, manifest: dict) -> Reply:
        """Ask the API server to create this pod without storing it."""
        return self._create(f"/api/v1/namespaces/{namespace}/pods", manifest, dry_run=True)

    def review(
        self,
        user: str,
        groups: tuple[str, ...],
        verb: str,
        resource: str,
        namespace: str,
        subresource: str = "",
        api_group: str = "",
    ) -> Review | None:
        """May this user do this? None when our own account may not ask about others."""
        what = {"verb": verb, "group": api_group, "resource": resource, "subresource": subresource}
        spec = {
            "user": user,
            "groups": list(groups),
            "resourceAttributes": {**what, "namespace": namespace},
        }
        body = {
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": spec,
        }
        path = "/apis/authorization.k8s.io/v1/subjectaccessreviews"
        status, _, answer = self._request("POST", path, body=body)
        if not 200 <= status < 300:
            return None
        return Review(answer["status"]["allowed"], answer["status"].get("reason", ""))

    # The calls below are used only with --canaries, which runs real pods.

    def nodes(self) -> list[Node]:
        status, _, answer = self._request("GET", "/api/v1/nodes")
        if status != 200:
            raise ClusterError("this account may not list nodes, which the detection check needs")
        return [
            Node(
                name=item["metadata"]["name"],
                taints=tuple(
                    f"{t['key']}{'=' + t['value'] if t.get('value') else ''}:{t['effect']}"
                    for t in item["spec"].get("taints") or []
                ),
            )
            for item in answer["items"]
        ]

    def pods(self, selector: str = "", namespace: str | None = None) -> list[dict]:
        """Pods matching a label selector, in one namespace or everywhere."""
        path = f"/api/v1/namespaces/{namespace}/pods" if namespace else "/api/v1/pods"
        status, _, answer = self._request("GET", path, (("labelSelector", selector),))
        if status != 200:
            raise ClusterError(f"this account may not list pods ({answer.get('message', status)})")
        return answer["items"]

    def find_pods(self, selector: str, usually_in: str) -> list[dict]:
        """Pods matching a selector everywhere or, if this account may not look everywhere, in the
        namespace where they usually live."""
        try:
            return self.pods(selector)
        except ClusterError:
            return self.pods(selector, namespace=usually_in)

    def deployment_exists(self, selector: str, usually_in: str) -> bool:
        """False also when this account may not look."""
        query = (("labelSelector", selector),)
        for path in ("deployments", f"namespaces/{usually_in}/deployments"):
            status, _, answer = self._request("GET", f"/apis/apps/v1/{path}", query)
            if status == 200:
                return bool(answer["items"])
        return False

    def pod_get(self, namespace: str, pod: str, port: int, path: str) -> str | None:
        """A page that a pod serves, fetched through the API server; None unless it answers 200."""
        url = f"/api/v1/namespaces/{namespace}/pods/{pod}:{port}/proxy{path}"
        try:
            status, _, raw = self._send("GET", url)
        except ClusterError:  # the API server waited for the pod in vain, as behind a firewall
            return None
        return raw.decode("utf-8", errors="replace") if status == 200 else None

    def create_namespace(self, name: str, labels: dict[str, str]) -> Reply:
        body = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": name, "labels": labels},
        }
        return self._create("/api/v1/namespaces", body, dry_run=False)

    def delete_namespace(self, name: str) -> None:
        self._request("DELETE", f"/api/v1/namespaces/{name}")

    def create_pod(self, namespace: str, manifest: dict) -> Reply:
        """Really create this pod."""
        return self._create(f"/api/v1/namespaces/{namespace}/pods", manifest, dry_run=False)

    def create_network_policy(self, namespace: str, name: str, spec: dict) -> Reply:
        body = {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": name, "labels": {"app.kubernetes.io/managed-by": "clusterproof"}},
            "spec": spec,
        }
        path = f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies"
        return self._create(path, body, dry_run=False)

    def delete_network_policy(self, namespace: str, name: str) -> None:
        path = f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{name}"
        self._request("DELETE", path)

    def delete_pod(self, namespace: str, name: str) -> None:
        self._request("DELETE", f"/api/v1/namespaces/{namespace}/pods/{name}")

    def pod_log(self, namespace: str, pod: str, container: str, since: int) -> str | None:
        """The container's log of the last `since` seconds, or None if it may not be read.

        Every line starts with the time at which the node received it.
        """
        return self._log(namespace, pod, container, ("sinceSeconds", str(since)))

    def last_log_line(self, namespace: str, pod: str, container: str) -> str | None:
        """The newest line of the container's log, however old it is."""
        return self._log(namespace, pod, container, ("tailLines", "1"))

    def log_start(self, namespace: str, pod: str, container: str) -> str | None:
        """The oldest lines of the container's log that the node still has."""
        return self._log(namespace, pod, container, ("limitBytes", "10000"))

    def _log(self, namespace: str, pod: str, container: str, part: tuple[str, str]) -> str | None:
        path = f"/api/v1/namespaces/{namespace}/pods/{pod}/log"
        query = (("container", container), ("timestamps", "true"), part)
        status, _, raw = self._send("GET", path, query)
        return raw.decode("utf-8", errors="replace") if status == 200 else None
