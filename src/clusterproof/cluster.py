"""Talking to a Kubernetes cluster.

By default pods are only sent as dry runs: the API server puts them through every admission control
and answers as usual, but stores nothing. Only the checks behind --canaries create real pods, in a
temporary namespace of their own.

Requests go through the official client's low-level interface, which handles every kubeconfig login
method (including cloud plugins). Its typed API module takes several seconds to load, and the few
requests here do not need it.
"""

import json
import os
import re
import time
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import getproxies

from kubernetes import config
from kubernetes.client.api_client import ApiClient
from kubernetes.client.configuration import Configuration
from kubernetes.client.exceptions import ApiException
from kubernetes.config import kube_config
from urllib3.exceptions import (
    ConnectTimeoutError,
    HTTPError,
    NameResolutionError,
    NewConnectionError,
    ProxyError,
    ReadTimeoutError,
)

from clusterproof.answers import ClusterError, Node, NotAllowed, Reply, Review, Stopped

CONNECT = 10  # seconds to reach the API server
ANSWER = 30  # seconds for its answer; a policy webhook may take 10 on its own, or more if told so
BUSY = (429, 502, 503, 504)  # it is overloaded, or restarting
PAUSES = (1, 2, 4)  # seconds before asking again


def parse_warnings(header: str | None) -> tuple[str, ...]:
    """Split a Warning header, e.g. '299 - "would violate ..."', into plain texts."""
    found = re.findall(r'\b299 \S+ "((?:[^"\\]|\\.)*)"', header or "")
    return tuple(text.replace('\\"', '"') for text in found)


def _in_a_pod() -> bool:
    return "KUBERNETES_SERVICE_HOST" in os.environ


def _kubeconfig_exists() -> bool:
    files = kube_config.KUBE_CONFIG_DEFAULT_LOCATION.split(os.pathsep)
    return any(Path(file).expanduser().is_file() for file in files if file)


def _on_this_machine(address: str) -> bool:
    host = urlsplit(address).hostname or ""
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def _settings(kubeconfig: Path | None, context: str | None) -> tuple[Configuration, str]:
    """Where the cluster is and how to log in, and the name under which the user knows it."""
    own = Configuration()
    own.retries = False  # _send decides what is worth repeating
    named = kubeconfig or context
    if not named and not _kubeconfig_exists():
        if not _in_a_pod():
            raise ClusterError(
                f"there is no kubeconfig at {kube_config.KUBE_CONFIG_DEFAULT_LOCATION}; "
                "name one with --kubeconfig"
            )
        try:
            config.load_incluster_config(client_configuration=own)
        except config.ConfigException as error:
            raise ClusterError(
                "this pod has no account token, see automountServiceAccountToken "
                f"({str(error).rstrip('.')})"
            ) from error
        return own, own.host

    file = str(kubeconfig) if kubeconfig else None
    try:
        name = context or config.list_kube_config_contexts(config_file=file)[1]["name"]
        config.load_kube_config(config_file=file, context=name, client_configuration=own)
    except Exception as error:  # a damaged file can break the library in many ways
        text = str(error).rstrip(".")
        if re.search(r"object with name .* in .*contexts list|key current-context", text):
            missing = f"there is no context '{context}' in" if context else "no current context in"
            raise ClusterError(
                f"{missing} the kubeconfig; choose one with --context, and list them with "
                "'kubectl config get-contexts'"
            ) from error
        if isinstance(error, UnicodeError) or "special characters are not allowed" in text:
            text += "; if PowerShell wrote it with >, use '| Out-File -Encoding ascii' instead"
        raise ClusterError(f"the kubeconfig could not be used: {text}") from error
    # Like kubectl, reach a cluster on this machine without the proxy that HTTPS_PROXY names. One
    # that the kubeconfig itself names stays.
    if _on_this_machine(own.host) and own.proxy in getproxies().values():
        own.proxy = None
    return own, name


class Cluster:
    """One connection, with only the calls the checks need."""

    def __init__(self, api: ApiClient, context: str) -> None:
        self.context = context
        self.left_behind: set[str] = set()  # what we created and could not remove again
        self._api = api
        self._reached = False
        self._stopped = False

    @classmethod
    def connect(cls, kubeconfig: Path | None = None, context: str | None = None) -> "Cluster":
        """Use the given context, or the kubeconfig's current one, like kubectl does. In a pod
        without a kubeconfig, use the pod's own account."""
        settings, name = _settings(kubeconfig, context)
        return cls(ApiClient(settings), name)

    def stop(self) -> None:
        """Let no thread ask anything more. Only removing what we created is still possible.

        A signal calls this in the middle of anything, even in the middle of itself. So it only sets
        a plain value. With a lock, such as the one inside threading.Event, the program could end up
        waiting for itself forever.
        """
        self._stopped = True

    def _rest(self, seconds: float) -> None:
        """Wait before asking again, but not after a stop."""
        until = time.monotonic() + seconds
        while not self._stopped and time.monotonic() < until:
            time.sleep(0.1)

    def _why(self, error: Exception) -> str:
        """Why there is no answer, in words that help to find the mistake."""
        address = self._api.configuration.host
        if isinstance(error, ApiException):  # the library's way to report a failed TLS handshake
            return f"no safe connection to {address} is possible: {error.reason}"
        if isinstance(error, ProxyError):
            return f"the proxy did not connect us to {address}; see HTTPS_PROXY and NO_PROXY"
        if isinstance(error, NameResolutionError):
            return f"the name in {address} is unknown here; is the address right, and the VPN on?"
        if isinstance(error, NewConnectionError):
            return f"nothing listens at {address}; is the cluster running?"
        if isinstance(error, ConnectTimeoutError):
            return f"nothing at {address} reacted; is a firewall in the way, or the VPN off?"
        if isinstance(error, ReadTimeoutError):
            return (
                f"the API server did not answer within {ANSWER} seconds; if that happens only for "
                "new pods, a policy engine hangs"
            )
        return f"the connection to the API server broke ({type(error).__name__})"

    def _send(
        self,
        method: str,
        path: str,
        query: tuple[tuple[str, str], ...] = (),
        body: dict | None = None,
        repeat: bool = True,
    ) -> tuple[int, str | None, bytes]:
        """Send one request. Returns (HTTP status, Warning header, raw answer).

        In a big cluster the API server is overloaded now and then, and connections break. So a
        request is repeated a few times before it counts as unanswered.
        """
        request = self._api.param_serialize(
            method, path, query_params=list(query), body=body, auth_settings=["BearerToken"]
        )
        for pause in (*PAUSES, None) if repeat else (None,):
            if self._stopped and method != "DELETE":
                raise Stopped
            try:
                response = self._api.call_api(*request, _request_timeout=(CONNECT, ANSWER))
                raw = response.read() or b""
            except (HTTPError, ApiException) as error:
                # If not even the first request arrives, the address is wrong or the cluster is
                # off. Say so at once. And whoever let us wait that long will do it again.
                if pause is None or not self._reached or isinstance(error, ReadTimeoutError):
                    raise ClusterError(self._why(error)) from error
            else:
                self._reached = True
                if pause is None or response.status not in BUSY:
                    return response.status, response.headers.get("Warning"), raw
            if method == "DELETE":
                time.sleep(pause)  # also after a stop: cleaning up gets the full patience
            else:
                self._rest(pause)
        raise AssertionError("the last try always returns or raises")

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
            answer = json.loads(raw or b"{}")
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            raise ClusterError(
                f"the answer from {self._api.configuration.host} is not one of a Kubernetes API "
                "server; is a proxy or a login page in between?"
            )
        stranger = 'User "system:anonymous"' in str(answer.get("message", ""))
        if status == 401 or (status == 403 and stranger):
            raise ClusterError(
                "the cluster does not know you: the login is missing, wrong or expired. Log in "
                "again until 'kubectl get namespaces' works"
            )
        return status, warning, answer

    def _create(self, path: str, manifest: dict, dry_run: bool) -> Reply:
        query = (("dryRun", "All"),) if dry_run else ()
        status, warning, answer = self._request("POST", path, query, manifest)
        # Real names are random. If one exists already, an earlier try worked and its answer got
        # lost on the way.
        if status == 409 and answer.get("reason") == "AlreadyExists" and not dry_run:
            return Reply(True, status)
        if not 200 <= status < 300:
            return Reply(False, status, message=answer.get("message", f"HTTP {status}"))
        if not {"metadata", "spec"} <= answer.keys():
            raise ClusterError("the API server said yes, but not what it would create")
        return Reply(True, status, warnings=parse_warnings(warning), made=answer)

    def _list(self, path: str, what: str, query: tuple[tuple[str, str], ...] = ()) -> list[dict]:
        status, _, answer = self._request("GET", path, query)
        if status == 200 and "items" in answer:
            return answer["items"] or []
        said = answer.get("message", f"HTTP {status}")
        if status == 403:
            raise NotAllowed(f"this account may not list {what} ({said})")
        raise ClusterError(f"the API server could not list {what} ({said})")

    def version(self) -> str | None:
        """None when this account may not see it; the report simply leaves it out."""
        status, _, answer = self._request("GET", "/version")
        return answer.get("gitVersion") if status == 200 else None

    def node_count(self) -> int | None:
        """None when this account may not list nodes; the report simply leaves it out."""
        # Ask for one node; the API says how many more there are.
        status, _, answer = self._request("GET", "/api/v1/nodes", (("limit", "1"),))
        if status != 200:
            return None
        return len(answer["items"]) + (answer["metadata"].get("remainingItemCount") or 0)

    def namespaces(self) -> tuple[list[str], list[str]]:
        """The ones to test, and the ones being deleted, where nothing can start any more."""
        try:
            items = self._list("/api/v1/namespaces", "namespaces")
        except NotAllowed as error:
            raise NotAllowed(
                "this account may not list namespaces; name the ones to test with --namespace"
            ) from error
        staying, leaving = [], []
        for item in items:
            meta = item["metadata"]
            (leaving if "deletionTimestamp" in meta else staying).append(meta["name"])
        return sorted(staying), leaving

    def exists(self, namespace: str) -> bool:
        """For accounts that may not list namespaces. Raises ClusterError if it cannot be known."""
        path = f"/api/v1/namespaces/{quote(namespace, safe='')}"
        status, _, answer = self._request("GET", path)
        if status == 403:
            raise NotAllowed(
                f"this account may not see whether the namespace '{namespace}' exists; "
                "it needs the right to get or list namespaces"
            )
        if status not in (200, 404):
            said = answer.get("message", f"HTTP {status}")
            raise ClusterError(f"the API server could not look up '{namespace}' ({said})")
        return status == 200

    def dry_run_pod(self, namespace: str, manifest: dict) -> Reply:
        """Ask the API server to create this pod without storing it."""
        return self._create(f"/api/v1/namespaces/{namespace}/pods", manifest, dry_run=True)

    def review(self, user: str, groups: tuple[str, ...], right: str, namespace: str) -> Review:
        """May this user do this? The right is written like "create deployments.apps" or
        "create pods/exec"."""
        verb, _, what = right.partition(" ")
        what, _, subresource = what.partition("/")
        resource, _, api_group = what.partition(".")
        asked = {
            "verb": verb,
            "group": api_group,
            "resource": resource,
            "subresource": subresource,
            "namespace": namespace,
        }
        body = {
            "apiVersion": "authorization.k8s.io/v1",
            "kind": "SubjectAccessReview",
            "spec": {"user": user, "groups": list(groups), "resourceAttributes": asked},
        }
        path = "/apis/authorization.k8s.io/v1/subjectaccessreviews"
        status, _, answer = self._request("POST", path, body=body)
        if status == 403:
            raise NotAllowed(
                "this account may not ask what other accounts can do "
                "(it needs to create subjectaccessreviews)"
            )
        said = answer.get("status")
        if not 200 <= status < 300 or not isinstance(said, dict) or "allowed" not in said:
            why = answer.get("message", f"HTTP {status}")
            raise ClusterError(f"the API server could not say whether an account may do it ({why})")
        # An authorizer that broke down says no as well, but adds that it could not tell.
        if not said["allowed"] and said.get("evaluationError"):
            raise ClusterError(
                "the API server could not work out whether an account may do it "
                f"({said['evaluationError']})"
            )
        return Review(said["allowed"], said.get("reason", ""))

    # The calls below are used only with --canaries, which runs real pods.

    def nodes(self) -> list[Node]:
        return [
            Node(
                name=item["metadata"]["name"],
                taints=tuple(
                    f"{t['key']}{'=' + t['value'] if t.get('value') else ''}:{t['effect']}"
                    for t in item["spec"].get("taints") or []
                ),
            )
            for item in self._list("/api/v1/nodes", "nodes")
        ]

    def pods(self, selector: str = "", namespace: str | None = None) -> list[dict]:
        """Pods matching a label selector, in one namespace or everywhere."""
        path = f"/api/v1/namespaces/{namespace}/pods" if namespace else "/api/v1/pods"
        return self._list(path, "pods", (("labelSelector", selector),))

    def find_pods(self, selector: str, usually_in: str) -> list[dict]:
        """Pods matching a selector everywhere or, if this account may not look everywhere, in the
        namespace where they usually live."""
        try:
            return self.pods(selector)
        except NotAllowed:
            return self.pods(selector, namespace=usually_in)

    def deployment_exists(self, selector: str, usually_in: str) -> bool:
        """False also when this account may not look."""
        query = (("labelSelector", selector),)
        for path in ("deployments", f"namespaces/{usually_in}/deployments"):
            try:
                return bool(self._list(f"/apis/apps/v1/{path}", "deployments", query))
            except NotAllowed:
                continue
        return False

    def pod_get(self, namespace: str, pod: str, port: int, path: str) -> str | None:
        """A page that a pod serves, fetched through the API server; None unless it answers 200."""
        url = f"/api/v1/namespaces/{namespace}/pods/{pod}:{port}/proxy{path}"
        try:  # not repeated: a "busy" would come from the pod, or from a firewall on the way to it
            status, _, raw = self._send("GET", url, repeat=False)
        except ClusterError:
            return None
        return raw.decode("utf-8", errors="replace") if status == 200 else None

    def create_namespace(self, name: str, labels: dict[str, str]) -> Reply:
        body = {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": name, "labels": labels},
        }
        return self._create("/api/v1/namespaces", body, dry_run=False)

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

    def delete_namespace(self, name: str) -> None:
        self._delete(f"/api/v1/namespaces/{name}", f"namespace {name}")

    def delete_network_policy(self, namespace: str, name: str) -> None:
        path = f"/apis/networking.k8s.io/v1/namespaces/{namespace}/networkpolicies/{name}"
        self._delete(path, f"networkpolicy {name} --namespace {namespace}")

    def delete_pod(self, namespace: str, name: str) -> None:
        path = f"/api/v1/namespaces/{namespace}/pods/{name}"
        self._delete(path, f"pod {name} --namespace {namespace}")

    def _delete(self, path: str, what: str) -> None:
        """Remove something of ours. If that fails, the results still count, so it is only noted."""
        try:
            status, _, _ = self._request("DELETE", path)
        except ClusterError:
            status = 0
        if 200 <= status < 300 or status == 404:
            self.left_behind.discard(what)
        else:
            self.left_behind.add(what)

    def pod_log(self, namespace: str, pod: str, container: str, since: int) -> str | None:
        """The container's log of the last `since` seconds, or None if it cannot be read.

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
        try:
            status, _, raw = self._send("GET", path, query)
        except ClusterError:  # the pod's node does not answer
            return None
        return raw.decode("utf-8", errors="replace") if status == 200 else None
