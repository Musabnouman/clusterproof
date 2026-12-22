"""Talking to a Kubernetes cluster.

Pods are only ever sent as dry runs: the API server puts them through every admission control and
answers as usual, but stores nothing. Requests go through the official client's low-level interface,
which handles every kubeconfig login method (including cloud plugins). Its typed API module takes
several seconds to load, and the few requests here do not need it.
"""

import json
import re
from dataclasses import dataclass
from pathlib import Path

from kubernetes import config
from kubernetes.client.api_client import ApiClient
from urllib3.exceptions import HTTPError

TIMEOUT = 30  # seconds per request; a policy webhook may take up to 10 on its own


class ClusterError(Exception):
    """The cluster could not be reached or read; the message says why in plain words."""


@dataclass(frozen=True)
class Reply:
    """The API server's answer to one dry-run request."""

    allowed: bool
    status: int  # the HTTP status; not enough on its own (see checks/admission.py)
    message: str = ""  # why it was refused
    warnings: tuple[str, ...] = ()  # sent along with an allowed request


def parse_warnings(header: str | None) -> tuple[str, ...]:
    """Split a Warning header, e.g. '299 - "would violate ..."', into plain texts."""
    found = re.findall(r'\b299 \S+ "((?:[^"\\]|\\.)*)"', header or "")
    return tuple(text.replace('\\"', '"') for text in found)


class Cluster:
    """One connection, with only the calls the checks need."""

    def __init__(self, api: ApiClient, context: str) -> None:
        self.context = context
        self._api = api

    @classmethod
    def connect(cls, kubeconfig: Path | None = None, context: str | None = None) -> "Cluster":
        """Use the given context, or the kubeconfig's current one, like kubectl does."""
        file = str(kubeconfig) if kubeconfig else None
        try:
            contexts, active = config.list_kube_config_contexts(config_file=file)
            name = context or active["name"]
            if name not in {c["name"] for c in contexts}:
                raise ClusterError(f"there is no context '{name}' in the kubeconfig")
            return cls(config.new_client_from_config(config_file=file, context=name), name)
        except config.ConfigException as error:
            raise ClusterError(f"the kubeconfig could not be used: {error}") from error

    def _request(
        self,
        method: str,
        path: str,
        query: tuple[tuple[str, str], ...] = (),
        body: dict | None = None,
    ) -> tuple[int, str | None, dict]:
        """Send one request. Returns (HTTP status, Warning header, JSON answer)."""
        request = self._api.param_serialize(
            method, path, query_params=list(query), body=body, auth_settings=["BearerToken"]
        )
        try:
            response = self._api.call_api(*request, _request_timeout=TIMEOUT)
            answer = json.loads(response.read() or b"{}")
        except HTTPError as error:
            raise ClusterError(f"the API server did not answer ({type(error).__name__})") from error
        except ValueError as error:
            raise ClusterError("the API server's answer was not JSON") from error
        return response.status, response.headers.get("Warning"), answer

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

    def namespaces(self) -> list[str]:
        status, _, answer = self._request("GET", "/api/v1/namespaces")
        if status != 200:
            raise ClusterError(
                "this account may not list namespaces; name the ones to test with --namespace"
            )
        return sorted(item["metadata"]["name"] for item in answer["items"])

    def dry_run_pod(self, namespace: str, manifest: dict) -> Reply:
        """Ask the API server to create this pod without storing it."""
        path = f"/api/v1/namespaces/{namespace}/pods"
        status, warning, answer = self._request("POST", path, (("dryRun", "All"),), manifest)
        if 200 <= status < 300:
            return Reply(allowed=True, status=status, warnings=parse_warnings(warning))
        return Reply(allowed=False, status=status, message=answer.get("message", f"HTTP {status}"))
