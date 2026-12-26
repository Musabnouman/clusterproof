"""A pretend Kubernetes API server that tells the truth about a small made-up cluster, or misbehaves
on request. The real client talks to it over the network, so everything in between is tested too."""

import json
import re
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


@dataclass
class World:
    """What is true in this cluster, and what goes wrong on the way to it."""

    namespaces: tuple[str, ...] = ("default", "shop")
    guarded: tuple[str, ...] = ()  # namespaces that refuse dangerous pods
    granted: tuple[tuple[str, str, str], ...] = ()  # (user, right, namespace)
    trouble: Callable[[str, str], object] = lambda method, path: None
    asked: list[str] = field(default_factory=list)  # every request, such as "GET /version"
    made: dict[str, dict] = field(default_factory=dict)  # what was really created: path -> object

    def answer(self, method: str, path: str, query: dict, body: dict) -> tuple[int, dict]:
        if path == "/version":
            return 200, {"gitVersion": "v1.37.0"}
        if path == "/api/v1/nodes":
            return 200, {"items": [{"metadata": {"name": "n1"}, "spec": {}}], "metadata": {}}
        if path.endswith("/subjectaccessreviews"):
            return 201, {"status": self.review(body["spec"])}
        if path == "/api/v1/pods":
            wanted = query["labelSelector"][0].split(",")
            return 200, {"items": [FALCO] if "app.kubernetes.io/name=falco" in wanted else []}
        if method == "GET" and path == "/api/v1/namespaces":
            return 200, {"items": [{"metadata": {"name": name}} for name in self.namespaces]}
        if method == "GET" and path.endswith("/pods"):
            pods = [pod for place, pod in self.made.items() if place.startswith(f"{path}/")]
            return 200, {"items": [{**pod, "status": {"phase": "Pending"}} for pod in pods]}
        if method == "DELETE":
            return (200, {}) if self.made.pop(path, None) else (404, {"message": "not found"})
        if method == "POST" and "dryRun" in query:
            if path.split("/")[4] in self.guarded and is_dangerous(body["spec"]):
                return 403, {"message": 'violates PodSecurity "baseline:latest": bad'}
            return 201, body
        if method == "POST":
            place = f"{path}/{body['metadata']['name']}"
            if place in self.made:
                return 409, {"reason": "AlreadyExists", "message": "it exists already"}
            self.made[place] = {"spec": {}, **body}
            return 201, self.made[place]
        return 404, {"message": f"nothing at {path}"}

    def review(self, spec: dict) -> dict:
        if "system:masters" in spec["groups"]:
            return {"allowed": True}
        asked = spec["resourceAttributes"]
        right = f"{asked['verb']} {asked['resource']}"
        right += f".{asked['group']}" if asked["group"] else ""
        right += f"/{asked['subresource']}" if asked["subresource"] else ""
        places = {"", asked["namespace"]}
        yes = any((spec["user"], right, place) in self.granted for place in places)
        return {"allowed": yes, "reason": 'allowed by RoleBinding "x/shop" of' if yes else ""}


FALCO = {
    "metadata": {"name": "falco-1", "namespace": "falco"},
    "spec": {"nodeName": "n1"},
    "status": {"phase": "Running"},
}


def is_dangerous(spec: dict) -> bool:
    security = spec["containers"][0]["securityContext"]
    added = security["capabilities"].get("add")
    host = [spec.get(key) for key in ("hostNetwork", "hostPID", "volumes")]
    return any([security.get("privileged"), added, *host])


@contextmanager
def serve(world: World) -> Iterator[str]:
    """Run the server; the value is its address. `world.trouble(method, path)` may name something
    that goes wrong: a status, "cut", "html", or a JSON answer to give instead."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle_one(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length)) if length else {}
            address = urlsplit(self.path)
            path = address.path
            world.asked.append(f"{self.command} {path}")
            wrong = world.trouble(self.command, path)
            if wrong == "lost":  # the request arrives, but its answer does not
                world.answer(self.command, path, parse_qs(address.query), body)
            if wrong in ("cut", "lost"):
                self.close_connection = True
                return
            if wrong == "html":
                self.say(200, b"<html>Please log in to the company network</html>")
            elif isinstance(wrong, int):
                self.say(wrong, json.dumps({"message": f"pretend trouble {wrong}"}).encode())
            else:
                status, answer = world.answer(self.command, path, parse_qs(address.query), body)
                if isinstance(wrong, dict):
                    status, answer = 201, wrong
                self.say(status, json.dumps(answer).encode())

        def say(self, status: int, raw: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = do_DELETE = handle_one

        def log_message(self, *args) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()


def kubeconfig(folder: Path, address: str, current: str = "pretend") -> Path:
    file = folder / "kubeconfig.yaml"
    file.write_text(
        f"""apiVersion: v1
kind: Config
current-context: "{current}"
contexts: [{{name: pretend, context: {{cluster: c, user: u}}}}]
clusters: [{{name: c, cluster: {{server: "{address}"}}}}]
users: [{{name: u, user: {{token: not-a-real-token}}}}]
""",
        encoding="utf-8",
    )
    return file


def namespaces_of(world: World) -> set[str]:
    """The namespaces that were really created and are still there."""
    found = (re.fullmatch(r"/api/v1/namespaces/([^/]+)", place) for place in world.made)
    return {match[1] for match in found if match}
