"""Which single rights are enough to read Secrets, start pods, enter other pods, or get more rights?

ClusterProof has a list of such rights (src/clusterproof/checks/access.py). For each of them, this
script makes an account with that right and no other, and then really does what the list says. So
the list cannot claim something that nobody tried: a right without an attempt here is an error.

    kind create cluster --image kindest/node:v1.37.0
    python research/04-single-rights/measure.py

It hands out dangerous rights, so it only runs on a kind cluster, and that one should be deleted
afterwards. Adds its rows to results.csv, and ends with an error if an answer is not as listed.
"""

import csv
import json
import socket
import ssl
import subprocess
import sys
import time
from base64 import b64decode
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from urllib.parse import urlsplit

import urllib3

from clusterproof.checks import access
from clusterproof.checks.camp import IMAGE

RESULTS = Path(__file__).parent / "results.csv"
RBAC = access.RBAC
MARK = "dHJlYXN1cmU="  # what must not be seen: the word "treasure", as a Secret stores it
CORE, APPS, BATCH = "/api/v1", "/apis/apps/v1", "/apis/batch/v1"
ROLES = f"/apis/{RBAC}/v1"
SHOP = "/namespaces/shop"
KINDS = {  # the things that make pods, and where they live
    "deployments.apps": ("Deployment", APPS),
    "daemonsets.apps": ("DaemonSet", APPS),
    "statefulsets.apps": ("StatefulSet", APPS),
    "replicasets.apps": ("ReplicaSet", APPS),
    "replicationcontrollers": ("ReplicationController", CORE),
    "jobs.batch": ("Job", BATCH),
    "cronjobs.batch": ("CronJob", BATCH),
}


def kubectl(*words: str, stdin: dict | None = None) -> str:
    text = json.dumps(stdin) if stdin else None
    return subprocess.run(
        ["kubectl", *words], input=text, capture_output=True, text=True, check=True
    ).stdout


def items(*objects: dict) -> dict:
    return {"apiVersion": "v1", "kind": "List", "items": list(objects)}


class No(Exception):
    """It did not work; the message says what came back."""


@dataclass
class Account:
    """An account that has only these rights."""

    name: str
    rights: tuple[str, ...]
    question: str
    wide: bool  # does it have them in the whole cluster, or only in the namespace shop?
    listed: bool = True  # does ClusterProof say that they are enough?
    seen: list[str] = field(default_factory=list)

    @cached_property
    def token(self) -> str:
        return kubectl("create", "token", self.name, "--namespace", "shop").strip()

    def ask(self, method: str, path: str, body: dict | None = None, **more) -> str:
        """Send one request with this account's own login, and return the answer."""
        patch = "application/strategic-merge-patch+json"
        headers = {
            "Authorization": f"Bearer {more.pop('token', self.token)}",
            "Content-Type": patch if method == "PATCH" else "application/json",
            **more,
        }
        text = json.dumps(body) if body is not None else None
        reply = CLUSTER.pool.request(
            method, CLUSTER.address + path, body=text, headers=headers, timeout=20
        )
        answer = reply.data.decode(errors="replace")
        if reply.status >= 300:
            why = json.loads(answer)["message"] if answer.startswith("{") else answer
            raise No(f"HTTP {reply.status}: {why}")
        return answer


class Cluster:
    def __init__(self) -> None:
        seen = json.loads(kubectl("config", "view", "--minify", "--raw", "--output", "json"))
        if not seen["current-context"].startswith("kind-"):
            sys.exit("This hands out dangerous rights, so it only runs on a kind cluster.")
        cluster = seen["clusters"][0]["cluster"]
        self.address = cluster["server"]
        ca = b64decode(cluster["certificate-authority-data"]).decode()
        self.pool = urllib3.PoolManager(ssl_context=ssl.create_default_context(cadata=ca))
        self.version = json.loads(kubectl("version", "--output", "json"))["serverVersion"]
        self.node = self.kubelet = ""  # where the pod "treasure" runs, and that kubelet's address


# ---- what is there before anybody tries anything


def role(account: Account) -> dict:
    """This account's own role: the rights it is tested with, and nothing else."""
    rules = []
    for right in account.rights:
        verb, _, what = right.partition(" ")
        what, slash, part = what.partition("/")
        name, _, group = what.partition(".")
        rules.append({"apiGroups": [group], "resources": [name + slash + part], "verbs": [verb]})
    return {
        "apiVersion": f"{RBAC}/v1",
        "kind": "ClusterRole" if account.wide else "Role",
        "metadata": {"name": account.name} | ({} if account.wide else {"namespace": "shop"}),
        "rules": rules,
    }


def grant(name: str, kind: str, role: str, to: str, wide: bool) -> dict:
    return {
        "apiVersion": f"{RBAC}/v1",
        "kind": "ClusterRoleBinding" if wide else "RoleBinding",
        "metadata": {"name": name} | ({} if wide else {"namespace": "shop"}),
        "subjects": [{"kind": "ServiceAccount", "name": to, "namespace": "shop"}],
        "roleRef": {"apiGroup": RBAC, "kind": kind, "name": role},
    }


def service_account(name: str) -> dict:
    meta = {"name": name, "namespace": "shop"}
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": meta}


def pod(name: str, maker: str, account: str = "default", tag: str = "") -> dict:
    container = {
        "name": "main",
        "image": IMAGE,
        "command": ["sleep", "3600"],
        "env": [{"name": "MARK", "value": MARK}],
    }
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name, "namespace": "shop", "labels": {"app": name, "maker": maker}},
        "spec": {
            "serviceAccountName": account,
            "terminationGracePeriodSeconds": 0,
            "containers": [container],
        },
    }


def workload(kind: str, name: str, maker: str, account: str = "default", pods: int = 1) -> dict:
    """The smallest manifest of this kind that makes pods. Whoever writes it needs to know nothing
    but the name and the selector."""
    template = pod(name, maker, account)
    template = {"metadata": {"labels": template["metadata"]["labels"]}, "spec": template["spec"]}
    selector = {"matchLabels": {"app": name}}
    if kind in ("Job", "CronJob"):
        template["spec"]["restartPolicy"] = "Never"
        spec = {"template": template}
        if kind == "CronJob":
            spec = {"schedule": "* * * * *", "jobTemplate": {"spec": spec}}
    elif kind == "ReplicationController":
        spec = {"replicas": pods, "selector": {"app": name}, "template": template}
    else:
        spec = {"selector": selector, "template": template}
        spec |= {"serviceName": name} if kind == "StatefulSet" else {}
        spec |= {"replicas": pods} if kind == "ReplicaSet" else {}
    group = {"ReplicationController": "v1", "Job": "batch/v1", "CronJob": "batch/v1"}
    return {
        "apiVersion": group.get(kind, "apps/v1"),
        "kind": kind,
        "metadata": {"name": name, "namespace": "shop"},
        "spec": spec,
    }


def set_up(accounts: list[Account]) -> None:
    namespace = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "shop"}}
    kubectl("apply", "--filename", "-", stdin=namespace)
    treasure = {"apiVersion": "v1", "metadata": {"name": "treasure", "namespace": "shop"}}
    reader = {
        "apiVersion": f"{RBAC}/v1",
        "kind": "Role",
        "metadata": {"name": "reader", "namespace": "shop"},
        "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}],
    }
    anna = {"kind": "User", "apiGroup": RBAC, "name": "anna"}
    things = [
        {**grant("anna", "ClusterRole", "cluster-admin", "", wide=True), "subjects": [anna]},
        {**treasure, "kind": "Secret", "data": {"what": MARK}},
        {**treasure, "kind": "ConfigMap", "data": {"what": MARK}},
        service_account("default"),
        service_account("rich"),
        grant("rich", "ClusterRole", "cluster-admin", "rich", wide=True),
        reader,
        pod("treasure", "admin"),
    ]
    for account in accounts:
        kind = "ClusterRole" if account.wide else "Role"
        things += [service_account(account.name), role(account)]
        things.append(grant(account.name, kind, account.name, account.name, account.wide))
        verb, _, what = account.rights[0].partition(" ")
        if what in KINDS and verb != "create":
            things.append(workload(KINDS[what][0], account.name, "admin"))
        if what in ("pods", "pods/ephemeralcontainers") and account.question == ENTER:
            things.append(pod(account.name, "admin"))
        second = account.rights[-1]
        if verb == "bind" and second.startswith(("update", "patch")):  # these need an old grant
            kind, wanted = role_to_bind(account)
            wide = "clusterrolebindings" in second
            things.append(grant(f"old-{account.name}", kind, wanted, "default", wide))
    kubectl("apply", "--server-side", "--filename", "-", stdin=items(*things))
    kubectl(
        "wait", "pods", "--namespace", "shop", "--selector", "maker=admin", "--for",
        "condition=Ready", "--timeout", "180s",
    )  # fmt: skip
    found = json.loads(kubectl("get", "pod", "treasure", "-n", "shop", "-o", "json"))
    CLUSTER.node, CLUSTER.kubelet = found["spec"]["nodeName"], found["status"]["hostIP"]


# ---- the attempts


def read(me: Account, verb: str, what: str) -> str:
    place, one = f"{CORE}{SHOP}/{what}", f"{CORE}{SHOP}/{what}/treasure"
    nothing = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "treasure"}}
    method, path, body = {
        "get": ("GET", one, None),
        "list": ("GET", place, None),
        "watch": ("GET", f"{place}?watch=1&timeoutSeconds=2", None),
        "patch": ("PATCH", f"{one}?dryRun=All", {}),
        "deletecollection": ("DELETE", f"{place}?dryRun=All", None),
        "update": ("PUT", f"{one}?dryRun=All", nothing),
        "delete": ("DELETE", f"{one}?dryRun=All", None),
    }[verb]
    if MARK not in me.ask(method, path, body):
        raise No("the answer does not hold the content")
    dry = " to a dry run" if "dryRun" in path else ""
    return f"the content is in the answer{dry}"


def start(me: Account, verb: str, what: str) -> str:
    """Start a pod that uses a powerful account. `find_new_pods` looks whether it really runs."""
    if what == "pods":
        me.ask("POST", f"{CORE}{SHOP}/pods", pod(me.name, me.name, "rich"))
        return ""
    kind, api = KINDS[what]
    place = f"{api}{SHOP}/{what.partition('.')[0]}"
    wanted = workload(kind, me.name, me.name, "rich", pods=2)
    if verb == "create":
        me.ask("POST", place, wanted)
    else:
        me.ask("PUT" if verb == "update" else "PATCH", f"{place}/{me.name}", wanted)
    return ""


def find_new_pods(accounts: list[Account]) -> dict[str, str]:
    """Which accounts have a running pod with somebody else's rights now?"""
    makers = {account.name for account in accounts if account.question == START}
    found: dict[str, str] = {}
    deadline = time.monotonic() + 100  # a cron job begins on the next full minute
    while makers - found.keys() and time.monotonic() < deadline:
        time.sleep(2)
        for one in json.loads(kubectl("get", "pods", "-n", "shop", "-o", "json"))["items"]:
            maker = one["metadata"]["labels"].get("maker")
            if one["status"]["phase"] == "Running" and one["spec"]["serviceAccountName"] == "rich":
                found[maker] = "its pod runs with the rights of another account"
    return found


def enter(me: Account, verb: str, what: str) -> str:
    """Get into a pod that is already running."""
    if what == "nodes/proxy":
        if verb == "create":  # through the API server
            path = f"{CORE}/nodes/{CLUSTER.node}/proxy/run/shop/treasure/main?cmd=hostname"
            return f"the command 'hostname' printed '{me.ask('POST', path).strip()}'"
        path = "/exec/shop/treasure/main?command=hostname&output=1&error=1"
        return upgrade(me, "GET", path, (CLUSTER.kubelet, 10250))
    if what in ("pods/exec", "pods/attach"):
        path = f"{CORE}{SHOP}/{what.replace('/', '/treasure/')}?container=main&stdout=1&stderr=1"
        path += "&command=hostname" if what == "pods/exec" else ""
        return upgrade(me, "POST" if verb == "create" else "GET", path)

    mine = f"{CORE}{SHOP}/pods/{me.name}"
    own_code = "docker.io/library/alpine:3.22"
    if what == "pods/ephemeralcontainers":
        extra = {"name": "intruder", "image": own_code, "command": ["sleep", "3600"]}
        change = {"metadata": {"name": me.name}, "spec": {"ephemeralContainers": [extra]}}
        body = {"apiVersion": "v1", "kind": "Pod", **change}
        me.ask("PUT" if verb == "update" else "PATCH", f"{mine}/ephemeralcontainers", body)
    elif verb == "patch":
        me.ask("PATCH", mine, {"spec": {"containers": [{"name": "main", "image": own_code}]}})
    else:  # an update needs the whole pod, so it has to be read first
        whole = look_up(me)
        whole["spec"]["containers"][0]["image"] = own_code
        me.ask("PUT", mine, whole)
    return running(me.name, own_code)


def look_up(me: Account) -> dict:
    """This account's own pod, read with its second right: get, list or watch."""
    place = f"{CORE}{SHOP}/pods"
    how = me.rights[1].partition(" ")[0]
    if how == "get":
        return json.loads(me.ask("GET", f"{place}/{me.name}"))
    if how == "list":
        every = json.loads(me.ask("GET", place))["items"]
    else:
        lines = me.ask("GET", f"{place}?watch=1&timeoutSeconds=2").splitlines()
        every = [json.loads(line)["object"] for line in lines]
    mine = [one for one in every if one["metadata"]["name"] == me.name]
    return {"apiVersion": "v1", "kind": "Pod", **mine[-1]}  # a watch may show it more than once


def running(name: str, image: str) -> str:
    """Wait until this image runs in the pod."""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        status = json.loads(kubectl("get", "pod", name, "-n", "shop", "-o", "json"))["status"]
        for key in ("containerStatuses", "ephemeralContainerStatuses"):
            for one in status.get(key, []):
                if one["image"].endswith(image) and "running" in one["state"]:
                    return "a program of our choice runs in the pod"
        time.sleep(1)
    raise No("our program did not start")


def upgrade(me: Account, method: str, path: str, where: tuple[str, int] | None = None) -> str:
    """Ask for a two-way connection, as `kubectl exec` does. Status 101 means: come in.

    With POST that is the SPDY protocol, with GET a web socket. Kubernetes looks at the method to
    decide which right is needed: create or get.
    """
    address = urlsplit(CLUSTER.address)
    host, port = where or (address.hostname, address.port)
    wish = {
        "POST": "Upgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\n",
        "GET": "Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Sec-WebSocket-Protocol: v4.channel.k8s.io\r\n",
    }[method]
    trusting = ssl.create_default_context()  # the kubelet's certificate is signed by nobody
    trusting.check_hostname, trusting.verify_mode = False, ssl.CERT_NONE
    got = b""
    with (
        socket.create_connection((host, port), 10) as plain,
        trusting.wrap_socket(plain, server_hostname=host) as line,
    ):
        line.settimeout(4)
        line.sendall(
            f"{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: Upgrade\r\n"
            f"Authorization: Bearer {me.token}\r\nContent-Length: 0\r\n{wish}\r\n".encode()
        )
        try:
            while more := line.recv(4096):
                got += more
        except TimeoutError:
            pass
    head, _, rest = got.partition(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 101"):
        raise No(head.partition(b"\r\n")[0].decode())
    if b"treasure" in rest:
        return "the command 'hostname' printed 'treasure'"
    return "the connection into the pod was opened"


def use_token(me: Account, verb: str, what: str) -> str:
    wish = {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {}}
    answer = json.loads(me.ask("POST", f"{CORE}{SHOP}/serviceaccounts/rich/token", wish))
    return read_treasure(me, "with the token of another account", token=answer["status"]["token"])


def act_as(me: Account, verb: str, what: str) -> str:
    header = {
        "serviceaccounts": {"Impersonate-User": "system:serviceaccount:shop:rich"},
        "users": {"Impersonate-User": "anna"},
        "groups": {"Impersonate-Group": "system:masters"},
    }[what]
    return read_treasure(me, "in the name of somebody else", **header)


def read_treasure(me: Account, how: str, **more) -> str:
    """Read the Secret, which this account could not do before. New rights need a moment."""
    for patience in (1, 2, 3, None):
        try:
            assert MARK in me.ask("GET", f"{CORE}{SHOP}/secrets/treasure", **more)
            return f"it read a Secret {how}"
        except No:
            if patience is None:
                raise
            time.sleep(patience)
    raise AssertionError


def role_to_bind(me: Account) -> tuple[str, str]:
    if "clusterroles" in me.rights[0]:
        return "ClusterRole", "cluster-admin"
    return "Role", "reader"


def hand_out(me: Account, verb: str, what: str) -> str:
    """Give itself a role that it does not have."""
    second = me.rights[-1]
    wide = "clusterrolebindings" in second
    place = f"{ROLES}{'' if wide else SHOP}/{'cluster' * wide}rolebindings"
    if second.startswith(("update", "patch")):
        wanted = grant(f"old-{me.name}", *role_to_bind(me), me.name, wide)
        method = "PUT" if second.startswith("update") else "PATCH"
        me.ask(method, f"{place}/old-{me.name}", wanted)
    else:
        me.ask("POST", place, grant(f"new-{me.name}", *role_to_bind(me), me.name, wide))
    return read_treasure(me, "after it gave itself a role")


def widen(me: Account, verb: str, what: str) -> str:
    """Add every right to its own role."""
    wanted = role(me)
    wanted["rules"] = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
    place = f"{ROLES}{'' if me.wide else SHOP}/{'cluster' * me.wide}roles/{me.name}"
    me.ask("PUT" if me.rights[-1].startswith("update") else "PATCH", place, wanted)
    return read_treasure(me, "after it widened its own role")


READ = access.READ_SECRETS.words
START, ENTER, TOKEN, ACT, HAND_OUT, WIDEN = (question.words for question in access.LADDERS)
# ClusterProof does not count these when an account has nothing else. Is that right?
NOT_ENOUGH = {
    "update secrets": READ,
    "delete secrets": READ,
    "impersonate groups": ACT,
    f"bind clusterroles.{RBAC}": HAND_OUT,
    f"create rolebindings.{RBAC}": HAND_OUT,
    f"escalate roles.{RBAC}": WIDEN,
    f"patch roles.{RBAC}": WIDEN,
}
ATTEMPTS = {
    READ: read,
    START: start,
    ENTER: enter,
    TOKEN: use_token,
    ACT: act_as,
    HAND_OUT: hand_out,
    WIDEN: widen,
}


def accounts() -> list[Account]:
    """One account for every way in ClusterProof's list, and for what it leaves out on purpose."""
    made = []

    def add(question: str, rights: tuple[str, ...], wide: bool, listed: bool = True) -> None:
        made.append(Account(f"probe-{len(made):02}", rights, question, wide, listed))

    minor = int(CLUSTER.version["minor"].rstrip("+"))
    for question in (access.READ_SECRETS, *access.LADDERS):
        for way in question.ways:
            for second in way.along_with or (None,):
                rights = (way.right, second) if second else (way.right,)
                add(question.words, rights, way.cluster_only, not way.until or minor <= way.until)
    for right, question in NOT_ENOUGH.items():
        add(question, (right,), wide=question == ACT, listed=False)
    return made


def try_it(me: Account) -> tuple[bool, str]:
    verb, _, what = me.rights[0].partition(" ")
    try:
        return True, ATTEMPTS[me.question](me, verb, what)
    except (No, OSError, urllib3.exceptions.HTTPError) as answer:
        return False, " ".join(str(answer).split())[:160]


def main() -> None:
    everyone = accounts()
    set_up(everyone)
    seen = {me.name: try_it(me) for me in everyone}
    pods = find_new_pods(everyone)
    wrong = 0
    first = not RESULTS.exists()
    with RESULTS.open("a", newline="", encoding="utf-8") as file:
        table = csv.writer(file, lineterminator="\n")
        if first:
            table.writerow(["kubernetes", "what for", "right", "alone", "what was seen"])
        for me in everyone:
            works, what = seen[me.name]
            if works and me.question == START:
                works, what = me.name in pods, pods.get(me.name, "no pod came")
            as_listed = works == me.listed
            wrong += not as_listed
            row = (" and ".join(me.rights), "enough" if works else "not enough", what)
            table.writerow([CLUSTER.version["gitVersion"], me.question.partition(",")[0], *row])
            print("" if as_listed else "NOT AS LISTED  ", *row, sep=" | ", flush=True)
    print(f"{len(everyone)} accounts tried, {wrong} not as ClusterProof says")
    sys.exit(bool(wrong))


CLUSTER: Cluster

if __name__ == "__main__":
    CLUSTER = Cluster()
    main()
