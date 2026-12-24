"""How long do refused connections hold back Falco's alerts, and is a limit in the kernel the cause?

Falcosidekick has no running pod, so Kubernetes refuses every connection to it. Two Falcos see the
same burst of harmless "attacks", because the lab's nodes share one kernel. On one node we switch
off the limit for refusals (net.ipv4.icmp_ratelimit); that one is the comparison.

    python research/02-blocked-output/refused.py 3 5     # runs, number of this machine

Needs the lab from docs/lab.md with Falcosidekick. Adds its rows to refused.csv.
"""

import csv
import json
import subprocess
import sys
import time
from pathlib import Path

from measure import kubectl, when

RESULTS = Path(__file__).parent / "refused.csv"
SHOTS = 30
IN_FALCO = ("--namespace", "falco")
NODES = {"no limit": "clusterproof-lab-control-plane", "limit (default)": "clusterproof-lab-worker"}


def limit(node: str, milliseconds: int) -> None:
    setting = f"net.ipv4.icmp_ratelimit={milliseconds}"
    subprocess.run(["docker", "exec", node, "sysctl", "-qw", setting], check=True)


def measure(watch: int) -> dict[str, list[float | None]]:
    kubectl("rollout", "restart", "daemonset/falco", *IN_FALCO)  # start with an empty queue
    kubectl("rollout", "status", "daemonset/falco", "--timeout=120s", *IN_FALCO)
    listed = json.loads(
        kubectl("get", "pods", *IN_FALCO, "-l", "app.kubernetes.io/name=falco", "-o", "json")
    )
    pods = {
        pod["spec"]["nodeName"]: pod["metadata"]["name"]
        for pod in listed["items"]
        if not pod["metadata"].get("deletionTimestamp")
    }
    script = "sleep 12; " + "; ".join(  # the start of the pod itself raises alerts; let them pass
        f"echo start shot-{i}-; nc -w 1 127.0.0.1 9 -e /bin/true shot-{i}-"
        for i in range(1, SHOTS + 1)
    )
    pod = ("run", "gt-shots", "--image=docker.io/library/alpine:3.22", "--restart=Never")
    kubectl(*pod, "--command", "--", "sh", "-c", script)
    try:
        time.sleep(watch)
        own = kubectl("logs", "gt-shots", "--timestamps").splitlines()
        found = {}
        for name, node in NODES.items():
            log = kubectl("logs", pods[node], *IN_FALCO, "-c", "falco", "--timestamps").splitlines()
            delays = []
            for i in range(1, SHOTS + 1):
                start = when(next(line for line in own if f"shot-{i}-" in line))
                line = next((x for x in log if f"shot-{i}-" in x and '"rule"' in x), None)
                delays.append(round((when(line) - start).total_seconds(), 2) if line else None)
            found[name] = delays
            blocked = sum("channels are blocked" in line for line in log)
            print(f"{name}: {delays} | complaints about blocked outputs: {blocked}", flush=True)
        return found
    finally:
        kubectl("delete", "pod", "gt-shots", "--wait=true")


def main() -> None:
    runs, machine = int(sys.argv[1]), int(sys.argv[2])
    kubectl("scale", "deployment/falco-falcosidekick", "--replicas=0", *IN_FALCO)
    gone = ("--selector=app.kubernetes.io/name=falcosidekick", "--for=delete", "--timeout=60s")
    kubectl("wait", "pods", *gone, *IN_FALCO)
    limit(NODES["no limit"], 0)
    rows = []
    try:
        for run in range(1, runs + 1):
            for setting, delays in measure(watch=65).items():
                rows += [
                    dict(machine=machine, run=run, kernel=setting, attack=i, delay_s=delay)
                    for i, delay in enumerate(delays, 1)
                ]
    finally:
        limit(NODES["no limit"], 1000)
    fresh = not RESULTS.exists()
    with RESULTS.open("a", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, rows[0].keys(), lineterminator="\n")
        if fresh:
            writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
