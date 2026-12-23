"""How long does one dead destination hold back Falco's alerts?

Two Falcos see the same harmless "attacks", because the lab's nodes share one kernel. A network
policy cuts one of them off from Falcosidekick; the other one is the comparison. Both write every
alert to their own log as well. The question is when it appears there.

    python research/02-blocked-output/measure.py no-dns 3 60     # variant, runs, seconds to watch

Variants: no-dns (even the name cannot be looked up), no-answer (the name is known, but a firewall
swallows the connection). Needs the lab from docs/lab.md. Finished runs in results.csv are kept.
"""

import csv
import json
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).parent
RESULTS = HERE / "results.csv"
LAB = ("--kubeconfig", str(Path.home() / ".kube" / "clusterproof-lab.yaml"))
SHOTS, PAUSE = 6, 4  # number of attacks, seconds between them
CUT = "gt-cut-off"
DNS = {"ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}


def kubectl(*args: str, stdin: str | None = None) -> str:
    command = ["kubectl", *LAB, "--context", "kind-clusterproof-lab", *args]
    done = subprocess.run(command, input=stdin, capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        raise SystemExit(done.stderr)
    return done.stdout


def when(line: str) -> datetime:
    """The time the node put in front of a log line, to the microsecond."""
    return datetime.fromisoformat(re.sub(r"(\.\d{6})\d*Z$", r"\1+00:00", line.split(" ")[0]))


def measure(variant: str, watch: int) -> dict[str, list[float | None]]:
    in_falco = ("--namespace", "falco")
    kubectl("rollout", "restart", "daemonset/falco", *in_falco)  # start with an empty queue
    kubectl("rollout", "status", "daemonset/falco", "--timeout=90s", *in_falco)
    listed = kubectl("get", "pods", *in_falco, "-l", "app.kubernetes.io/name=falco", "-o", "json")
    pods = [p["metadata"] for p in json.loads(listed)["items"]]
    connected, cut = sorted(p["name"] for p in pods if not p.get("deletionTimestamp"))
    kubectl("label", "pod", cut, *in_falco, f"{CUT}=yes")
    policy = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": CUT, "namespace": "falco"},
        "spec": {
            "podSelector": {"matchLabels": {CUT: "yes"}},
            "policyTypes": ["Egress"],
            "egress": [DNS] if variant == "no-answer" else [],
        },
    }
    kubectl("apply", "-f", "-", stdin=json.dumps(policy))
    time.sleep(5)
    script = "; ".join(
        f"echo start shot-{i}; nc -w 1 127.0.0.1 9 -e /bin/true shot-{i}; sleep {PAUSE}"
        for i in range(1, SHOTS + 1)
    )
    pod = ("run", "gt-shots", "--image=docker.io/library/alpine:3.22", "--restart=Never")
    kubectl(*pod, "--command", "--", "sh", "-c", script)
    try:
        time.sleep(watch)
        own = kubectl("logs", "gt-shots", "--timestamps").splitlines()
        started = [when(next(x for x in own if f"shot-{i}" in x)) for i in range(1, SHOTS + 1)]
        found = {}
        for name, falco in (("connected", connected), ("cut off", cut)):
            log = kubectl("logs", falco, *in_falco, "-c", "falco", "--timestamps").splitlines()
            lines = [next((x for x in log if f"shot-{i}" in x), None) for i in range(1, SHOTS + 1)]
            found[name] = [
                round((when(line) - start).total_seconds(), 2) if line else None
                for line, start in zip(lines, started, strict=True)
            ]
            warnings = {x.split(": ", 1)[1] for x in log if "output" in x and '"rule"' not in x}
            print(name, found[name], *warnings, flush=True)
        return found
    finally:
        kubectl("delete", "pod", "gt-shots", "--wait=true")
        kubectl("delete", "networkpolicy", CUT, *in_falco)


def main() -> None:
    variant, runs, watch = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    rows = list(csv.DictReader(RESULTS.open(encoding="utf-8"))) if RESULTS.exists() else []
    done = {(row["variant"], row["run"]) for row in rows}
    for run in range(1, runs + 1):
        if (variant, str(run)) in done:
            continue
        for falco, delays in measure(variant, watch).items():
            rows += [
                dict(variant=variant, run=run, watched_s=watch, falco=falco, attack=i, delay_s=d)
                for i, d in enumerate(delays, 1)
            ]
        with RESULTS.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, rows[0].keys(), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


if __name__ == "__main__":
    main()
