"""Ground truth: runtime detection (Falco) per node in the lab, and what the shared kernel does to it.

Plants one tagged, harmless canary on every node (read /etc/shadow inside a throwaway container)
plus one in a plain Docker container outside the cluster, then reads every Falco instance's alerts.
Research evidence, not product code. Cleans up the canary pods it creates.
Run: python research/01-lab-ground-truth/detection.py
"""

import datetime as dt
import json
import subprocess
import time
import uuid

from labkit import NODES, check, kubectl

NAMESPACE = "gt-canary"
IMAGE = "docker.io/library/alpine:3.22"


def canary_pod(role, node):
    return f"""
apiVersion: v1
kind: Pod
metadata: {{name: canary-{role}, namespace: {NAMESPACE}}}
spec:
  nodeSelector: {{kubernetes.io/hostname: {node}}}
  tolerations:
    - {{key: dedicated, operator: Equal, value: gpu, effect: NoSchedule}}
    - {{key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}}
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 0
  containers:
    - name: canary
      image: {IMAGE}
      imagePullPolicy: Never
      command: ["sleep", "3600"]
---"""


def log_time(stamp):
    """kubectl --timestamps gives RFC 3339 with nanoseconds; keep microseconds."""
    main, _, frac = stamp.rstrip("Z").partition(".")
    return dt.datetime.fromisoformat(f"{main}.{(frac + '000000')[:6]}").replace(
        tzinfo=dt.timezone.utc
    )


def main():
    kubectl("create", "namespace", NAMESPACE)
    kubectl("apply", "-f", "-", stdin="".join(canary_pod(r, n) for r, n in NODES.items()))
    kubectl("-n", NAMESPACE, "wait", "--for=condition=Ready", "pod", "--all", "--timeout=120s")

    # 1. Plant the canaries. The nonce rides in the command line, so the alert carries it.
    canaries = {}
    for role, node in NODES.items():
        _, cid, _ = kubectl(
            "-n",
            NAMESPACE,
            "get",
            "pod",
            f"canary-{role}",
            "-o",
            "jsonpath={.status.containerStatuses[0].containerID}",
        )
        nonce = f"gt-{uuid.uuid4().hex[:8]}-{role}"
        kubectl(
            "-n", NAMESPACE, "exec", f"canary-{role}", "--", "cat", "/etc/shadow", f"/tmp/{nonce}"
        )
        canaries[nonce] = {"where": node, "container_id": cid.split("://")[-1][:12]}
    nonce = f"gt-{uuid.uuid4().hex[:8]}-outside"
    subprocess.run(
        ["docker", "run", "--rm", IMAGE, "cat", "/etc/shadow", f"/tmp/{nonce}"], capture_output=True
    )
    canaries[nonce] = {"where": "outside any cluster", "container_id": None}

    # 2. Read every Falco instance's alerts and match them to canaries by nonce.
    time.sleep(6)
    _, pods, _ = kubectl(
        "-n",
        "falco",
        "get",
        "pods",
        "-o",
        'jsonpath={range .items[*]}{.metadata.name} {.spec.nodeName}{"\\n"}{end}',
    )
    falco_on = dict(line.split() for line in pods.splitlines() if line.strip())  # pod -> node
    alerts = []
    for pod, node in falco_on.items():
        _, logs, _ = kubectl(
            "-n", "falco", "logs", pod, "-c", "falco", "--timestamps", "--since=3m"
        )
        for raw in logs.splitlines():
            stamp, _, payload = raw.partition(" ")
            if not payload.startswith('{"hostname"'):
                continue
            event = json.loads(payload)
            fields = event["output_fields"]
            for n in canaries:
                if n in (fields.get("proc.cmdline") or ""):
                    alerts.append(
                        {
                            "nonce": n,
                            "falco_node": node,
                            "rule": event["rule"],
                            "container_id": fields.get("container.id"),
                            "pod_name": fields.get("k8s.pod.name"),
                            "offset_ms": (
                                log_time(stamp)
                                - dt.datetime.fromtimestamp(
                                    int(fields["evt.time"]) / 1e9, dt.timezone.utc
                                )
                            ).total_seconds()
                            * 1000,
                        }
                    )

    for n, c in canaries.items():
        hits = [a for a in alerts if a["nonce"] == n]
        print(
            f"canary on {c['where']}: reported by Falco on {sorted(a['falco_node'] for a in hits)}"
        )

    # 3. Findings.
    results = []
    _, ds, _ = kubectl(
        "-n",
        "falco",
        "get",
        "ds",
        "falco",
        "-o",
        "jsonpath={.status.desiredNumberScheduled}/{.status.numberReady}",
    )
    results.append(check("D1 DaemonSet desired/ready (looks fully healthy)", ds, "2/2"))
    results.append(
        check(
            "D1 nodes without a Falco pod",
            sorted(set(NODES.values()) - set(falco_on.values())),
            [NODES["gpu-worker"]],
        )
    )
    gpu = next(n for n, c in canaries.items() if c["where"] == NODES["gpu-worker"])
    results.append(
        check(
            "D2 gpu-worker canary still raised alerts (shared kernel)",
            len([a for a in alerts if a["nonce"] == gpu]) > 0,
            True,
        )
    )
    results.append(
        check(
            "D3 every canary reported by every Falco instance",
            len(alerts),
            len(canaries) * len(falco_on),
        )
    )
    cross = [a for a in alerts if a["falco_node"] != canaries[a["nonce"]]["where"]]
    same = [a for a in alerts if a["falco_node"] == canaries[a["nonce"]]["where"]]
    results.append(
        check(
            "D4 alerts from another node carry no pod name", {a["pod_name"] for a in cross}, {None}
        )
    )
    results.append(
        check(
            "D4 alerts from the canary's own node carry the pod name",
            all(a["pod_name"] for a in same),
            True,
        )
    )
    results.append(
        check(
            "D5 container id in every in-cluster alert matches its canary",
            all(
                a["container_id"] == canaries[a["nonce"]]["container_id"]
                for a in alerts
                if canaries[a["nonce"]]["container_id"]
            ),
            True,
        )
    )
    outside = next(n for n, c in canaries.items() if c["container_id"] is None)
    results.append(
        check(
            "D6 lab Falco also sees a container outside the cluster",
            len([a for a in alerts if a["nonce"] == outside]) > 0,
            True,
        )
    )
    verdict = {
        node: any(a["falco_node"] == node for a in same if canaries[a["nonce"]]["where"] == node)
        for node in NODES.values()
    }
    results.append(
        check(
            "D7 correct rule (reported by the Falco on the same node) per node",
            verdict,
            {NODES["control-plane"]: True, NODES["worker"]: True, NODES["gpu-worker"]: False},
        )
    )
    offsets = sorted(round(a["offset_ms"]) for a in alerts)
    print(f"    log time minus kernel event time, ms: {offsets} (negative = two clocks disagree)")

    kubectl("delete", "namespace", NAMESPACE, "--wait=false")
    print(f"\n{sum(results)}/{len(results)} findings match expectations")


if __name__ == "__main__":
    main()
