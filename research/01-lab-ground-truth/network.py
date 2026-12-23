"""Ground truth: does the lab's network plugin (kindnet) enforce NetworkPolicy, and how fast?

Positive control: the connection must work before the policy, fail with it, and work again
after removal. Without the first step, "blocked" proves nothing.
Research evidence, not product code. Cleans up everything it creates.
Run: python research/01-lab-ground-truth/network.py
"""

import time

from labkit import NODES, check, kubectl

SETUP = f"""
apiVersion: v1
kind: Namespace
metadata: {{name: gt-payroll}}
---
apiVersion: v1
kind: Namespace
metadata: {{name: gt-shop}}
---
apiVersion: v1
kind: Pod
metadata: {{name: db, namespace: gt-payroll}}
spec:
  nodeSelector: {{kubernetes.io/hostname: {NODES["worker"]}}}
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 0
  containers:
    - name: db
      image: docker.io/library/alpine:3.22
      imagePullPolicy: Never
      # A one-line web server: answer every connection with a fixed page.
      command: ["sh", "-c", "while true; do printf 'HTTP/1.1 200 OK\\\\r\\\\nContent-Length: 13\\\\r\\\\n\\\\r\\\\npayroll-data\\\\n' | nc -l -p 8080; done"]
---
apiVersion: v1
kind: Pod
metadata: {{name: web, namespace: gt-shop}}
spec:
  nodeSelector: {{kubernetes.io/hostname: {NODES["gpu-worker"]}}}
  tolerations: [{{key: dedicated, operator: Equal, value: gpu, effect: NoSchedule}}]
  automountServiceAccountToken: false
  terminationGracePeriodSeconds: 0
  containers:
    - name: web
      image: docker.io/library/alpine:3.22
      imagePullPolicy: Never
      command: ["sleep", "3600"]
"""

DENY_ALL_INGRESS = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: default-deny-ingress, namespace: gt-payroll}
spec:
  podSelector: {}
  policyTypes: [Ingress]
"""


def reachable(ip):
    """True if gt-shop/web can fetch the payroll page within 2 seconds."""
    code, out, _ = kubectl(
        "-n",
        "gt-shop",
        "exec",
        "web",
        "--",
        "wget",
        "-q",
        "-O",
        "-",
        "-T",
        "2",
        f"http://{ip}:8080/",
    )
    return code == 0 and "payroll-data" in out


def seconds_until(ip, want, limit=30.0):
    """Poll until reachable(ip) == want. Returns seconds taken, or None after `limit`."""
    start = time.monotonic()
    while time.monotonic() - start < limit:
        if reachable(ip) == want:
            return round(time.monotonic() - start, 1)
        time.sleep(0.3)
    return None


def main():
    kubectl("apply", "-f", "-", stdin=SETUP)
    kubectl("-n", "gt-payroll", "wait", "--for=condition=Ready", "pod/db", "--timeout=120s")
    kubectl("-n", "gt-shop", "wait", "--for=condition=Ready", "pod/web", "--timeout=120s")
    _, ip, _ = kubectl("-n", "gt-payroll", "get", "pod", "db", "-o", "jsonpath={.status.podIP}")
    results = []

    results.append(check("C1 positive control: reachable before any policy", reachable(ip), True))
    kubectl("apply", "-f", "-", stdin=DENY_ALL_INGRESS)
    took = seconds_until(ip, want=False)
    print(f"    deny policy took effect after {took} s")
    results.append(check("C2 deny-all ingress blocks the connection", took is not None, True))
    results.append(
        check(
            "C2 still blocked on recheck", [reachable(ip) for _ in range(3)], [False, False, False]
        )
    )
    kubectl("-n", "gt-payroll", "delete", "networkpolicy", "default-deny-ingress")
    back = seconds_until(ip, want=True)
    print(f"    reachable again {back} s after removal")
    results.append(check("C3 policy removed: reachable again", back is not None, True))
    _, restarts, _ = kubectl(
        "-n",
        "gt-payroll",
        "get",
        "pod",
        "db",
        "-o",
        "jsonpath={.status.containerStatuses[0].restartCount}",
    )
    results.append(check("C4 test server never crashed", restarts, "0"))

    kubectl("delete", "namespace", "gt-payroll", "gt-shop", "--wait=false")
    print(f"\n{sum(results)}/{len(results)} findings match expectations")


if __name__ == "__main__":
    main()
