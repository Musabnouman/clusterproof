"""Ground truth: Pod Security admission (dry run) and RBAC access reviews in the lab.

Research evidence, not product code. Cleans up everything it creates.
Run: python research/01-lab-ground-truth/admission_rbac.py
"""

import json

from labkit import check, kubectl

NAMESPACES = """
apiVersion: v1
kind: Namespace
metadata:
  name: gt-psa-enforce
  labels: {pod-security.kubernetes.io/enforce: baseline}
---
apiVersion: v1
kind: Namespace
metadata:
  name: gt-psa-warn
  labels: {pod-security.kubernetes.io/warn: baseline, pod-security.kubernetes.io/audit: baseline}
---
apiVersion: v1
kind: Namespace
metadata: {name: gt-shop}
---
apiVersion: v1
kind: Namespace
metadata: {name: gt-payroll}
"""

# Two pods that differ in one field only, so a refusal can be pinned on that field.
POD = """
apiVersion: v1
kind: Pod
metadata: {name: gt-pod}
spec:
  containers:
    - name: c
      image: docker.io/library/alpine:3.22
      command: ["sleep", "60"]
      securityContext: {privileged: %s}
"""

SECRET_READER = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: gt-secret-reader}
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list", "watch"]
"""


def dry_run(namespace, privileged):
    """Send the pod as a server-side dry run: admission runs in full, nothing is stored."""
    code, out, err = kubectl(
        "create",
        "--dry-run=server",
        "-n",
        namespace,
        "-f",
        "-",
        stdin=POD % str(privileged).lower(),
    )
    text = (out + err).strip()
    return ("refused" if code else "allowed"), text


def access_review(service_account):
    """Ask the API server whether gt-shop/<service_account> may list Secrets in gt-payroll."""
    review = {
        "apiVersion": "authorization.k8s.io/v1",
        "kind": "SubjectAccessReview",
        "spec": {
            "user": f"system:serviceaccount:gt-shop:{service_account}",
            "groups": [
                "system:serviceaccounts",
                "system:serviceaccounts:gt-shop",
                "system:authenticated",
            ],
            "resourceAttributes": {
                "namespace": "gt-payroll",
                "verb": "list",
                "resource": "secrets",
            },
        },
    }
    _, out, _ = kubectl("create", "-f", "-", "-o", "json", stdin=json.dumps(review))
    status = json.loads(out)["status"]
    return status.get("allowed", False), status.get("reason", "")


def bind(name):
    kubectl(
        "create",
        "clusterrolebinding",
        name,
        "--clusterrole=gt-secret-reader",
        "--serviceaccount=gt-shop:default",
    )


def main():
    kubectl("apply", "-f", "-", stdin=NAMESPACES)
    kubectl("apply", "-f", "-", stdin=SECRET_READER)
    results = []

    print("== Admission: Pod Security, server-side dry run")
    verdict, text = dry_run("gt-psa-enforce", privileged=True)
    print("   ", text)
    results.append(check("A1 enforce mode, privileged pod", verdict, "refused"))
    results.append(
        check("A1 refusal names Pod Security", 'violates PodSecurity "baseline' in text, True)
    )
    verdict, _ = dry_run("gt-psa-enforce", privileged=False)
    results.append(check("A2 enforce mode, twin without privileged", verdict, "allowed"))
    verdict, text = dry_run("gt-psa-warn", privileged=True)
    print("   ", text.splitlines()[0])
    results.append(check("A3 warn-only mode, privileged pod", verdict, "allowed"))
    results.append(check("A3 only a warning was given", "would violate PodSecurity" in text, True))
    _, out, _ = kubectl("get", "pods", "-n", "gt-psa-enforce", "-o", "name")
    results.append(check("A4 dry runs stored nothing", out.strip(), ""))

    print("== Access: RBAC, SubjectAccessReview")
    bind("gt-legacy-admin")
    allowed, reason = access_review("default")
    print("   ", reason)
    results.append(check("B1 shop/default may list payroll Secrets", allowed, True))
    results.append(check("B1 reason names the binding", '"gt-legacy-admin"' in reason, True))
    allowed, _ = access_review("other")
    results.append(check("B2 control: an account with no binding", allowed, False))
    bind("gt-old-ci")
    _, reason = access_review("default")
    results.append(
        check(
            "B3 two bindings grant it: reason names only one",
            ('"gt-legacy-admin"' in reason) != ('"gt-old-ci"' in reason),
            True,
        )
    )
    kubectl("delete", "clusterrolebinding", "gt-legacy-admin")
    allowed, reason = access_review("default")
    print("   ", reason)
    results.append(check("B4 named binding deleted: access still there", allowed, True))
    kubectl("delete", "clusterrolebinding", "gt-old-ci")
    allowed, _ = access_review("default")
    results.append(check("B5 both deleted: access gone", allowed, False))

    kubectl("delete", "clusterrole", "gt-secret-reader")
    kubectl(
        "delete",
        "namespace",
        "gt-psa-enforce",
        "gt-psa-warn",
        "gt-shop",
        "gt-payroll",
        "--wait=false",
    )
    print(f"\n{sum(results)}/{len(results)} findings match expectations")


if __name__ == "__main__":
    main()
