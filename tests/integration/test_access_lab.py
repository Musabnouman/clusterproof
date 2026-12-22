"""clusterproof check against accounts whose rights are known, including the two-grants trap."""

import pytest

from .conftest import check, kubectl, run

SHOP = "gt-shop:default"


def verdict(tmp_path, namespace: str) -> dict:
    results = check(tmp_path, "-n", "gt-shop", "-n", "gt-pay")
    return results["access/secret-read", f"namespace/{namespace}"]


def apply_fix(result: dict) -> None:
    for line in result["fix"]["snippet"].splitlines():
        if line.startswith("kubectl delete"):
            kubectl(*line.split()[1:])


@pytest.fixture(scope="module", autouse=True)
def accounts():
    kubectl("create", "namespace", "gt-shop")
    kubectl("create", "namespace", "gt-pay")
    kubectl("create", "clusterrole", "gt-reader", "--verb=get,list", "--resource=secrets")
    yield
    for name in ("gt-old-ci", "gt-legacy"):
        run("kubectl", "delete", "clusterrolebinding", name, "--ignore-not-found")
    run("kubectl", "delete", "clusterrole", "gt-reader")
    run("kubectl", "delete", "namespace", "gt-shop", "gt-pay", "--wait=false")


def test_a_grant_in_another_namespace_is_found_and_its_fix_works(tmp_path) -> None:
    binding = ("gt-reads-pay", "--namespace", "gt-pay", "--clusterrole=gt-reader")
    kubectl("create", "rolebinding", *binding, f"--serviceaccount={SHOP}")
    shop = verdict(tmp_path, "gt-shop")
    assert (shop["verdict"], shop["decided_by"]) == ("failed", "RoleBinding gt-reads-pay")
    assert "all Secrets in gt-pay" in shop["reason"]
    assert verdict(tmp_path, "gt-pay")["verdict"] == "proven"
    apply_fix(shop)
    assert verdict(tmp_path, "gt-shop")["verdict"] == "proven"


def test_removing_one_of_two_grants_is_not_enough(tmp_path) -> None:
    for name in ("gt-legacy", "gt-old-ci"):
        kubectl(
            "create",
            "clusterrolebinding",
            name,
            "--clusterrole=gt-reader",
            f"--serviceaccount={SHOP}",
        )
    first = verdict(tmp_path, "gt-shop")
    assert "every Secret in the cluster" in first["reason"]
    apply_fix(first)
    second = verdict(tmp_path, "gt-shop")
    assert second["verdict"] == "failed"
    assert {first["decided_by"], second["decided_by"]} == {
        "ClusterRoleBinding gt-legacy",
        "ClusterRoleBinding gt-old-ci",
    }
    apply_fix(second)
    assert verdict(tmp_path, "gt-shop")["verdict"] == "proven"
