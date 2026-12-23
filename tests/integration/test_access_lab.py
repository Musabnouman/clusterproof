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


def test_the_role_edit_leads_to_more_rights_and_the_fix_takes_it_back(tmp_path) -> None:
    def power() -> dict:
        return check(tmp_path, "-n", "gt-shop")["access/more-power", "namespace/gt-shop"]

    binding = ("gt-edits", "--namespace", "gt-shop", "--clusterrole=edit")
    kubectl("create", "rolebinding", *binding, f"--serviceaccount={SHOP}")
    before = power()
    assert (before["verdict"], before["decided_by"]) == ("failed", "RoleBinding gt-edits")
    assert "in this namespace: start pods" in before["reason"]
    assert "in the whole cluster" not in before["reason"]
    apply_fix(before)
    assert power()["verdict"] == "proven"


@pytest.mark.parametrize(
    ("group", "words"),
    [
        ("system:authenticated", "with just any login"),
        ("system:unauthenticated", "without a login"),
    ],
)
def test_a_right_for_strangers_is_found_and_the_fix_takes_it_back(
    group: str, words: str, tmp_path
) -> None:
    def strangers() -> dict:
        return check(tmp_path, "-n", "gt-pay")["access/strangers", None]

    assert strangers()["verdict"] == "proven"
    binding = ("gt-public", "--namespace", "gt-pay", "--clusterrole=view")
    kubectl("create", "rolebinding", *binding, f"--group={group}")
    before = strangers()
    assert (before["verdict"], before["decided_by"]) == ("failed", "RoleBinding gt-public")
    can = "see the pods and read configuration (ConfigMaps)"
    assert before["reason"] == f"Someone {words} can {can} (in gt-pay)."
    apply_fix(before)
    assert strangers()["verdict"] == "proven"
