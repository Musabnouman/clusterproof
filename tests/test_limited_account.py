"""The limited account must stay limited: any new right has to be added here on purpose."""

from pathlib import Path

import yaml

DEPLOY = Path(__file__).parents[1] / "deploy"


def documents(name: str) -> list[dict]:
    return list(yaml.safe_load_all((DEPLOY / name).read_text(encoding="utf-8")))


def rights(name: str) -> dict[str, set[tuple[str, str]]]:
    """Role name -> the (resource, verb) pairs it grants."""
    return {
        doc["metadata"]["name"]: {
            (resource, verb)
            for rule in doc["rules"]
            for resource in rule["resources"]
            for verb in rule["verbs"]
        }
        for doc in documents(name)
        if doc["kind"] in ("Role", "ClusterRole")
    }


def test_the_account_has_exactly_these_rights() -> None:
    assert rights("limited-account.yaml") == {
        "clusterproof": {  # in the whole cluster
            ("namespaces", "list"),
            ("nodes", "list"),
            ("pods", "create"),
            ("subjectaccessreviews", "create"),
        },
        "clusterproof-canaries": {  # in its own namespace
            ("pods", "list"),
            ("pods", "delete"),
            ("pods/log", "get"),
            ("networkpolicies", "create"),
            ("networkpolicies", "delete"),
        },
    }
    assert rights("limited-account-falco.yaml") == {
        "clusterproof-reads-falco": {
            ("pods", "list"),
            ("pods/log", "get"),
            ("pods/proxy", "get"),
            ("deployments", "list"),
        },
    }


def test_real_pods_are_refused_outside_its_own_namespace() -> None:
    docs = {doc["kind"]: doc for doc in documents("limited-account.yaml")}
    policy = docs["ValidatingAdmissionPolicy"]["spec"]
    assert policy["failurePolicy"] == "Fail"
    assert "request.dryRun" in policy["validations"][0]["expression"]
    assert "clusterproof:clusterproof" in policy["matchConditions"][0]["expression"]
    binding = docs["ValidatingAdmissionPolicyBinding"]["spec"]
    assert binding["validationActions"] == ["Deny"]
    level = docs["Namespace"]["metadata"]["labels"]["pod-security.kubernetes.io/enforce"]
    assert level == "restricted"
