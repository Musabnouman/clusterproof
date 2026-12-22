# ClusterProof

Prove that your Kubernetes security controls actually work, not just that they are installed.

> **Status: early development.** One check works today: does your cluster really refuse privileged pods? The roadmap below says what is planned next.

## Why

Security scanners report what a cluster is *configured* to do. They cannot see what actually *happens* when something dangerous is tried. Controls fail silently:

- a policy engine left in audit mode records a violation and lets it through;
- a runtime detector is not scheduled on a node that carries a custom taint, while its DaemonSet still reports every desired pod as ready;
- a NetworkPolicy exists, but the cluster's network plugin does not enforce it;
- an alert fires, but the route that should deliver it is broken.

A broken alarm makes no noise, so from the outside it looks exactly like a quiet day.

## Try it

Python 3.12 or newer. Not on PyPI yet, so install from a copy of this repository:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install .
.\.venv\Scripts\clusterproof check                      # every namespace in your current kubectl context
.\.venv\Scripts\clusterproof check -n shop -o report.json  # one namespace, plus the full report as JSON
```

(On Linux or macOS: `.venv/bin/clusterproof`.) Example output from the lab (names changed, shortened):

```
ADMISSION
  PROVEN  Privileged containers are refused (namespace/shop)
          A privileged pod was refused, and its safe twin was allowed.
          decided by: Kyverno policy no-privileged
          control test passed: The same pod without 'privileged' is allowed
  FAILED  Privileged containers are refused (namespace/payments)
          A privileged pod would be created: Pod Security (baseline:latest) only warns here.
          fix: Refuse them here with Pod Security, which is built into Kubernetes
```

**Is it safe?** Yes: test pods are sent as *dry runs*, so the API server judges them and answers, but creates and stores nothing. Your account still needs permission to create pods, because Kubernetes authorises a dry run like the real thing, and the requests may show up in the cluster's audit log. For CI, `--exit-code 1` fails the job when any check fails.

## What it will do

ClusterProof runs harmless versions of attacks against each control and checks how the control reacts.

| Control | Harmless test | Evidence it collects |
|---|---|---|
| Admission (Pod Security, Kyverno) | a dangerous pod sent as a server-side dry run, so nothing is created | refused or allowed, and which policy decided |
| Runtime detection (Falco) | a tagged, harmless action in a short-lived pod on every node | alert raised, alert delivered, and how long each took |
| Network (NetworkPolicy) | a connection attempt between two test pods | blocked or allowed |
| Access (RBAC) | an access review; nothing is executed | who is allowed, and which binding grants it |

It then prints a report card with a fix for every failure, and runs the test again to prove the fix worked.

## Roadmap

| Milestone | Done when | Status |
|---|---|---|
| Lab | a local three-node kind cluster, and ground-truth checks for each control written down | in progress: [lab](docs/lab.md) built; Pod Security, RBAC, NetworkPolicy, Falco and Kyverno checked ([results](research/01-lab-ground-truth/README.md)); alert delivery next |
| v0.1 `check` | report card for admission and runtime detection on a real cluster | in progress: `clusterproof check` tests whether privileged pods are refused, names the control that decided (Pod Security, Kyverno or Kubernetes' own policies) and gives a fix; runtime detection next |
| Goes public | 3 to 5 checks work on a real cluster; name and license chosen; a security policy and a quick start | planned |
| v0.2 | alert delivery and timing, every node, network and access checks | planned |
| v0.3 `watch` | runs inside the cluster on a schedule; metrics, and an alert when a control breaks | planned |
| v0.4 `ci` | a GitHub Action that tests a policy change in a throwaway cluster before merge | planned |
| v0.5 dashboard | web UI: history of every check and the evidence behind each verdict | planned |
| v1.0 | benchmark of silent control failures against existing tools, and a write-up | planned |

## Development

Needs Python 3.12 or newer and [uv](https://docs.astral.sh/uv/). From the repo folder (PowerShell):

```powershell
uv venv --python 3.12
uv pip install --require-hashes -r requirements-dev.txt
uv pip install --no-deps --no-build-isolation -e .
.\.venv\Scripts\clusterproof --version
.\.venv\Scripts\ruff check . ; .\.venv\Scripts\ruff format --check . ; .\.venv\Scripts\python -m pytest
```

Every dependency is pinned with its hash in `requirements-dev.txt`. To change one, edit `pyproject.toml` and regenerate the file:

```powershell
uv pip compile pyproject.toml --universal --generate-hashes --python-version 3.12 --extra dev -o requirements-dev.txt
```

## License

To be decided before the first public release.
