# ClusterProof

Prove that your Kubernetes security controls actually work, not just that they are installed.

> **Status: early development.** Three checks work today, tested in a local lab: does your cluster really refuse privileged pods, can ordinary pods read Secrets they should not, and does Falco on every node really notice an attack? The roadmap below says what is planned next.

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
.\.venv\Scripts\clusterproof check --canaries           # also test Falco on every node (see below)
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

ACCESS
  PROVEN  Ordinary pods cannot read Secrets (3 namespaces: payments, payroll, web)
  FAILED  Ordinary pods cannot read Secrets (namespace/shop)
          Any pod with this namespace's default account can read all Secrets in payroll.
          decided by: RoleBinding shop-reads-payroll
          fix: Remove the default account from RoleBinding shop-reads-payroll

RUNTIME-DETECTION
  PROVEN  Falco reports test attacks on this node (node/worker)
          Falco on this node reported 2 of 2 test attacks.
  FAILED  Falco reports test attacks on this node (node/gpu-1)
          No Falco pod runs on this node, so nothing there is watched. Its taints keep Falco away: dedicated=gpu:NoSchedule.
          fix: Let Falco run on every node: tolerate every taint
```

**Is it safe?** By default nothing is created and no Secret is read. For access, ClusterProof only asks the API server "may this account do that?", which needs permission to create `subjectaccessreviews`; without it, the answer is *inconclusive*. Test pods are sent as *dry runs*, so the API server judges them and answers, but stores nothing. Your account still needs permission to create pods, because Kubernetes authorises a dry run like the real thing, and the requests may show up in the cluster's audit log. For CI, `--exit-code 1` fails the job when any check fails.

`--canaries` is different, because a detector can only be tested by giving it something to detect. It creates a temporary namespace and one small pod per node, which runs for a few seconds without root or any cluster permission, then deletes everything, even if the check fails. Each pod does two harmless things that Falco's default rules report (a netcat remote-shell signature aimed at itself, and a search for SSH keys in a folder that does not exist), so **real alerts reach whoever receives yours**, tagged `clusterproof-`. Tell them first.

Every request it makes, and how that could be abused, is listed in [docs/threat-model.md](docs/threat-model.md). The JSON report describes your weak spots, so treat it as confidential.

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
| v0.1 `check` | report card for admission, access and runtime detection | works in the lab: `clusterproof check` tests whether privileged pods are refused, names the control that decided (Pod Security, Kyverno or Kubernetes' own policies) and gives a fix; asks whether each namespace's default account can read Secrets, and names the grant if it can; `--canaries` tests whether Falco on every node notices an attack. Tested in the lab against a frozen, crashing, muted and missing Falco |
| Goes public | 3 to 5 checks work; name and license chosen; a security policy and a quick start | next: three checks work |
| v0.2 | alert delivery and timing, and network checks | planned |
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
