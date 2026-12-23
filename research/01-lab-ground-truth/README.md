# 01: Lab ground truth

Before ClusterProof judges anyone's security controls, we need to know what those controls *really* do in our own lab, and which of our assumptions are wrong. These three scripts check each control by hand, with a positive control for every test (a case that must succeed, so a failure means something).

Run against the lab from [docs/lab.md](../../docs/lab.md). Each script cleans up after itself and prints `MATCH` or `MISMATCH` for every finding.

```powershell
python research/01-lab-ground-truth/admission_rbac.py
python research/01-lab-ground-truth/network.py
python research/01-lab-ground-truth/detection.py
python research/01-lab-ground-truth/kyverno.py     # needs Kyverno: see docs/lab.md
```

## Results: Pod Security, RBAC, NetworkPolicy, Falco (2026-12-17: kind 0.33.0, Kubernetes 1.36.4, Falco 0.45.2, chart 9.2.2, Windows 10 + Docker Desktop on WSL2 kernel 6.18)

All 26 findings matched. One run each; timings are single measurements, not averages.

### Admission: Pod Security (`admission_rbac.py`)

| # | Test | Result |
|---|---|---|
| A1 | privileged pod, server-side dry run, namespace in `enforce: baseline` | refused, HTTP 403, message names `PodSecurity "baseline:latest"` and the exact field |
| A2 | the same pod without `privileged` (its twin) | allowed, so the refusal in A1 was caused by that one field |
| A3 | privileged pod, namespace in `warn` mode only | **allowed**, with only a warning. This is the silent gap. |
| A4 | after all dry runs | nothing was stored |

### Access: RBAC (`admission_rbac.py`)

| # | Test | Result |
|---|---|---|
| B1 | SubjectAccessReview: may `gt-shop/default` list Secrets in `gt-payroll`? | allowed; the reason names the ClusterRoleBinding and ClusterRole that grant it |
| B2 | the same for an account with no binding | denied |
| B3 | two bindings grant the same access | the reason names **only one** of them |
| B4 | the named binding is deleted (the obvious "fix") | access **remains**, now through the other binding |
| B5 | both deleted | denied |

### Network: NetworkPolicy with kindnet (`network.py`)

| # | Test | Result |
|---|---|---|
| C1 | positive control: shop pod (gpu-worker) to payroll pod (worker) before any policy | reachable |
| C2 | default-deny ingress applied to `gt-payroll` | blocked about 2 s after applying (2.2 s and 2.4 s in two runs); stays blocked |
| C3 | policy removed | reachable again after 0.2 s |
| C4 | test server restarts | 0 |

### Runtime detection: Falco (`detection.py`)

One harmless canary per node (reading `/etc/shadow` in a throwaway container, a random tag in its command line) and one in a plain Docker container that belongs to no cluster.

| # | Test | Result |
|---|---|---|
| D1 | Falco DaemonSet status | desired 2, ready 2: looks fully healthy. The cluster has 3 nodes; the tainted `gpu-worker` has no Falco, because the chart's default tolerations cover only the control-plane taint. |
| D2 | canary on `gpu-worker`, where no Falco runs | **still raised alerts**, from the Falco pods on the other two nodes |
| D3 | alert count | every canary was reported by every Falco pod (8 alerts for 4 canaries) |
| D4 | alerts reported from another node | no pod name; alerts from the canary's own node include it |
| D5 | container ID in each alert | always matches the canary's container |
| D6 | canary in a container outside the cluster | **reported by the lab's Falco too** |
| D7 | rule "an alert must come from the Falco on the canary's own node" | control-plane yes, worker yes, gpu-worker **no**: the right answer |

Also observed: Falco's kernel event time and the log time disagree by tens of milliseconds, in the impossible direction (the log line appears *before* the event): -20 ms in one run, -84 ms fifteen minutes later.

## Results: Kyverno (2026-12-22: Kyverno 1.20.0, chart 3.10.0, same lab)

11 of 11 matched, twice in a row. Each policy setting had its own namespace; every test had a safe twin.

| # | Test | Result |
|---|---|---|
| K1 | create a classic `ClusterPolicy` | refused: Kyverno 1.20 "removed execution of legacy kyverno.io policy types". Old ones can still be listed, but they do nothing. |
| K2 | privileged pod against a `ValidatingPolicy`, one per setting | no action named: **refused** (the new type denies by default) · `[Deny]`: refused · `[Warn]`: admitted with a warning naming the policy · `[Audit]`: admitted with **no warning**, so the reply looks as if no policy existed |
| K3 | Kyverno's webhooks | one per policy, limited to the namespaces that policy selects (never `kube-system` or `kyverno`) |
| K4 | the trace Audit leaves | an intermediate report saying `fail` within 1.5 s, every time (14 timed attempts). The final PolicyReport came after 25 s and 38 s in two runs, but not within 51 to 100 s in five others; the cause is unknown. |
| K5 | Kyverno evicted, no node can take it | the webhooks stay. `Fail` (the default) refuses even the safe twin ("connection refused"); `Ignore` admits the privileged pod, and nothing in the reply says so. Namespaces without a policy are unaffected. |
| K6 | the admission controller scaled to zero | **Kyverno deletes all its webhooks on the way out. Every policy is off, `Fail` ones included, with no error anywhere.** |
| K7 | Kyverno back | enforcement returns, about 45 s after the restart |

### Upgrading Kyverno from 1.19 to 1.20 (2026-12-22, one run)

A fresh lab with Kyverno 1.19.2 (chart 3.9.2) and one classic `ClusterPolicy` that refuses privileged pods. `clusterproof check` answered *proven* before the upgrade.

| # | How the upgrade was done | What happened | `clusterproof check` afterwards |
|---|---|---|---|
| U1 | `helm upgrade` to chart 3.10.0 | **stops**, exit code 1: "Found 1 legacy kyverno.io policy resource(s) on the cluster". Kyverno stays on 1.19. A second check runs as a hook job, for tools that honour hooks. | *proven* |
| U2 | `helm template --no-hooks` piped to `kubectl apply --server-side`, as many pipelines do | exit code 0, no warning, Kyverno 1.20 running | ***failed*: a privileged pod would be created** |

In U2 the only sign is the policy's own status: `READY: False`, "policy is not enforced: legacy kyverno.io policies are no longer supported". A deployment that never looks there reports success while the protection is gone. The chart's documented override (`acknowledgeLegacyPoliciesNotEnforced`) would lead to the same state, knowingly; it was not tested.

### A Falco that stops watching (2026-12-22, Falco 0.45.2, chart 9.2.2)

Each situation was created on purpose, then tested with `clusterproof check --canaries`. The same five are now automatic tests in [`tests/integration`](../../tests/integration/test_detection_lab.py).

| # | Situation | What Kubernetes showed | What the test found |
|---|---|---|---|
| F1 | default installation, one reserved node | 2 of 2 Falco pods ready | no Falco on the reserved node; after the printed fix, all three nodes *proven* |
| F2 | the Falco process on one node frozen (`kill -STOP`) | the pod stayed `1/1 Running` when we looked; Kubernetes restarts it only after its health check has failed several times | *failed* on that node: it reported none of the test attacks |
| F3 | an update with a broken custom rule | one pod in `CrashLoopBackOff`; the update stops there, the other nodes keep the old version | *failed* on exactly that node |
| F4 | Falco not writing alerts to its log | everything running | *inconclusive* everywhere: the check reads that log, so it cannot tell |
| F5 | no Falco | nothing | *skipped* |

## Why these happen

- **One kernel.** kind's "nodes" are containers on one machine, so they share one Linux kernel (every node reports kernel `6.18.58.1-microsoft-standard-WSL2`). Falco's eBPF sensor watches the whole kernel, so each Falco pod sees every container on the machine, whichever node it belongs to and even outside the cluster. In a real cluster each node has its own kernel, and a node without Falco is simply blind.
- **No pod name across nodes.** Falco looks up container details through the container runtime of its own node. That runtime has never heard of a container on another node.
- **DaemonSet health cannot show the gap.** A DaemonSet only counts nodes its pods are allowed onto. A node excluded by a taint is not "missing"; it was never expected.
- **The RBAC reason is a first match.** The authorizer stops at the first rule that allows the request and reports that one (*inferred* from the behaviour in B3 and B4).
- **Kyverno down is two different things.** Killed or evicted, it leaves its webhooks behind, so the API server still asks and applies `Fail` or `Ignore`. Scaled to zero, it removes them first, presumably so that a planned shutdown does not freeze the cluster (*inferred*). Then nothing asks at all.
- **Two clocks.** The event time is computed from the kernel's clock, anchored when Falco starts; the log time comes from the container runtime. They drift apart (*inferred*: WSL2 adjusts its clock).

## What this changes in ClusterProof's design

1. **Every check gets a positive control.** Twice during this work a broken test looked exactly like a working control: a crashing test server (Alpine has no `httpd`) and Git Bash quietly rewriting `/etc/shadow` into a Windows path. Only the positive control exposed them.
2. **A node is covered only if the detector on that node reports the canary.** "Some alert arrived" overstates coverage wherever kernels are shared (kind, nested setups).
3. **Match alerts by container ID and tag, never by pod name.**
4. **Check coverage by comparing nodes with detector pods.** DaemonSet status will never show this gap.
5. **Measure detection time on ClusterProof's own clock**, from the moment the canary runs to the moment its alert arrives.
6. **Prove an RBAC fix by asking again.** The reason names one grant among possibly several.
7. **After changing a NetworkPolicy, wait and retry** before judging it (about 2 s here).
8. **In the lab, count only our own canaries.** The lab's Falco sees every container on the machine.
9. **When a dangerous pod is admitted, read the policies to explain why.** An `Audit` policy says nothing in the reply, and its final report can take minutes.
10. **Test after every upgrade.** U2 changed nothing a deployment tool reports, and only trying a pod showed it. This is what the planned `ci` and `watch` modes are for.
11. **Check that the guard is on duty.** When everything is admitted, look for missing webhooks and a policy engine scaled to zero, and say so. A scanner that reads policies would report a healthy cluster here; only trying a pod shows the truth.
