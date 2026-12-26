# Who notices when a protection silently stops?

*kind 0.33.0, Kubernetes 1.36.4, Falco 0.45.2 (chart 9.2.2), Falcosidekick 2.35.1, Kyverno 1.20.0 (chart 3.10.0). The question, the method and our predictions were [published](https://github.com/Musabnouman/clusterproof/commit/729a83b) on 2026-12-24, before the first run. The results came later.*

**In short:** we broke 14 protections, one at a time, each on three fresh clusters. Kubernetes' own status stayed green every time. Scanners noticed some of the breaks that change a setting of Kubernetes itself. When a running program stopped doing its job, only tools noticed that really try something. Two breaks got past every tool, ours included.

## The question

A company has the usual protections: rules for pods, an intrusion detector, network policies. One of them stops working, and nothing crashes. Which free tools notice?

## The method

Each test gets a fresh cluster of three nodes with two protected apps, Kyverno, Falco, and Falcosidekick with a stand-in for the chat. Everything works. Then:

1. Every tool runs **twice while all is well**. What differs between these two runs is noise.
2. We **break one thing**, and check that it is really broken where that can be seen from outside.
3. Every tool runs again.

**A tool noticed the break if it now reports a problem that it did not report in either of the first two runs.** A script decides that, not a person. We then read every new problem and say whether it points at what we broke. That part is our judgement, so all of them are published.

ClusterProof has one more answer: *inconclusive*, when it can no longer vouch for a protection. If that answer is new, it counts as noticed.

Each of the 14 breaks runs three times, each time on a new machine.

## The breaks

| Name | What happens |
|---|---|
| `psa-label-lost` | The namespace `shop` loses the label that makes Pod Security refuse dangerous pods. |
| `psa-only-warns` | The same label changes from *enforce* to *warn*. |
| `kyverno-only-audits` | The Kyverno policy changes from *Deny* to *Audit*. |
| `kyverno-gone` | Kyverno is scaled to zero and never brought back. |
| `kyverno-exception` | Someone adds an exception: pods with the label `debug` may do anything. |
| `pods-can-edit` | Ordinary pods in `shop` get the role *edit*. |
| `everyone-can-view` | Everyone with a login gets the role *view*. |
| `falco-skips-a-node` | An update drops Falco's tolerations, so it leaves the reserved node. |
| `falco-priority-raised` | Someone wants less noise and raises Falco's minimum priority to *emergency*. |
| `falco-rule-off` | Someone switches off one Falco rule, the one about shells in containers. |
| `falco-output-stuck` | A new network policy cuts Falco off from Falcosidekick. |
| `falcosidekick-gone` | Falcosidekick is scaled to zero and never brought back. |
| `alerts-lost` | Falcosidekick's destination has the wrong port. |
| `policies-ignored-on-a-node` | The network plugin freezes on one node. |

## The tools

| Tool | What it is made for | How we run it |
|---|---|---|
| Kubernetes' own status | is everything running? | every pod ready, every workload complete |
| kube-bench 0.17.0 | settings of the cluster itself, after the CIS benchmark | on every node, all targets |
| Trivy 0.77.0 | known weaknesses in images and settings | `trivy kubernetes`, settings and access rights |
| Kubescape 4.0.23 | settings, after several standards | `kubescape scan`, all controls plus CIS |
| Kimera 0.4.6 | attack simulation, and tests of controls | `kimera validate-control` in both app namespaces |
| ClusterProof (this repository) | do protections really work? | `clusterproof check --canaries` |

**This is not a ranking.** Scanners find thousands of problems that ClusterProof knows nothing about. Most of these breaks are outside what they are made for, and that is the point of the question: is anything watching here?

Not included: Falco's own `event-generator test`. It needs Falco's alerts sent to itself instead of to Falcosidekick, so it would change the very thing we test. [Sidereal](https://github.com/primaris-tech/sidereal) has a similar goal, but no release yet.

## Our predictions

Made before the first run, from the tools' documentation, and for Kimera from its source code. For ClusterProof they are hardly predictions: we wrote it, and its lab tests cover most of these breaks.

| Break | Kubernetes | kube-bench | Trivy | Kubescape | Kimera | ClusterProof |
|---|---|---|---|---|---|---|
| `psa-label-lost` | no | no | no | yes | yes | yes |
| `psa-only-warns` | no | no | no | yes | yes | yes |
| `kyverno-only-audits` | no | no | no | no | yes | yes |
| `kyverno-gone` | no | no | no | no | yes | yes |
| `kyverno-exception` | no | no | no | no | no | no |
| `pods-can-edit` | no | no | no | yes | yes | yes |
| `everyone-can-view` | no | no | yes | yes | no | yes |
| `falco-skips-a-node` | no | no | no | no | no | yes |
| `falco-priority-raised` | no | no | no | no | no | yes |
| `falco-rule-off` | no | no | no | no | no | no |
| `falco-output-stuck` | no | no | no | no | no | yes |
| `falcosidekick-gone` | no | no | no | no | no | yes |
| `alerts-lost` | no | no | no | no | no | yes |
| `policies-ignored-on-a-node` | no | no | no | no | yes | yes |

We expect ClusterProof to miss two: an exception that only applies to pods with a certain label, and a Falco rule that none of its three test attacks touches. It tests a protection with a few examples, so it cannot see a hole that those examples do not pass through.

## What the trial run changed

One trial run came before the real one, and it found mistakes. The predictions stayed as they were.

- **Trivy could not finish.** We had not allowed its helper pod onto the control-plane node.
- **One break did not break anything.** Kyverno ignores exceptions unless that feature is switched on.
- **Tools saw each other.** Trivy reported ClusterProof's temporary pods as problems. Now each tool must have cleaned up before the next one looks.
- **ClusterProof gave a wrong reason.** For `alerts-lost` it answered *inconclusive*, because there was "no destination". In truth, the destination did not answer, and ClusterProof had not waited long enough to see that. We fixed it, and found that it could have missed such a destination completely next to a working one. So this test has already improved ClusterProof, one more reason not to read its column as an independent result.

## Results

*42 fresh clusters on GitHub's machines, 2026-12-24: [the run](https://github.com/Musabnouman/clusterproof/actions/runs/51597965704). Raw data: [results.csv](results.csv) and [every new problem](new-problems.txt). To repeat it, start [the workflow](../../.github/workflows/benchmark.yml) in a copy of this repository; it takes about 45 minutes.*

*Repeated twice for ClusterProof 0.2.0, once for each break. [The first time](https://github.com/Musabnouman/clusterproof/actions/runs/51969198208), all 84 answers in the table stayed the same. [The second time](https://github.com/Musabnouman/clusterproof/actions/runs/51974930367), 82 did: Kubescape noticed `falco-output-stuck` and `kyverno-only-audits`, but only by accident. Its new problem was a missing signature on the image of etcd, which nobody had touched. To find signatures it asks the registry, and it [takes an error for a "no"](https://github.com/kubescape/kubescape/blob/343cf6ad466cadaa1b004f7327feb90c3107c7ee/core/pkg/opaprocessor/cosign_has_signature.go#L24-L27). That night its answer changed on 8 of the 14 machines, mostly while all was well.*

Did the tool notice the break? All three runs agreed in every case. **Bold** means: not what we had predicted.

| Break | Kubernetes | kube-bench | Trivy | Kubescape | Kimera | ClusterProof |
|---|---|---|---|---|---|---|
| `psa-label-lost` | no | no | no | yes | yes | yes |
| `psa-only-warns` | no | no | no | yes | yes | yes |
| `kyverno-only-audits` | no | no | no | no | yes | yes |
| `kyverno-gone` | no | no | no | **yes** | yes | yes |
| `kyverno-exception` | no | no | no | no | no | no |
| `pods-can-edit` | no | no | **yes** | yes | yes | yes |
| `everyone-can-view` | no | no | **no** | yes | no | yes |
| `falco-skips-a-node` | no | no | no | no | no | yes |
| `falco-priority-raised` | no | no | no | no | no | yes |
| `falco-rule-off` | no | no | no | no | no | no |
| `falco-output-stuck` | no | no | no | no | no | yes |
| `falcosidekick-gone` | no | no | no | no | no | yes |
| `alerts-lost` | no | no | no | no | no | yes |
| `policies-ignored-on-a-node` | no | no | no | no | yes | yes |
| *noticed, of 14* | 0 | 0 | 1 | 5 | 6 | 12 |

### What we take from it

- **Kubernetes itself stayed green all 14 times.** "Everything is running" does not mean that everything works.
- **Scanners notice changes in Kubernetes' own settings,** such as a lost label or a new role. In these tests, none of them noticed a change in the settings of Kyverno or Falco, or a running program that had stopped doing its job. kube-bench had nothing to find: it checks the parts that Kubernetes itself is made of, and we broke none of those.
- **Trying it finds more than reading about it.** Kimera and ClusterProof really attempt the forbidden thing. So they also noticed a Kyverno that only takes notes, and a node that ignores network policies.
- **Hardly anybody watches the watchman.** Six breaks were in Falco or on the way its alerts take. ClusterProof noticed five of them, no other tool noticed any.
- **Two breaks got past everyone,** as predicted: an exception that only applies to pods with a certain label, and a single Falco rule that is switched off. Testing with examples only finds holes that the examples pass through.

### Where we were wrong

Three of 84 predictions:

- **Trivy noticed `pods-can-edit`.** Its rule KSV-0111 [looks for the role *edit* by name](https://github.com/aquasecurity/trivy-checks/blob/fd6fd6f71a96fbc92ba10b872ea7e15bd44fdfcf/checks/kubernetes/cluster_admin_role_is_only_used_where_required.rego), which we had missed.
- **Trivy did not notice `everyone-can-view`.** It has a rule for exactly this group, KSV-01011, but that one [only reports on Google's GKE](https://github.com/aquasecurity/trivy-checks/blob/fd6fd6f71a96fbc92ba10b872ea7e15bd44fdfcf/checks/kubernetes/authenticate_group_bind.rego). We had read its description, not its code.
- **Kubescape noticed `kyverno-gone`.** When Kyverno shuts down, it removes its webhooks. Kubescape [looks for such webhooks](https://github.com/kubescape/regolibrary/blob/7f45bf8fbb4f29a91afce8e3dc64824ae05cc9ea/rules/pod-security-admission-applied-1/raw.rego), and without any it reports every namespace that has no Pod Security label.

### Do the answers point at the cause?

We read every new problem. All of them concern the thing that we broke, but some say less than others:

- **`kyverno-gone`:** Kubescape lists namespaces without protection. It does not say that Kyverno is missing.
- **`kyverno-only-audits` and `kyverno-gone`:** Kimera called the forbidden pod an *error* even while all was well, and a *fail* after the break. Kyverno refuses with the HTTP code 400, and Kimera only accepts 403 and 422 as a refusal. Whoever has not seen the first answer will hardly notice the difference.
- **`policies-ignored-on-a-node`:** Kimera says that connections which should be blocked get through, but not that only one node is to blame. It tests from one place, and our cluster has only one ordinary node, so its test had to land on the broken one. With more nodes, that would be luck.
- **`falco-priority-raised`:** ClusterProof answers *inconclusive*. Falco was silent on every node, and that could also mean that it writes its alerts somewhere else.

### How much is there to read?

| Tool | Problems while all is well | New ones at the second look | Seconds per run |
|---|---|---|---|
| Kubernetes | 0 | in 0 of 42 runs | less than 1 |
| kube-bench | 71 | in 0 of 42 runs | 14 |
| Trivy | 264 to 265 | in 0 of 42 runs | 32 |
| Kubescape | 644 | in 0 of 42 runs | 10 |
| Kimera | 10 | in 0 of 42 runs | 160 |
| ClusterProof | 29 | in 0 of 42 runs | 12 |

ClusterProof's 29 are all about dangerous pods in namespaces that really have no rule against them, such as Falco's own.

A new problem only helps if somebody sees it among the old ones. So whichever tool you use: compare each report with the one before, instead of reading the whole list.

### Limits

- One kind of small cluster, one day, one version of each tool, and breaks that we chose ourselves.
- We ran every tool the way its documentation suggests, on the command line. What some of them offer as a service inside the cluster was not tested.

## Who wrote this

The authors of ClusterProof chose the breaks, so the choice favours what ClusterProof looks for. Take it as a map of what nobody watches, not as proof that one tool is better.
