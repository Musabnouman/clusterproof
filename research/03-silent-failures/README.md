# Who notices when a protection silently stops?

*Written on 2026-12-24, before the first run. Results follow below once they exist.*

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

## Who wrote this

The authors of ClusterProof chose the breaks, so the choice favours what ClusterProof looks for. Take it as a map of what nobody watches, not as proof that one tool is better.
