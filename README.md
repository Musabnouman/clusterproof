# ClusterProof

**Find out whether your Kubernetes security really works, by testing it.**

Most security tools read your settings. ClusterProof runs small, harmless tests and watches how your cluster reacts. You get a report card: what works (with proof), what does not, and how to fix it.

![A ClusterProof report card. Privileged containers are refused in three namespaces but not in payments, where Pod Security only warns. Falco notices test attacks on two nodes but does not run on the GPU node. Its alerts reach their destination, and network policies block traffic on all three nodes. Pods in the shop namespace can read all Secrets in payroll. Each failure comes with a fix.](docs/images/report-card.svg)

*Real answers from a practice cluster, with friendlier names for its machines. This is a part; [the whole report](docs/examples/report.json) has twelve checks.*

## Why test, when everything is green?

Because security tools fail quietly. We caused each of these in our lab ([1](research/01-lab-ground-truth/README.md), [2](research/02-blocked-output/README.md)), and nothing raised an alarm:

| What happened | What it looked like | What was true |
|---|---|---|
| Falco, the intrusion alarm, froze on one node | the pod was `1/1 Running` | nobody was watching that node |
| The place Falco sends its alerts to stopped answering | the pod was `1/1 Running` | its first alert reached its own log, the next five were still missing six minutes later |
| Falcosidekick, which passes alerts on, was scaled to zero | no error anywhere | besides losing its alerts, Falco became slow: the 30th alert reached its own log 23 seconds late |
| The network plugin froze on one node | the pod was `1/1 Running` | network policies blocked nothing there |
| Kyverno, the policy guard, was scaled to zero | no error anywhere | every policy was off, even the strictest |
| Kyverno was upgraded by applying rendered files | the deployment succeeded | the old policies no longer blocked anything |

One we had not planned: in a k3s cluster that we thought was healthy, ClusterProof found [Falco's alerts stuck on some nodes](docs/usage.md#where-it-was-tried).

A broken alarm makes no noise. From the outside it looks exactly like a quiet day.

Would another tool have noticed? We broke 14 protections, one at a time, on 42 fresh clusters, and asked six free tools. Kubernetes' own status stayed green every time, and nothing but ClusterProof noticed the breaks in Falco and its alerts. Two breaks got past ClusterProof as well. [All results](research/03-silent-failures/README.md)

## Quick start

You need Python 3.12 or newer, [pipx](https://pipx.pypa.io/), and a cluster that `kubectl` can already reach.

```shell
pipx install git+https://github.com/Musabnouman/clusterproof@v0.2.0
clusterproof check
```

This tests the cluster `kubectl` currently points to and **changes nothing in it**. To also test Falco, its alerts and your network policies, which takes a few small pods:

```shell
clusterproof check --canaries
```

No cluster at hand? Clone this repository and look at the example, or build the [practice lab](docs/lab.md) on your own machine:

```shell
clusterproof show docs/examples/report.json
```

**On GitHub,** it can test a change of your policies before it is merged. Your workflow starts a throwaway cluster, installs your policies there, and lets ClusterProof try to get past them:

```yaml
- run: kind create cluster --wait 2m
- run: kubectl apply -f policies/
- uses: Musabnouman/clusterproof@v0.2.0
```

If a protection does not work, the step fails. The whole workflow and all settings: [docs/github-action.md](docs/github-action.md).

More options and the JSON report: [docs/usage.md](docs/usage.md). To let it test your cluster every hour and warn you when a protection breaks: [docs/schedule.md](docs/schedule.md).

## What it tests

| Question | How it finds out | Command |
|---|---|---|
| Does the cluster refuse dangerous pods? | It asks the cluster to accept five kinds of dangerous pods and a safe twin, as a dry run. | `check` |
| Can ordinary pods read Secrets, or get themselves more rights? | It asks Kubernetes what each namespace's default account may do. No Secret is read. | `check` |
| Can strangers use the cluster? | It asks Kubernetes what someone without a login may do. | `check` |
| Does Falco notice an attack, on every node, and how fast? | It runs one tiny pod per node that does three harmless things Falco should report. | `check --canaries` |
| Do Falco's alerts reach their destination? | It compares how many alerts Falcosidekick delivered before and after those test attacks. | `check --canaries` |
| Do network policies really block traffic, on every node? | Its own small pods connect to each other. Then it forbids one connection and sees whether that one stops. | `check --canaries` |

Details, possible answers and what to do about them: [docs/checks.md](docs/checks.md).

## Reading the results

| Result | Meaning |
|---|---|
| **PROVEN** | It works. The test got the right reaction, and a control test showed that the test itself was sound. |
| **FAILED** | It does not work. The report says why, and how to fix it. |
| **INCONCLUSIVE** | No honest answer was possible, for example because even the harmless pod was refused. |
| **SKIPPED** | There was nothing to test, for example because Falco is not installed. |

ClusterProof never says *proven* or *failed* without a control test that passed. How that works: [docs/how-it-works.md](docs/how-it-works.md).

## Is it safe to run?

- **`check` changes nothing.** Its pods are dry runs: Kubernetes judges them and answers, but creates nothing.
- **`check --canaries` runs a few small pods per node** for up to a minute or two, without root or any permissions, in temporary namespaces that are deleted afterwards. Falco will raise **real alerts**, tagged `clusterproof-`. Tell whoever receives them first.
- **It does not need admin rights.** A [limited account](docs/usage.md#run-it-without-admin-rights) is included.
- **The report lists your weak spots.** It stays on your machine; treat it as confidential.

Every request ClusterProof makes, and how it could be abused: [docs/threat-model.md](docs/threat-model.md).

## Limits

- It is young. It was tried on [five kinds of small clusters and seven versions of Kubernetes](docs/usage.md#where-it-was-tried), not yet on the clusters of cloud providers.
- Falco is the only intrusion detector it knows.
- *Proven* means one specific test got the right reaction at that moment. It does not mean every attack is stopped. An exception that only applies to certain pods, or a single Falco rule that is switched off, can [get past it](research/03-silent-failures/README.md#results).
- It does not replace scanners such as [Trivy](https://github.com/aquasecurity/trivy) or [Kubescape](https://github.com/kubescape/kubescape). They find known weaknesses in images and settings; ClusterProof tells you whether your defences react.

## Documentation

| Read this | To |
|---|---|
| [Using ClusterProof](docs/usage.md) | install it, choose a cluster, use it in CI, read the JSON report, solve problems |
| [Use it on GitHub](docs/github-action.md) | test every change of your policies before it is merged |
| [Run it on a schedule](docs/schedule.md) | let it test every hour, and get a warning when a protection breaks |
| [The checks](docs/checks.md) | see what each check does and what its answers mean |
| [How it works](docs/how-it-works.md) | understand the design and the reasons behind it |
| [Threat model](docs/threat-model.md) | see everything it does to a cluster, and the risks |
| [The lab](docs/lab.md) | build a practice cluster with real security tools |
| [Lab results](research/01-lab-ground-truth/README.md) | see the experiments behind the design |
| [Who notices?](research/03-silent-failures/README.md) | see which tools notice when a protection silently stops |
| [Which rights are enough?](research/04-single-rights/README.md) | see 60 kinds of rights tried out, on seven versions of Kubernetes |
| [Contributing](CONTRIBUTING.md) | set up the code, run the tests, add a check |

## Roadmap

- [x] Dangerous pods, access to Secrets and other rights, strangers, Falco on every node
- [x] Do alerts reach their destination, and how fast does Falco react?
- [x] Do network policies really block traffic, on every node?
- [x] Run inside the cluster on a schedule, and warn when a protection breaks
- [x] A ready-made GitHub Action: test a policy change in a throwaway cluster before it is merged
- [x] A benchmark: [which tools notice when a protection silently stops?](research/03-silent-failures/README.md)

What comes next depends on who uses it. Ideas: other intrusion detectors such as Tetragon, the clusters of cloud providers, more of Falco's rules. [Tell us](https://github.com/Musabnouman/clusterproof/issues) what you need.

## Security

Please report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
