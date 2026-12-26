# Changes

## 0.2.0 (2026-12-27)

Before calling ClusterProof finished, we attacked it ourselves: with people who press the wrong keys, broken networks, expired logins, strange names, and seven versions of Kubernetes. This release fixes what we found.

**This version asks about more, so it can find failures that 0.1.0 did not see.** If you compare with an accepted report, look at the new results once and save a new report.

**Security**

- Kubernetes accepts role bindings with names such as `x; rm -r ~`, and 0.1.0 printed the name inside the command that it suggested as a fix. Whoever pasted that command into a terminal would have run it. Such names never become part of a command now.

**Answers that were wrong**

- **An error was taken for a "no".** If the API server was too busy to answer, an access check could say *proven* without knowing. ClusterProof now asks again a few times, and says *inconclusive* if there is still no answer. That also means that one lost answer no longer ends the whole run.
- **Ways to a goal were missing.** `watch`, `patch` and `deletecollection` show what is in a Secret, just like `get` and `list`. Whoever may change a deployment, for example, can start pods too, and there are ten ways into a running pod, not one. [We tried them all](research/04-single-rights/README.md).
- **A dangerous pod that a policy repairs** on its way in was called *failed*. It is *proven* now.

**Nothing stays behind**

- After Ctrl+C, a closed terminal or a cancelled CI job, ClusterProof removes its test pods before it ends. If something cannot be removed, it says what, and how to do it by hand.

**It works in more places**

- Clusters that demand labels: new option `--label KEY=VALUE`.
- Windows: messages in any language, reports sent into a file, and kubeconfigs written by PowerShell, or at least an explanation.
- Logins: `--context` without a current context, a company proxy next to a local cluster, and clear words instead of long waits when the address, the certificate or the login is wrong.
- Next to older libraries: 0.1.0 said that `kubernetes` 31 is enough, but it needs 37. Now it says so.

**The GitHub Action** is called *ClusterProof Kubernetes Security Test* now. Its new setting `options` takes any option of `clusterproof check`, and it cleans up when a run is cancelled.

## 0.1.0 (2026-12-26)

The first release. ClusterProof tests whether the security controls of a Kubernetes cluster really work.

- **12 checks.** Does the cluster refuse five kinds of dangerous pods? Can ordinary pods read Secrets, or get themselves more rights? Can strangers use the cluster? Does Falco notice an attack on every node, and do its alerts reach their destination? Are network policies really carried out, for incoming and for outgoing traffic?
- **Every answer comes with a control test.** If the test itself did not work, the answer is *inconclusive*, never *proven*.
- **Safe by default.** Test pods are dry runs. Only `--canaries` starts real pods, and it cleans up after itself.
- **Three ways to use it:** by hand, [on a schedule inside the cluster](docs/schedule.md) with a warning when something gets worse, and as a [GitHub Action](docs/github-action.md) that tests a policy change before it is merged.
- **No admin rights needed:** a [limited account](docs/usage.md#run-it-without-admin-rights) is included.
- **Known limits:** it tests with examples, so it can miss a hole that they do not pass through. A [benchmark](research/03-silent-failures/README.md) of 14 silent failures shows what it noticed, and the two that it missed.
