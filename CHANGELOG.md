# Changes

## 0.1.0 (2026-12-26)

The first release. ClusterProof tests whether the security controls of a Kubernetes cluster really work.

- **12 checks.** Does the cluster refuse five kinds of dangerous pods? Can ordinary pods read Secrets, or get themselves more rights? Can strangers use the cluster? Does Falco notice an attack on every node, and do its alerts reach their destination? Are network policies really carried out, for incoming and for outgoing traffic?
- **Every answer comes with a control test.** If the test itself did not work, the answer is *inconclusive*, never *proven*.
- **Safe by default.** Test pods are dry runs. Only `--canaries` starts real pods, and it cleans up after itself.
- **Three ways to use it:** by hand, [on a schedule inside the cluster](docs/schedule.md) with a warning when something gets worse, and as a [GitHub Action](docs/github-action.md) that tests a policy change before it is merged.
- **No admin rights needed:** a [limited account](docs/usage.md#run-it-without-admin-rights) is included.
- **Known limits:** it tests with examples, so it can miss a hole that they do not pass through. A [benchmark](research/03-silent-failures/README.md) of 14 silent failures shows what it noticed, and the two that it missed.
