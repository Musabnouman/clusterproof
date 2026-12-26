# Using ClusterProof

## Install

You need Python 3.12 or newer. ClusterProof is not on PyPI yet, so it is installed from GitHub.

```shell
pipx install git+https://github.com/Musabnouman/clusterproof@v0.2.0
clusterproof --version
```

With [uv](https://docs.astral.sh/uv/) you can try it without installing anything:

```shell
uvx --from git+https://github.com/Musabnouman/clusterproof@v0.2.0 clusterproof check
```

There is also a container image, `ghcr.io/musabnouman/clusterproof:0.2.0`, for running it [inside a cluster](schedule.md).

**Is it the real one?** Every release is signed while it is built. With [GitHub's command-line tool](https://cli.github.com/) you can check that an image was built by this repository, from its public code:

```shell
gh attestation verify oci://ghcr.io/musabnouman/clusterproof:0.2.0 --repo Musabnouman/clusterproof
```

## Choose the cluster

ClusterProof uses your kubeconfig, just like `kubectl`, and tests the current context. Look first if you are not sure which one that is:

```shell
kubectl config current-context
```

To test another one, name it: `clusterproof check --context my-other-cluster`. The first line of output always says which cluster is being tested.

## Where it was tried

We gave each of these clusters the same protections, and compared every answer with what we had set up:

| Cluster | Network plugin | Containers run by | Services |
|---|---|---|---|
| kind, Kubernetes 1.36 (our lab, on every change) | kindnet | containerd | kube-proxy |
| kind with Cilium 1.20 | Cilium | containerd | Cilium, without kube-proxy |
| k3s 1.36 | flannel, with k3s' own enforcement of network policies | containerd | kube-proxy, inside k3s |
| k3s 1.36 with that enforcement switched off | flannel | containerd | the same |
| minikube 1.39 | Calico | CRI-O | kube-proxy |

In the fourth one, ClusterProof has to report that network policies do nothing, and it does. The [workflow](../.github/workflows/other-clusters.yml) builds all of them.

It also found a fault there that we had not planned. All pods were running, but on some nodes Falco's alerts were stuck, in 8 of 8 checks. The machine lacked a kernel module (`br_netfilter`), so pods could not reach a service whose pod runs on their own node, and that included the cluster's DNS. With the module loaded and nothing else changed, 6 of 6 checks were fine.

**Versions of Kubernetes:** 1.31 to 1.37. The same workflow runs the tests for access and network policies on each of them. **Networks:** IPv4 and IPv6. **Your own computer:** Linux and Windows. On macOS we could only try what needs no cluster, such as printing a saved report.

**Not tried yet:** the clusters of cloud providers (EKS, GKE, AKS), OpenShift, and Windows nodes. If you try one, [tell us how it went](https://github.com/Musabnouman/clusterproof/issues).

## Options of `check`

| Option | What it does |
|---|---|
| `-n`, `--namespace NAME` | Test only this namespace. Repeat it for several. Without it, every namespace is tested except those starting with `kube-` and those that are being deleted. |
| `--context NAME` | Use this kubeconfig context instead of the current one. |
| `--kubeconfig FILE` | Use this kubeconfig file. |
| `--canaries` | Also test Falco, whether its alerts arrive, and network policies, by running a few small pods per node. Raises real alerts, one of them with the priority *Critical*. |
| `-o`, `--output FILE` | Also save the full report as JSON, with the exact commands for every fix. |
| `--exit-code NUMBER` | End with this exit code if anything failed. With `--baseline`, only if anything got worse. |
| `--baseline FILE` | Compare with this earlier report, and say what got worse since. |
| `--webhook ADDRESS` | Send a short warning to this chat webhook if anything failed, or with `--baseline`, if anything got worse. Better set the variable `CLUSTERPROOF_WEBHOOK`: the address is a secret, and commands end up in logs. |
| `--image IMAGE` | The image named in the dry-run pods, for clusters that only accept certain registries. It is never downloaded. |
| `--label KEY=VALUE` | Put this label on the test pods and on their temporary namespaces, for clusters that demand one. Repeat it for several. |
| `--canary-image IMAGE` | The image the canary pods run. It needs `sh`, `nc`, `find` and `cat`. |
| `--canary-namespace NAME` | Run the canary pods in this existing namespace instead of a temporary one. Only those pods are removed from it. |

Two more commands: `clusterproof show FILE` prints a saved report, and `clusterproof schema` prints a machine-readable description of the report format.

## How long it takes, and how to stop it

Without `--canaries`, a few seconds: 2 seconds for 22 namespaces and 6 seconds for 102 in our lab. ClusterProof asks some thousand short questions, so a cluster that is far away or busy takes longer, up to a minute or so. With `--canaries` it is usually less than half a minute, and up to two minutes if a node or an alert destination does not answer.

You can press Ctrl+C at any time. ClusterProof removes what it created, which takes a few seconds, and ends without a report. The same happens when you close the terminal or when a CI job is cancelled. If it could not remove something, the last lines say what, with the commands to do it yourself.

**In a script of your own,** start it as `exec clusterproof check …` if it is the last command. Many CI systems tell only the shell that a job was cancelled, and a shell does not pass that on. With `exec`, ClusterProof takes the shell's place and hears it.

## Run it without admin rights

ClusterProof does not need an admin. [`deploy/limited-account.yaml`](../deploy/limited-account.yaml) creates an account that can do what the checks need and little else. An admin applies it once:

```shell
kubectl apply -f deploy/limited-account.yaml
kubectl apply -f deploy/limited-account-falco.yaml
```

The second file is only needed for `--canaries`. If Falco runs in another namespace than `falco`, change it in that file first. Falcosidekick is expected in the same namespace as Falco.

Then create a pass for the account and a context that uses it. These commands work in Bash and in PowerShell. The pass usually expires after an hour; to renew it, run the first command again.

```shell
kubectl config set-credentials clusterproof --token="$(kubectl create token clusterproof --namespace clusterproof)"
kubectl config set-context clusterproof --cluster="$(kubectl config view --minify --output jsonpath='{.clusters[0].name}')" --user=clusterproof
```

Your current context does not change. Now test with the limited account:

```shell
clusterproof check --context clusterproof
clusterproof check --context clusterproof --canaries --canary-namespace clusterproof
```

What if someone steals that pass? They cannot read Secrets, change or delete anything of yours, or run commands in your pods. They can run pods in the namespace `clusterproof` only, without root and without access to the machine. Everywhere else a policy refuses every pod that is not a dry run. With the second file, they can also read the logs of the pods in Falco's namespace, and the web pages that those pods serve. One thing in there can be a secret: if Falcosidekick could not reach a chat, its log holds the full address of that chat's webhook.

## Fix, then test again

The terminal shows what to fix. The exact commands are in the JSON report:

```shell
clusterproof check -o report.json
```

Look for `fix.snippet`. After a fix, run the check again. That matters: when two grants give the same access, for example, removing one is not enough, and only a second run shows it.

## Use it in CI

On GitHub, use the [ready-made action](github-action.md): it tests your policies in a throwaway cluster before a change is merged. Everywhere else, install ClusterProof in the pipeline and run it like this.

By default the exit code is 0 even when a check fails, so that a first look never breaks anything. In a pipeline, ask for a failure:

```shell
clusterproof check --output report.json --exit-code 1
```

| Exit code | Meaning |
|---|---|
| 0 | The checks ran. |
| the number you gave to `--exit-code` | The checks ran and at least one failed, or with `--baseline`, something got worse. |
| 2 | The checks could not run: no connection, an unknown context, or a mistake in the command. Or the report or a chat warning got lost. |
| more than 128 | The run was stopped, by Ctrl+C (130) for example. There is no report. |

*Inconclusive* results do not fail the pipeline, so look at them too. The report describes your weak spots: do not publish it as a public build artifact.

## Accept what is normal

Some failures are right: Falco itself needs a privileged pod, so its namespace cannot refuse them. Save a report once you have looked at every failure in it, and compare with it from then on:

```shell
clusterproof check --output accepted.json
clusterproof check --baseline accepted.json --exit-code 1
```

The second command fails only if something got worse:

- A check fails that did not fail in this place before. That includes new namespaces and nodes.
- A protection was proven, and now nothing can be said about it, for example because Falco is gone.

[On a schedule](schedule.md), this tells you when a protection stops working.

## The JSON report

`docs/examples/report.json` is a complete example. The outer shape:

| Field | Content |
|---|---|
| `schema_version` | `"1"`. It changes only if a field is renamed or removed. |
| `tool_version`, `started_at`, `finished_at` | Which version ran, and when. |
| `target` | The cluster: its context name, Kubernetes version and number of nodes. |
| `results` | One entry per check and place. |

Each result:

| Field | Content |
|---|---|
| `check_id` | A stable name, such as `admission/privileged-pod`. [The checks](checks.md) lists them all. |
| `scope` | Where: `namespace/shop`, `node/worker-1` or `destination/slack`. |
| `verdict` | `proven`, `failed`, `inconclusive` or `skipped`. |
| `reason` | Why, in one or two sentences. |
| `decided_by` | What allowed or refused it, if known: a policy or a role binding. |
| `positive_control` | The control test and whether it passed. |
| `evidence` | The cluster's own answers or alerts. |
| `latency_ms` | How long Falco took to report the slowest test attack, in milliseconds. |
| `fix` | What to change (`summary`) and how (`snippet`). |

## When something goes wrong

| Message | What it means | What to do |
|---|---|---|
| `there is no context '…'` | The name is misspelled, or it is in another file. | `kubectl config get-contexts`, or add `--kubeconfig`. |
| `nothing listens at …` | The cluster is off, or it has a new address. | Start it, or get its kubeconfig again. Try `kubectl get nodes`. |
| `nothing at … reacted` | Something on the way swallows the connection. | Switch on the VPN, or ask whoever runs the firewall. |
| `the cluster does not know you` | The login is missing, wrong or expired. | Log in again, until `kubectl get namespaces` works. |
| `the API server did not answer within … seconds` | If it happens only for the dangerous pods, a policy engine hangs. | Look at the pods of Kyverno, or whichever engine you use. |
| `there is no namespace '…'` | The name is misspelled, or this is the wrong cluster. Nothing was tested. | Look at `kubectl get namespaces`. |
| `this account may not list namespaces` | Your account has limited rights. | Name the namespaces: `-n shop -n web`. |
| `Even the safe twin was refused` | Something refuses harmless pods too, so the test proves nothing. The reason follows. | A full quota: test another namespace. A rule about images: use `--image` with an image your cluster accepts. A rule about labels: use `--label`. |
| `this account may not ask what other accounts can do` | Your account may not create `subjectaccessreviews`. | Use an account that may, or accept *inconclusive* for this check. |
| `The API server says yes even to an unknown user` | Access control seems to be switched off. | Check that the cluster runs with RBAC. This is serious. |
| `The test pod did not run on this node: ErrImagePull` | The node cannot download the canary image. | Use `--canary-image` with an image the node can reach. |
| `Could not remove everything from the cluster` | The connection broke, or your account may create but not delete. | Run the commands that follow the message. |
| `The warning could not be sent` | The chat did not accept the message. The reason follows, without the address. | Create the webhook again in your chat program. |
| `Falcosidekick's counts could not be read` | Your account may not read web pages of Falcosidekick's pods, or a firewall keeps the API server away from their port 2801. | Allow it, or accept *inconclusive* for this check. |
| `No Falco pod anywhere logged a test attack` | Falco is blind everywhere, or it does not write alerts to its log. | Check that `stdout_output` is enabled in Falco's settings. |
