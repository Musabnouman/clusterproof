# Which single rights are enough?

*Kubernetes 1.31.6, 1.32.8, 1.33.12, 1.34.11, 1.35.8, 1.36.4 and 1.37.0 on kind, 2026-12-26, on GitHub's Linux machines.*

## The question

ClusterProof asks Kubernetes what an ordinary pod's account may do. But what should it ask? "May it read Secrets?" is no question that Kubernetes understands. It only knows rights such as `get secrets`, and there are more ways to a goal than one. If a way is missing from our list, ClusterProof says *proven* although the door is open. If there is one too many, it raises a false alarm.

So we did not want to trust our memory, or anybody's list.

## The test

For every right on ClusterProof's list, [a script](measure.py) creates an account with **that right and nothing else**. Then the account really does it: it reads a Secret, starts a pod that uses a stronger account, runs a command in somebody else's pod, or gives itself a role. "Kubernetes did not complain" is not enough. The script looks for the content of the Secret, or for the running pod.

Seven more accounts have a right that ClusterProof does *not* count, to see whether leaving it out is correct.

## The result

60 accounts on 7 versions are 420 attempts. **All of them ended the way ClusterProof's list says.** Every row is in [results.csv](results.csv).

| Goal | Each of these is enough | Not enough |
|---|---|---|
| read Secrets | `get`, `list`, `watch`, `patch` or `deletecollection` on `secrets` | `update`, `delete` |
| start pods with a stronger account | `create` on `pods` or `jobs`. `create`, `update` or `patch` on `deployments`, `daemonsets`, `statefulsets`, `replicasets`, `replicationcontrollers` or `cronjobs` | |
| run commands in other pods | `create` on `pods/exec` or `pods/attach`. `get` on them **up to version 1.34**. `update` or `patch` on `pods/ephemeralcontainers`. `patch` on `pods`, or `update` with a right to read them. `create` or `get` on `nodes/proxy` | `get` on `pods/exec` or `pods/attach` **from version 1.35 on** |
| get a token of another account | `create` on `serviceaccounts/token` | |
| act as another account | `impersonate` on `serviceaccounts` or `users` | `impersonate` on `groups` |
| hand out rights that one does not have | `bind` on `roles` or `clusterroles`, with `create`, `update` or `patch` on role bindings | either of the two alone |
| widen one's own role | `escalate` on `roles` or `clusterroles`, with `update` or `patch` on them | either of the two alone |

## What surprised us

- **Two rights that sound like writing also read.** The answer to a `patch` or a `deletecollection` holds the whole Secret. That is true even for a dry run, which changes and deletes nothing.
- **A right that sounds like looking runs commands.** Up to Kubernetes 1.34, `get` on `pods/exec` opens a shell in a pod. From 1.35 on, `create` is needed.
- **`get` on `nodes/proxy` still does it, in every version we tried.** Whoever can reach the kubelet's port on a machine can use it to run commands in every pod there.

ClusterProof 0.1.0 asked about `get` and `list` for Secrets and about `create pods` for starting pods. It would have missed most of this.

## Limits

- One kind of cluster, with one machine, and Kubernetes' own access control (RBAC).
- It shows that the rights on the list are enough. It cannot show that the list is complete. [The checks](../../docs/checks.md#can-ordinary-pods-get-themselves-more-rights) name some rights that are left out on purpose.

## Try it yourself

It needs [kind](https://kind.sigs.k8s.io/) and takes about three minutes. The script hands out dangerous rights, so it refuses to run on anything but a kind cluster.

```shell
kind create cluster --image kindest/node:v1.37.0
python research/04-single-rights/measure.py
kind delete cluster
```

The workflow [other-clusters.yml](../../.github/workflows/other-clusters.yml) does the same on all seven versions.
