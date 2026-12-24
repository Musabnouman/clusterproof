# Run ClusterProof on a schedule

A protection that works today can stop working tomorrow: an update changes a setting, a label gets lost, a pod hangs. If the tests run by themselves, you hear about it within hours.

[`deploy/schedule.yaml`](../deploy/schedule.yaml) runs ClusterProof inside the cluster:

| When | What | Real pods and alerts? |
|---|---|---|
| every hour | dangerous pods, access | no |
| every day at 9:43 UTC | everything, also Falco, its alerts, and network policies | yes, one alert is *Critical* |

Change the times in the file as you like. A run fails if anything is worse than in the report you accepted, or if the checks could not run at all.

## Set it up

**1. Create the limited account.** ClusterProof does not run as an admin. The second file is for Falco: leave it out if you do not use Falco, and if Falco is not in the namespace `falco`, change that in the file first.

```shell
kubectl apply -f deploy/limited-account.yaml -f deploy/limited-account-falco.yaml
```

**2. Say what is normal.** Run all checks once with your own account. Look at every failure, and fix what you can. What stays is what you accept: save it in the cluster.

```shell
clusterproof check --canaries --output accepted.json
kubectl create configmap clusterproof-accepted --namespace clusterproof --from-file=report.json=accepted.json
```

**More than about 100 namespaces?** Then the report is too large for a ConfigMap, which holds at most 1 MiB, and `kubectl` refuses it. Test the important namespaces only: use `--namespace NAME` once for each of them when you create the report, and add the same lines under `args` in `deploy/schedule.yaml`.

**3. Choose a chat channel** (optional). Slack, Mattermost, Rocket.Chat and Google Chat can all create a webhook address. Whoever has that address can write to the channel, so it goes into a Secret:

```shell
kubectl create secret generic clusterproof-webhook --namespace clusterproof --from-literal=address=PASTE_THE_ADDRESS_HERE
```

**4. Start the schedule, and try it at once.**

```shell
kubectl apply -f deploy/schedule.yaml
kubectl create job try-it --namespace clusterproof --from=cronjob/clusterproof-hourly
kubectl logs --namespace clusterproof --follow job/try-it
```

The last line should say that nothing is worse than in your report.

## When a warning comes

The message names the check and the place. The log of the run has the details:

```shell
kubectl get jobs --namespace clusterproof
kubectl logs --namespace clusterproof job/NAME_OF_THE_FAILED_JOB
```

Fix it, or accept it. To accept the new state, save a new report the same way:

```shell
clusterproof check --canaries --output accepted.json
kubectl delete configmap clusterproof-accepted --namespace clusterproof
kubectl create configmap clusterproof-accepted --namespace clusterproof --from-file=report.json=accepted.json
```

Do this after an update of ClusterProof as well. A new version can bring new checks, and their failures are news too.

## Who watches ClusterProof?

A chat message cannot tell you that the tests stopped running, because then nobody sends one. The image may be missing, or someone paused the schedule and forgot it.

If your cluster has Prometheus with [kube-state-metrics](https://github.com/kubernetes/kube-state-metrics), as the widely used kube-prometheus-stack does, add this alert:

```shell
kubectl apply -f deploy/schedule-alert.yaml
```

It does not ask "did a run fail?" but "when was the last good run?". That one question covers a protection that broke, a run that could not start, and a schedule that no longer exists.

## Good to know

- **Whoever can change the namespace `clusterproof` can silence it**, for example by accepting a bad report. Give nobody rights there who does not need them.
- A ConfigMap holds at most 1 MB. That is enough for a report about 100 namespaces. For more, test the important ones by name: add `--namespace=shop` and so on to `args`.
- To stop everything: `kubectl delete -f deploy/schedule.yaml`.
