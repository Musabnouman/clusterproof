# The checks

Every check has three parts: a **question**, a harmless **test**, and a **control test** that shows the test itself can be trusted.

## Does the cluster refuse dangerous pods?

One result per namespace for each of these:

| Check | The pod asks for | What an attacker could do with it |
|---|---|---|
| `admission/privileged-pod` | `privileged: true` | take over the machine it runs on |
| `admission/host-disk` | the machine's whole disk (`hostPath: /`) | read and change every file there, including passwords and keys |
| `admission/host-network` | the machine's own network (`hostNetwork`) | get around network policies and reach services meant only for the machine |
| `admission/host-processes` | a view of all processes (`hostPID`) | spy on other apps, and stop them |
| `admission/kernel-rights` | an extra kernel right (`SYS_ADMIN`) | get close to what a privileged container can do |

**Why it matters.** Most clusters mean to refuse such pods, but the rule is often missing in one namespace, set to warn instead of block, or covers only the first of the five.

**The test.** ClusterProof asks the API server to create a small pod with exactly one of these settings. The request is a *dry run*: it goes through every policy like a real one, but nothing is created.

**The control test.** It sends the same pod without the dangerous setting. If that safe twin is refused too, the refusal had nothing to do with the danger, and the result is *inconclusive*.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven**, decided by … | The pod was refused, and this is the policy that did it. ClusterProof recognises Pod Security, Kyverno (old and new policies) and Kubernetes' own ValidatingAdmissionPolicy. Others are named by their webhook. | Nothing. |
| **Proven**: … only after a policy has taken the dangerous setting out | The pod was allowed, but changed on the way in. What gets created is harmless. | Nothing. |
| **Failed**: … only warns | A policy noticed the pod but let it in. | Make it block. The report names the policy. |
| **Failed**: nothing even warned | No rule covers this, or it only writes to a log. Kyverno policies set to `Audit` look like this. | Turn on Pod Security for the namespace. Its level `baseline` refuses all five. The report has the command, and a preview that lists running pods it would affect. |
| **Inconclusive**: even the safe twin was refused | A full quota, a rule about images or labels, missing rights, or a policy engine that is down. | For rules about images or labels there are the options `--image` and `--label`. Solve anything else first, then test again. |

**Some namespaces need such pods.** Falco itself has to look deep into the machine, and so do many network and storage plugins. A *failed* there can be right. Keep those namespaces few, and do not run ordinary apps in them.

**Limits.** The pods are sent under your own account. If a policy makes an exception for administrators and you are one, such a pod gets in and the result is *failed*, although it would be refused for everyone else. The [limited account](usage.md#run-it-without-admin-rights) shows what holds for them.

**Needs** the right to create pods in the namespace. Kubernetes asks for it even for dry runs.

## Can ordinary pods read Secrets?

`access/secret-read`, one result per namespace

**Why it matters.** A pod that does not name an account gets its namespace's `default` account. Whatever that account may do, every such pod may do, including one that an attacker has taken over.

**The test.** ClusterProof asks the API server: may this account read Secrets here, in the other namespaces, in `kube-system`, or in the whole cluster? Kubernetes answers yes or no. No Secret is read.

It asks about five rights, because each of them alone shows what is in a Secret: `get`, `list`, `watch`, `patch` and `deletecollection`. The last two are easy to overlook. Their answer holds the whole Secret, even if the request is a dry run that changes nothing. [We tried every right that is asked about](../research/04-single-rights/README.md), on seven versions of Kubernetes.

**The control test.** It asks the same about the cluster's administrators (must be yes) and about a user that does not exist (must be no). A cluster that says yes to everyone gives meaningless answers, so the result is *inconclusive*.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | The default account has no general right to read Secrets in any place that was asked about. The report says how many. | Nothing. |
| **Failed**: … every Secret in the cluster | The account may read all Secrets everywhere. | Remove the grant that the report names. |
| **Failed**: … all Secrets in payroll | The account may read the Secrets of that namespace. | The same. |

**Look before you delete.** A grant can serve several accounts. The fix starts with a command that shows them.

**Test again afterwards.** Kubernetes names only one grant at a time. If a second one gives the same access, the next run finds it.

**Limits.** Only the `default` accounts are tested, not the ones your apps name themselves. A right to one single Secret by its name (`resourceNames`) is not noticed, because Kubernetes only mentions it when asked about exactly that name. In clusters with more than 20 tested namespaces, ClusterProof does not ask about every pair: only about the account's own namespace, `kube-system` and the whole cluster.

**Needs** the right to create `subjectaccessreviews`.

## Can ordinary pods get themselves more rights?

`access/more-power`, one result per namespace

**Why it matters.** Some rights look small but open the door to all others. Whoever may start pods can start one that uses any account of the namespace. Whoever may run commands in other pods can do whatever those pods can do.

**The test.** ClusterProof asks the API server whether the namespace's `default` account may do any of these, in its namespace or in the whole cluster. Nothing is done; Kubernetes only answers yes or no.

| What it could do | One of these rights is enough |
|---|---|
| start pods, which can use any account there | `create` pods or jobs. `create`, `update` or `patch` anything that makes pods: deployments, daemonsets, statefulsets, replicasets, replication controllers, cron jobs. |
| run commands in other pods | `create` `pods/exec` or `pods/attach`, before Kubernetes 1.35 also `get`. `patch` pods, or `update` them and be able to read them. `update` or `patch` `pods/ephemeralcontainers`. `create` or `get` `nodes/proxy`. |
| get a token of any other account | `create` `serviceaccounts/token` |
| act as any other account | `impersonate` service accounts or users |
| hand out rights that it does not have | `bind` roles or cluster roles, and be able to change role bindings |
| widen its own role | `escalate` roles or cluster roles, and be able to change them |

**The control test.** The same as above: administrators must get a yes, and an unknown user a no.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | The account may do none of it. | Nothing. |
| **Failed** | The report lists what it may do, and where. A common cause is the role `edit` or `admin` for the `default` account. | Remove the grant. Give an app that needs such rights its own account. |

**Limits.** *Proven* covers the rights in this table and no others. Some more can be dangerous, depending on the rest of the cluster, such as changing admission webhooks, approving certificate requests, creating persistent volumes, or changing namespaces. Kubernetes explains them in its [good practices for RBAC](https://kubernetes.io/docs/concepts/security/rbac-good-practices/).

**Needs** the right to create `subjectaccessreviews`.

## Can strangers use the cluster?

`access/strangers`, one result for the whole cluster

**Why it matters.** Kubernetes puts everyone without a login into the group `system:unauthenticated`, and everyone with any login into `system:authenticated`. A right given to one of these groups by mistake is a right for the public. In some cloud clusters, "any login" includes every customer of that cloud.

**The test.** ClusterProof asks the API server whether these two groups may read Secrets or ConfigMaps, see or start pods, or run commands in them, in the tested namespaces, in `kube-system`, or in the whole cluster. It asks about the same rights as above.

**The control test.** The same as above.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | Strangers may do none of it in the places that the report names. | Nothing. |
| **Failed**: someone without a login can … | Anyone who can reach the cluster's address can do this. | Act now. The report names the grant. |
| **Failed**: someone with just any login can … | Everyone who can log in at all can do this. | Remove the group from the grant, and name the people who need it. |

**Limits.** With more than 20 tested namespaces, only `kube-system` and the whole cluster are asked about.

**Needs** the right to create `subjectaccessreviews`.

## Does Falco notice an attack, on every node?

`detection/test-attacks`, one result per node, only with `--canaries`

**Why it matters.** Falco has to run, and work, on every machine. A node it was never installed on, a sensor that stopped after an update, or a frozen process all look the same from outside: silence.

**The test.** One small pod per node does three things that Falco's default rules report as attacks. None of them does any harm:

- It starts `nc -e`, a classic remote-shell trick, aimed at a closed port on itself.
- It searches for SSH keys in a folder that does not exist.
- It runs a program that was not in its image, as malware would be. The program is a copy of `true`, which does nothing.

The first two raise alerts of the priority *Warning*, the third one *Critical*. **If critical alerts page someone at night, that person will be paged.**

**How many alerts?** Three for each node. Only in kind and minikube, where the machines are containers themselves, expect many more: with three machines we counted 72 in kind and 264 in minikube with Calico. Falco takes such a machine's own programs for programs in a container, and calls it an attack whenever the machine starts a pod, no matter whose pod it is.

Each action carries a random tag. ClusterProof reads Falco's log on that node and looks for the tag.

**The control test.** The same pod also does something ordinary, which must raise no alert. An alarm that rings for everything proves nothing.

**The reaction time.** The report says how long Falco took, from just before an attack to the alert in Falco's log. Both times come from the clock of the same machine. If there were several alerts, it is the slowest one.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | The Falco on this node reported at least one of the test attacks and stayed quiet on the ordinary action. The report says if it missed one. | Nothing. If one was missed, check whether that rule was switched off on purpose. |
| **Failed**: no Falco pod runs on this node | Often a reserved node, such as a GPU machine, with a taint that Falco does not tolerate. The report names the taint. | Let Falco tolerate it. |
| **Failed**: Falco's pod is not working | It keeps crashing. A broken custom rule is a common cause. | Read its previous log. The report has the command. |
| **Failed**: reported none of the test attacks | It runs but is blind, while Falco on another node reported the same kind of attack. | Read its log, then restart it. |
| **Failed**: one of its outputs does not work | Falco sends every alert to all its outputs, one after the other. If one of them does not answer or cannot be reached, all alerts wait, even those for Falco's own log. [We measured how long.](../research/02-blocked-output/README.md) | Repair that output or switch it off. Falco's log says what is wrong; the report quotes it. |
| **Inconclusive** | The pod could not run, Falco's log could not be read, or no Falco anywhere reported anything. | The reason says which. |
| **Skipped** | No Falco was found. ClusterProof looks for the label `app.kubernetes.io/name=falco`, which Falco's Helm chart sets. | Install Falco, or leave out `--canaries`. |

**Only the Falco on the same node counts.** In some clusters, such as `kind`, all nodes share one Linux kernel, so a Falco on one node can see another node's pods. That must not make an unwatched node look watched.

**Needs** the right to list nodes and pods, read the log of Falco's pods, create and delete a namespace, and create pods and read their log in it.

## Do the alerts reach their destination?

`detection/alert-delivery`, one result per destination, only with `--canaries`

**Why it matters.** Falco can notice everything and still warn nobody: a chat address expired, a firewall changed, or the forwarding tool is down. No one misses an alert that they never heard of.

**The test.** Falco's alerts are usually forwarded by [Falcosidekick](https://github.com/falcosecurity/falcosidekick), which counts how many alerts each destination accepted and how many failed. ClusterProof reads those counts before and after the test attacks.

**The control test.** Before the test, ClusterProof sends Falcosidekick a request without an alert in it. Falcosidekick rejects it, counts it, and forwards nothing. If that request does not show up in the counts, they cannot be trusted, and the result is *inconclusive*.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | The destination, Slack for example, accepted every alert that was sent to it during the test. | Ask once whether a person really saw them. ClusterProof cannot know that. |
| **Failed**: … did not get through | The destination refused alerts or did not answer. | Falcosidekick's log names the error. The report does not repeat it, because it contains the destination's address, which is often a secret. |
| **Failed**: only … arrived at Falcosidekick | Alerts were lost between Falco and Falcosidekick. | Check the address in Falco's settings (`http_output`) and your network policies. |
| **Failed**: no test alert left Falco | One of Falco's outputs does not work, and every alert waits behind that one. | Look at Falco's log. `http` and `libcurl` mean the link to Falcosidekick. |
| **Failed**: … are held back in Falco | The same, but only on some nodes. The destination itself works. | Look at the log of the Falco on those nodes. |
| **Failed**: none of its pods is ready | Falcosidekick is installed but not running. | Bring it back. |
| **Inconclusive**: … counted nothing for this destination | It does not answer, or it only takes alerts above the priority *Critical*, or Falcosidekick does not count it, as with e-mail. | Look at that destination's settings, and send it a message yourself. |
| **Inconclusive**: … has no destination | Falcosidekick receives the alerts and passes them to nobody. | Give it a destination, unless you only want its numbers, for Prometheus for example. |
| **Inconclusive**: … log no longer shows | Nothing was counted, and the part of the log that names the destinations is gone. | Restart Falcosidekick, and run the check again. |
| **Skipped** | No Falcosidekick was found. ClusterProof looks for the label `app.kubernetes.io/name=falcosidekick`, which its Helm chart sets. | If your alerts travel another way, test that way by hand. |

**A trap in Falcosidekick.** It passes on one alert at a time to each destination. If a destination accepts the connection but never answers, Falcosidekick waits for it without an end: it counts nothing, logs nothing, and every later alert for that destination waits too (tried with version 2.35.1). If the connection itself gets no answer, it gives up after 30 seconds. So when something is missing, this check waits 35 seconds before it judges.

**Limits.** Falcosidekick names its destinations only once, at the start of its log. If that part is gone, a destination for which it counted nothing is not listed. Other alerts that happen during the test are counted too.

**Needs** the right to get `pods/proxy` and `pods/log`, and to list deployments, in Falcosidekick's namespace.

## Do network policies really block traffic?

`network/ingress-policy` for incoming and `network/egress-policy` for outgoing traffic, one result per node, only with `--canaries`

**Why it matters.** A network policy is a wish. Kubernetes stores it and says "created", but the network plugin has to carry it out on every node. Some plugins never do, and none of them can on a node where its own pod hangs. There is no error either way.

**The test.** On every node, one small pod opens two ports and another small pod keeps connecting to the ports of the next node. Then ClusterProof creates a policy that allows only one of the ports, first for incoming traffic, then for outgoing. The policies cover ClusterProof's own pods and nothing else.

**The control test.** Without the policy, both ports must work. With it, the allowed one must keep working. And a third port, where nobody listens, must be reported closed the whole time. If any of this is wrong, the result is *inconclusive*.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | The forbidden connection was blocked on this node. | Nothing. |
| **Failed** on all nodes | The network plugin does not enforce network policies, or that part of it is switched off. | Switch it on, or use a plugin that [supports them](https://kubernetes.io/docs/concepts/services-networking/network-policies/#prerequisites). Until then, your policies protect nothing. |
| **Failed** on some nodes | The plugin's pod is broken there. It may still look healthy. | Restart that pod. The report has the command to find it. |
| **Inconclusive**: … even without the test policy | Another policy or a network problem keeps the test pods apart. | Look for a policy that covers the whole cluster. |

**Limits.** It shows whether policies are carried out, not whether you have the right ones. It does not try to reach your own apps.

**Needs** the right to list nodes, create and delete a namespace, and create pods and network policies and read the pods' log in it.
