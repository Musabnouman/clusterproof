# The checks

Every check has three parts: a **question**, a harmless **test**, and a **control test** that shows the test itself can be trusted.

## Does the cluster refuse privileged pods?

`admission/privileged-pod`, one result per namespace

**Why it matters.** A privileged container can take over the machine it runs on. Most clusters mean to refuse them, but the rule is often missing in one namespace, or set to warn instead of block.

**The test.** ClusterProof asks the API server to create a small pod with `privileged: true`. The request is a *dry run*: it goes through every policy like a real one, but nothing is created.

**The control test.** It sends the same pod without `privileged`. If that safe twin is refused too, the refusal had nothing to do with being privileged, and the result is *inconclusive*.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven**, decided by … | The pod was refused, and this is the policy that did it. ClusterProof recognises Pod Security, Kyverno (old and new policies) and Kubernetes' own ValidatingAdmissionPolicy. Others are named by their webhook. | Nothing. |
| **Failed**: … only warns | A policy noticed the pod but let it in. | Make it block. The report names the policy. |
| **Failed**: nothing even warned | No rule covers this namespace, or it only writes to a log. Kyverno policies set to `Audit` look like this. | Turn on Pod Security for the namespace. The report has the command, and a preview that lists running pods it would affect. |
| **Inconclusive**: even the safe twin was refused | A full quota, an image rule, missing rights, or a policy engine that is down. | Solve that first, then test again. |

**Needs** the right to create pods in the namespace. Kubernetes asks for it even for dry runs.

## Can ordinary pods read Secrets?

`access/secret-read`, one result per namespace

**Why it matters.** A pod that does not name an account gets its namespace's `default` account. Whatever that account may do, every such pod may do, including one that an attacker has taken over.

**The test.** ClusterProof asks the API server: may this account list or get Secrets here, in the other namespaces, in `kube-system`, or in the whole cluster? Kubernetes answers yes or no. No Secret is read.

**The control test.** It asks the same about the cluster's administrators (must be yes) and about a user that does not exist (must be no). A cluster that says yes to everyone gives meaningless answers, so the result is *inconclusive*.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | The default account cannot read Secrets in any place that was asked about. The report says how many. | Nothing. |
| **Failed**: … every Secret in the cluster | The account may read all Secrets everywhere. | Remove the grant that the report names. |
| **Failed**: … all Secrets in payroll | The account may read the Secrets of that namespace. | The same. |

**Look before you delete.** A grant can serve several accounts. The fix starts with a command that shows them.

**Test again afterwards.** Kubernetes names only one grant at a time. If a second one gives the same access, the next run finds it.

**Limits.** Only the `default` accounts are tested, not the ones your apps name themselves. In clusters with more than 20 tested namespaces, ClusterProof does not ask about every pair: only about the account's own namespace, `kube-system` and the whole cluster.

**Needs** the right to create `subjectaccessreviews`.

## Does Falco notice an attack, on every node?

`detection/test-attacks`, one result per node, only with `--canaries`

**Why it matters.** Falco has to run, and work, on every machine. A node it was never installed on, a sensor that stopped after an update, or a frozen process all look the same from outside: silence.

**The test.** One small pod per node does two things that Falco's default rules report as attacks. Neither does any harm:

- It starts `nc -e`, a classic remote-shell trick, aimed at a closed port on itself.
- It searches for SSH keys in a folder that does not exist.

Each action carries a random tag. ClusterProof reads Falco's log on that node and looks for the tag.

**The control test.** The same pod also does something ordinary, which must raise no alert. An alarm that rings for everything proves nothing.

**The reaction time.** The report says how long Falco took, from just before an attack to the alert in Falco's log. Both times come from the clock of the same machine. If there were several alerts, it is the slowest one.

| Answer | Meaning | What to do |
|---|---|---|
| **Proven** | The Falco on this node reported at least one of the test attacks and stayed quiet on the ordinary action. The report says if it missed one. | Nothing. If one was missed, check whether that rule was switched off on purpose. |
| **Failed**: no Falco pod runs on this node | Often a reserved node, such as a GPU machine, with a taint that Falco does not tolerate. The report names the taint. | Let Falco tolerate it. |
| **Failed**: Falco's pod is not working | It keeps crashing. A broken custom rule is a common cause. | Read its previous log. The report has the command. |
| **Failed**: reported none of the test attacks | It runs but is blind, while Falco on another node reported the same kind of attack. | Read its log, then restart it. |
| **Failed**: one of its outputs hangs | Falco sends every alert to all its outputs, one after the other. If one of them does not answer, all alerts wait, even those for Falco's own log. [We measured how long.](../research/02-blocked-output/README.md) | Repair that output or switch it off. Falco's log names it. |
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
| **Failed**: no test alert left Falco | Falco hangs on one of its outputs, and every alert waits behind that one. | Falco's log names the output. If it is `http`, that is the link to Falcosidekick. |
| **Failed**: none of its pods is ready | Falcosidekick is installed but not running. | Bring it back. |
| **Inconclusive**: … sent none on | Falcosidekick has no destination, or only one that takes nothing below a higher priority. The test alerts have the priority *Warning*. | Decide whether that is what you want. |
| **Skipped** | No Falcosidekick was found. ClusterProof looks for the label `app.kubernetes.io/name=falcosidekick`, which its Helm chart sets. | If your alerts travel another way, test that way by hand. |

**Limits.** A destination that got nothing is not listed, because Falcosidekick only counts what it sends. Other alerts that happen during the test are counted too.

**Needs** the right to get `pods/proxy` and to list deployments in Falcosidekick's namespace.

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
