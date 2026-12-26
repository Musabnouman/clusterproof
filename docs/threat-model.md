# Threat model

ClusterProof tests security controls, which takes real permissions. This page lists everything it does to a cluster, how that could be abused, and what is left to you.

## Everything it asks of a cluster

It runs with your kubeconfig, like `kubectl`. [On a schedule](schedule.md) it runs in the cluster, with the limited account.

| Request | Why | When |
|---|---|---|
| read the version, one node (for the count) and the namespace list | the report's header; which namespaces to test | always |
| create pods, only as dry runs | are dangerous pods refused? Nothing is stored. | always |
| create `subjectaccessreviews` | "may this account read Secrets, or start pods? may a stranger?" The API server answers; nothing is read or done. | always |
| read nodes, pods and Falcosidekick's deployment | find Falco on every node, and the tool that forwards its alerts | `--canaries` |
| create two namespaces (`clusterproof-<random>`) with up to three pods per node, then delete them. With `--canary-namespace`, only the pods. | give Falco something to detect, and traffic to block | `--canaries` |
| create two network policies in there, one after the other | is traffic blocked? They cover ClusterProof's own pods only. | `--canaries` |
| read the log of those pods | when did each attack start? which connections worked? | `--canaries` |
| read the log of Falco's pods | did the alert appear, and when? Only lines with this run's own tag are kept, and Falco's own warning if its outputs are stuck. | `--canaries` |
| read the counts that Falcosidekick's pods publish, and send each pod one request without an alert | were the alerts delivered? The request shows that the counting works; it is rejected and forwarded to nobody. | `--canaries` |
| read the first lines of the log of Falcosidekick's pods | which destinations should there be? Only their names are kept. | `--canaries` |

It never reads a Secret, never runs commands in existing pods, and never changes anything that was there before.

## What could go wrong

| Risk | What reduces it | What remains |
|---|---|---|
| **ClusterProof or a library it uses is compromised.** It would act with your rights. | Few dependencies; development and CI use exact versions checked by hash; CI has a read-only token. | If you run it as cluster admin, everything. Use the [limited account](usage.md#run-it-without-admin-rights) instead. |
| **The right to create pods is broader than dry runs.** RBAC cannot tell them apart. | The limited account comes with a policy that refuses its pods unless they are dry runs or in its own namespace, where only pods without root are allowed. | A thief can still run such harmless-looking pods there, use your computing power, and ask which account may do what. |
| **The right to read alerts and counts is broader than that.** RBAC can only allow reading every log and every web page of the pods in Falco's namespace. | The limited account may only read, and only in that namespace. | A thief can read them too. If Falcosidekick could not reach a chat, its log holds the full address of that chat's webhook, which is a secret. Without Falcosidekick, delete the rules for it from the file. |
| **Attackers hide behind the canaries.** If the team learns to ignore alerts tagged `clusterproof-`, a real attack can carry that tag. | The tag is random for every run. | Never mute alerts by the tag. Check that a run really happened at that moment. |
| **Someone fakes an alert** to make a blind detector look fine. | The tag exists only during the run. | Whoever can write to Falco's log can do it, but then Falco is already theirs. |
| **Messages from the cluster fake the report,** with hidden terminal codes in a policy's text, for example. | Control characters are removed before printing. | The JSON report keeps the original text. |
| **Someone gives a role binding a name that is a command.** Kubernetes accepts names such as `x; curl … \| sh`, and people paste the commands of a report into a terminal. | Such a name never becomes part of a command. The report shows it as text only. | Read commands before you run them, also ours. |
| **The report leaks.** It is a list of what is weak and where. | It stays on your machine; nothing is uploaded. The addresses of alert destinations are left out, since they often contain a password. | Treat the file like a penetration test report, also as a CI artifact. On a schedule, the accepted report lies in a ConfigMap: whoever may read those in the namespace `clusterproof` can read it. |
| **The schedule's account is stolen.** Its pass is in the cluster all the time, not only while you run a test. | It is the limited account; its pods run without root and cannot write to their own disk. | What a thief can do with it is listed in [Using ClusterProof](usage.md#run-it-without-admin-rights). |
| **Someone silences the schedule:** pauses it, or accepts a bad report. | The [alert rule](schedule.md#who-watches-clusterproof) notices a schedule that has no good run. | Accepting a bad report looks like normal work. Whoever may change ConfigMaps in the namespace `clusterproof` can do it. |
| **The chat channel learns too much.** With a webhook, it sees which protection fails and where. | The message holds only the check, the place and the result, no text from the cluster. Error messages never show the webhook's address. | Everyone in the channel sees it. Use a private one. |
| **A kubeconfig from someone else.** It can name programs to run for logging in. | Nothing: this is how kubeconfigs work, for `kubectl` too. | Only use kubeconfigs you trust. |
| **A canary run ends halfway.** | Ctrl+C, a closed terminal or a cancelled job is fine: ClusterProof removes everything first, and names what it could not remove. The pods stop by themselves after 3 minutes in any case. | If the program is killed the hard way (`kill -9`) or the connection is gone, the namespaces stay: `kubectl delete namespace -l app.kubernetes.io/managed-by=clusterproof` |

## What *proven* does not mean

*Proven* means that one specific, harmless test got the right reaction, at that moment, and that a control test showed the test itself was working. It does not mean that every attack of that kind is stopped, or that it will still be true tomorrow.
