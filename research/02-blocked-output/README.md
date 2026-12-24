# One dead destination delays every alert

*Falco 0.45.2 (Helm chart 9.2.2, default output settings), Falcosidekick 2.35.1, kind 0.33.0, Kubernetes 1.36.4. Part 1: 2026-12-23, on Docker Desktop (Windows 10, WSL2). Part 2: 2026-12-24, on four of GitHub's Linux machines.*

- **[Part 1](#part-1-the-destination-does-not-answer): the destination does not answer.** The first alert gets through, and the others wait for minutes.
- **[Part 2](#part-2-the-destination-is-gone): the destination is gone.** Every alert makes the next ones wait one second longer.

## Part 1: the destination does not answer

### The question

Falco writes each alert to its own log and also sends it to a web address, usually Falcosidekick, which forwards it to a chat or a pager. What happens to the alerts when that address stops answering?

### The test

Two Falcos see the same six harmless "attacks", about five seconds apart, because kind's nodes share one kernel. A network policy cuts one Falco off from everything outside its pod. The other one is the comparison. Then we look when each attack appears in each Falco's **own log**, which needs no network at all.

### The result

Seconds from the attack to the alert in Falco's own log:

| Falco | attack 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|
| connected (4 runs) | at most 0.03 | at most 0.03 | at most 0.03 | at most 0.03 | at most 0.03 | at most 0.03 |
| cut off: the name cannot be looked up (3 runs) | 0.02 to 0.06 | 16.0 | 32.0 | missing | missing | missing |
| cut off: a firewall swallows the connection (1 run) | 0.05 | **missing** | **missing** | **missing** | **missing** | **missing** |

*Missing* means: not in the log when we stopped watching. That was 55 seconds after the start in the first case, and 400 seconds in the second. So with a silent firewall, five attacks went unreported for more than six minutes, although Falco had seen every one of them.

Kubernetes showed the cut-off Falco as `1/1 Running` the whole time. Its log had one line that tells the story:

```text
"http" output timeout, all output channels are blocked
```

### Why

Falco hands each alert to its outputs one after the other, in a single line. While one output waits for an answer, nobody else is served, not even the log. New alerts queue up behind it.

This is known to Falco's developers: the message above is theirs, and [issue 3522](https://github.com/falcosecurity/falco/issues/3522) describes an alert that was lost this way. Since then Falco tries again after a timeout instead of giving up (`max_consecutive_timeouts`, 5 by default). That can save the first alert, but everything behind it waits longer.

## Part 2: the destination is gone

### The question

This one found us. One of our own lab tests failed in 12 of 48 runs: Falcosidekick had been scaled to zero, and sometimes Falco then seemed blind to our test attacks. It was not blind. It was late.

A destination without any running pod should be the harmless case: Kubernetes refuses the connection at once, so there is nothing to wait for. Why was Falco late?

### The test

Falcosidekick is scaled to zero. Two Falcos see the same burst of 30 harmless "attacks". In Falco's log, the failed connections had come exactly 1.02 seconds apart, which made us suspect a setting of the Linux kernel: `icmp_ratelimit`. By default, a machine sends such a refusal [at most once per 1000 milliseconds](https://docs.kernel.org/networking/ip-sysctl.html) to the same receiver, after a few quick ones. So we switch that limit off on one of the two nodes and leave everything else alone.

### The result

Seconds from the attack to the alert in Falco's own log, 12 runs on 4 machines:

| Kernel's limit | alerts 1 to 7 | alert 8 | alert 10 | alert 20 | alert 30 |
|---|---|---|---|---|---|
| on (the default) | at most 0.03 | 1.00 to 1.08 | 3.05 to 3.13 | 13.28 to 13.36 | **23.52 to 23.60** |
| off, same attacks | at most 0.02 | at most 0.02 | at most 0.02 | at most 0.02 | at most 0.02 |

The delay disappears with the limit, so the limit is the cause.

### Why

1. Falco tries to deliver an alert. Kubernetes refuses, because no pod is there.
2. The first six refusals arrive at once. After that, the kernel sends only one per second.
3. Without a refusal, Falco's machine asks again after a second, and then gets its answer.
4. One second is too short for Falco's own warning, which comes after two. So nothing says "blocked". The log only repeats `libcurl failed to perform call: Couldn't connect to server`.

Falco can then handle about one alert per second. In a cluster that produces more than that, the queue grows for as long as Falcosidekick is gone, and Falco's own log, the last place where alerts still arrive, falls further and further behind. Whoever makes noise first can push the alert about a real attack to the end of that queue.

We found no earlier description of this, but we only searched the web briefly.

## What ClusterProof does with this

- The Falco check looks for both complaints in Falco's log. If test attacks are missing and one of them is there, it says that an output does not work, instead of just "missed".
- The delivery check notices that alerts do not arrive.
- The report shows the reaction time.

## Limits

One Falco version, and attacks that we chose ourselves. How long a blocked output holds up the queue depends on the network and on the operating system's timeouts, so expect other numbers elsewhere. The pattern should be the same.

Part 2 needs a network that refuses connections to a service without pods, as kube-proxy does here (mode `iptables`, kernel 7.0). Some network plugins replace kube-proxy, and we did not test them.

## Repeat it

Build [the lab](../../docs/lab.md), install Falco with `--set falcosidekick.enabled=true`, then:

```shell
python research/02-blocked-output/measure.py no-dns 3 55
python research/02-blocked-output/measure.py no-answer 1 400
python research/02-blocked-output/refused.py 3 5
```

All numbers: [results.csv](results.csv) for part 1, [refused.csv](refused.csv) for part 2.
