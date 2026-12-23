# One dead destination delays every alert

*2026-12-23. Falco 0.45.2 (Helm chart 9.2.2, default output settings), Falcosidekick 2.35.1, kind 0.33.0, Kubernetes 1.36.4, on Docker Desktop (Windows 10, WSL2).*

## The question

Falco writes each alert to its own log and also sends it to a web address, usually Falcosidekick, which forwards it to a chat or a pager. What happens to the alerts when that address stops answering?

## The test

Two Falcos see the same six harmless "attacks", about five seconds apart, because kind's nodes share one kernel. A network policy cuts one Falco off from everything outside its pod. The other one is the comparison. Then we look when each attack appears in each Falco's **own log**, which needs no network at all.

## The result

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

## Why

Falco hands each alert to its outputs one after the other, in a single line. While one output waits for an answer, nobody else is served, not even the log. New alerts queue up behind it.

This is known to Falco's developers: the message above is theirs, and [issue 3522](https://github.com/falcosecurity/falco/issues/3522) describes an alert that was lost this way. Since then Falco tries again after a timeout instead of giving up (`max_consecutive_timeouts`, 5 by default). That can save the first alert, but everything behind it waits longer.

## What ClusterProof does with this

- The Falco check looks for that line. If test attacks are missing and the line is there, it says that an output hangs, instead of just "missed".
- The delivery check notices that alerts do not arrive.
- The report shows the reaction time.

## Limits

One machine, one Falco version, and attacks that we chose ourselves. How long a blocked output holds up the queue depends on the network and on the operating system's timeouts, so expect other numbers elsewhere. The pattern should be the same.

## Repeat it

Build [the lab](../../docs/lab.md), install Falco with `--set falcosidekick.enabled=true`, then:

```shell
python research/02-blocked-output/measure.py no-dns 3 55
python research/02-blocked-output/measure.py no-answer 1 400
```

All numbers: [results.csv](results.csv).
