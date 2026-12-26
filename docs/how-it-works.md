# How it works

## The idea

A scanner asks: *is the smoke detector installed?* ClusterProof presses the test button and listens.

That is harder than it sounds, because a test can be broken too. If you press the button and hear nothing, is the detector dead, or did you press the wrong button? So every test comes with a **control test**: something whose outcome is known in advance.

| Check | The test | The control test |
|---|---|---|
| Dangerous pods | a dangerous pod should be refused | the same pod, made safe, should be allowed |
| Access | ordinary accounts and strangers should get "no" | admins should get "yes", an unknown user "no" |
| Falco | three test attacks should raise alerts | an ordinary action should raise none |
| Alert delivery | every destination should accept those alerts | a request without an alert should be counted as rejected |
| Network policies | a forbidden connection should fail | an allowed one should keep working, and an empty port should be seen as closed |

If the control test fails, ClusterProof does not guess. The answer is *inconclusive*. This rule is built into the report format itself (`model.py`): a result that says *proven* or *failed* without a passed control test cannot be created, so no check can forget it.

We learned this the hard way. While building the lab, two of our own tests were broken and looked exactly like a working and a failing security tool. Only the control tests exposed them. The [lab results](../research/01-lab-ground-truth/README.md) tell the story.

## What happens during a check

```text
        the test and its control test
                      |
          Did the control test pass?
             |                  |
             no                yes
             |                  |
       INCONCLUSIVE    Did the protection react?
                          |            |
                         yes           no
                          |            |
                       PROVEN        FAILED
              (and what reacted)   (and how to fix it)
```

## The code

| File in `src/clusterproof` | Job |
|---|---|
| `cli.py` | the commands and their options |
| `cluster.py` | the only file that talks to Kubernetes |
| `answers.py` | what Kubernetes can answer, and the errors for "there was no answer" |
| `checks/admission.py`, `access.py`, `detection.py`, `delivery.py`, `network.py` | one file per check |
| `checks/camp.py` | starts the small test pods and always removes them |
| `model.py` | the report format, and the control-test rule |
| `render.py` | prints the report card |
| `compare.py` | finds what got worse since an earlier report |
| `notify.py` | sends the warning to a chat |

Each check has two halves. `check()` collects answers from the cluster. `interpret()` turns those answers into a result, and needs no cluster. That is why most tests run in seconds: they replay answers that were recorded from real clusters.

## Decisions, and why

**Dry runs instead of real attacks.** A dry run passes through the same policies as a real request, so the answer is just as true, and nothing is left behind.

**Read the message, not the error number.** When a pod is refused, Pod Security answers with HTTP code 403, Kyverno with 400, and Kubernetes' own policies with 422, which normally means "malformed request". Judging by the number would have called a working policy a broken test.

**An error is not a "no".** A busy API server sometimes answers "try again later". A program that takes this for "no" would report "this account cannot read Secrets", and nobody would know better. So a question without a real answer is an error in ClusterProof, never a "no". It asks again a few times, and if there is still no answer, the result is *inconclusive*. We tried this with a middleman that broke up to a tenth of all answers: in 112 runs, nothing false was claimed.

**Clean up, whatever happens.** Ctrl+C or a cancelled CI job does not break off the program in the middle. From then on every new question is refused, so all checks end the usual way, and the usual way includes removing the test pods.

**Ask Kubernetes instead of reading its rules.** Access could be worked out from roles and bindings, but some clusters use other systems as well. Asking "may this account do that?" gives the answer that really counts.

**Falco must hear it on the same node.** See [the checks](checks.md#does-falco-notice-an-attack-on-every-node).

**Time is measured on one clock.** The clocks of two machines can differ by more than Falco's whole reaction. So the start of an attack and the alert are both read from logs that the same machine stamps.

**Zero is only zero if counting works.** Falcosidekick renamed its counts in version 2.30. A tool that does not find the name it expects would see "0 alerts arrived" and call a healthy setup broken. The harmless extra request before the test rules that out.

**The canary pods get no privileges.** They run without root, without a service account token, and under the strictest Pod Security level. They act on their own when they start, so ClusterProof never needs the right to run commands inside pods.

**Text from the cluster is not trusted.** A policy's message can contain hidden terminal codes that erase lines on your screen. ClusterProof removes them before printing.
