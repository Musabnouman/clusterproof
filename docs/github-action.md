# Test your policies before they are merged

You change a policy, or update Kyverno. Will the cluster still refuse what it should? This GitHub Action answers that in the pull request: your workflow starts a small throwaway cluster on GitHub's machine, installs your policies there, and ClusterProof tries to get past them. No access to your real cluster is needed.

## Example

Save this as `.github/workflows/cluster-security.yml`, and replace the middle step with whatever installs your policies:

```yaml
name: cluster-security
on: pull_request
permissions:
  contents: read
jobs:
  protections-work:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - name: Start a throwaway cluster
        run: kind create cluster --wait 2m
      - name: Install the namespaces and policies, as in the real cluster
        run: kubectl apply -f policies/
      - uses: Musabnouman/clusterproof@v0.2.0
        with:
          namespaces: shop payments
```

If a protection does not work, the step fails and the pull request shows it. The report card is in the log and on the summary page of the run.

For the strictest setup, replace `v0.2.0` by the commit it stands for, as in the `checkout` line. A tag can be moved to other code later; a commit cannot.

## Settings

| Name | Meaning |
|---|---|
| `namespaces` | Namespaces to test, separated by spaces. Without it: every namespace except those starting with `kube-`. |
| `canaries` | `"true"` also tests Falco, its alerts, and network policies, by running a few small pods. |
| `baseline` | An earlier report, for example a file in your repository. Then only what got worse fails the step. See [Accept what is normal](usage.md#accept-what-is-normal). |
| `fail` | `"false"` only reports, and never fails because of a result. |
| `kubeconfig`, `context` | Which cluster to test. Without them: the one that `kubectl` uses in this job. |
| `options` | More [options of `check`](usage.md#options-of-check), separated by spaces, for example `--label team=web`. |

The action has one output, `report`: the path of the [JSON report](usage.md#the-json-report). To use it in a later step, give this step an `id`, for example `id: clusterproof`, and write `${{ steps.clusterproof.outputs.report }}`.

## Good to know

- **A check without an answer does not fail the step,** but shows up as a warning on the run's page. Look at it: the protection was not tested.
- **You can cancel the run.** ClusterProof then removes its test pods first, which takes a few seconds.
- **It needs Python 3.12 or newer.** GitHub's `ubuntu-latest` has it. On other machines, add `actions/setup-python` first.
- **It runs on Linux and macOS machines.** kind needs Docker, so in practice that means Linux.
- **Network policies are only as real as the network plugin.** kind's own plugin enforces them. If your real cluster uses another one, install that one in the throwaway cluster too, or the result says nothing about yours.
- **The throwaway cluster is not your cluster.** This shows that your policies work, not that they are installed everywhere. For that, [run ClusterProof on a schedule](schedule.md) in the real one.
- **The report lists weak spots.** In a public repository, do not upload it as a build artifact.
