# The ClusterProof lab

A throwaway Kubernetes cluster on one machine, with real security controls installed, so ClusterProof can be tested against known ground truth ([results](../research/01-lab-ground-truth/README.md)).

## What is in it

| Piece | Version | Notes |
|---|---|---|
| kind | 0.33.0 | runs each Kubernetes node as a Docker container |
| Kubernetes | 1.36.4 | `kindest/node` image pinned by digest in [lab/kind-config.yaml](../lab/kind-config.yaml) |
| Nodes | 3 | control plane, worker, and worker2 with label `pool=gpu` and taint `dedicated=gpu:NoSchedule` (a dedicated pool, as many companies run for GPUs) |
| Network plugin | kindnet (kind's default) | enforces NetworkPolicy (measured) |
| Pod Security Admission | built into Kubernetes | switched on per namespace with labels |
| Kyverno (optional) | 1.20.0, Helm chart 3.10.0 | policy engine; settings in [lab/kyverno-values.yaml](../lab/kyverno-values.yaml) |
| Falco | 0.45.2, Helm chart 9.2.2 | modern eBPF sensor; settings in [lab/falco-values.yaml](../lab/falco-values.yaml) |
| Falcosidekick (only for the lab tests) | 2.35.1, from Falco's chart | forwards alerts; a second one plays the receiver |

Memory: about 2.1 GB for the whole lab with Falco running. Downloads, once: about 1.3 GB for the node image and less than 0.1 GB for the rest.

Needs: Docker, kind 0.33.0, kubectl, Helm. On Windows: `winget install --id Kubernetes.kind --exact --version 0.33.0`, then open a new PowerShell window so `kind` is on the PATH.

## Build it (PowerShell, from the repo folder)

**1. Create the cluster.** It gets its own kubeconfig file, so your normal `kubectl` context does not change.

```powershell
$kcfg = "$HOME\.kube\clusterproof-lab.yaml"
kind create cluster --config lab/kind-config.yaml --kubeconfig $kcfg
kubectl --kubeconfig $kcfg get nodes
```

**2. Copy images into the nodes.** Optional on a fast network. Docker downloads each image once; then it is copied into every node, so the nodes need no internet access. (`kind load docker-image` fails with Docker Desktop's image store, and PowerShell 5.1 corrupts binary data piped between programs, hence the file copy.)

```powershell
$nodes  = "clusterproof-lab-control-plane", "clusterproof-lab-worker", "clusterproof-lab-worker2"
$images = "docker.io/falcosecurity/falco:0.45.2", "docker.io/falcosecurity/falcosidekick:2.35.1", "docker.io/library/alpine:3.22"
$tar = Join-Path $env:TEMP "cp-image.tar"
foreach ($img in $images) {
    docker pull $img
    docker save --platform linux/amd64 -o $tar $img
    foreach ($n in $nodes) {
        docker cp $tar "${n}:/cp-image.tar"
        docker exec $n ctr --namespace=k8s.io images import --digests --snapshotter=overlayfs /cp-image.tar | Out-Null
        docker exec $n rm /cp-image.tar
    }
}
Remove-Item $tar
foreach ($n in $nodes) { $n; docker exec $n crictl images | Select-String "falco|alpine" }
```

The last line must list all three images under every node. A command that exits without an error has not proved anything until you see the result.

**3. Install Falco.**

```powershell
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update falcosecurity
helm upgrade --install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace -f lab/falco-values.yaml --kubeconfig $kcfg --wait
kubectl --kubeconfig $kcfg -n falco get pods -o wide
```

Expect two Falco pods (control plane and worker) and none on worker2. That gap is deliberate: it is the chart's default behaviour, and one of the things ClusterProof must catch.

**4. Install Kyverno** (only for the Kyverno checks; about 0.5 GB of memory). Copy its images in with the block from step 2, using this list instead:

```powershell
$images = "ghcr.io/kyverno/kyverno:v1.20.0", "ghcr.io/kyverno/kyvernopre:v1.20.0", "ghcr.io/kyverno/reports-controller:v1.20.0", "ghcr.io/kyverno/kyverno-cli:v1.20.0"
```

Then:

```powershell
helm repo add kyverno https://kyverno.github.io/kyverno/
helm repo update kyverno
helm upgrade --install kyverno kyverno/kyverno --version 3.10.0 -n kyverno --create-namespace -f lab/kyverno-values.yaml --kubeconfig $kcfg --wait
kubectl --kubeconfig $kcfg -n kyverno get pods
```

Expect the admission controller and the reports controller, both Running.

**5. Run ClusterProof's lab tests** (optional, about 12 minutes; they reconfigure Falco and remove it at the end). They compare the checks with known answers, including a frozen Falco, a crashing one, and one whose alerts go nowhere. The Kyverno cases run only if step 4 was done.

```powershell
$env:CLUSTERPROOF_LAB = "1"
.\.venv\Scripts\python -m pytest tests/integration
```

Do nothing heavy on the machine meanwhile. When the lab's own Kubernetes stalls, tests fail for the wrong reason. GitHub runs the same tests for every pull request, so you can also leave it to that.

**Delete everything:**

```powershell
kind delete cluster --name clusterproof-lab --kubeconfig $kcfg
```

## Read this before trusting a lab result

1. **Every node shares one kernel.** Each Falco pod sees every container on the machine, including other nodes and containers outside the cluster. A node with no Falco can still look covered. See [research 01](../research/01-lab-ground-truth/README.md), findings D2 to D7.
2. **Your shell's proxy settings leak into the nodes.** kind copies `HTTP_PROXY` and `HTTPS_PROXY` into every node. A proxy on `127.0.0.1` then breaks image downloads inside the nodes, because there `127.0.0.1` is the node itself. Clear those variables before `kind create cluster`, or point them at `host.docker.internal`.
3. **falcoctl can hang at startup.** The chart's default downloads the newest Falco rules and checks their signatures online; on a slow network that step sat for minutes. The lab turns it off and uses the rules inside the Falco image, which also keeps results stable from week to week. A default installation re-downloads rules weekly, so its detection can change without anyone deploying anything.
4. **Git Bash rewrites Unix paths.** In Git Bash, an argument such as `/etc/shadow` passed to `docker` or `kubectl` is silently turned into `C:/Program Files/Git/etc/shadow`. Use PowerShell, Python, or set `MSYS_NO_PATHCONV=1`.
