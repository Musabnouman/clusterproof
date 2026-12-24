#!/usr/bin/env bash
# Create a cluster that is not our lab, to find out what ClusterProof takes for granted.
#
#   bash lab/other-cluster.sh k3s
#
# Each kind differs from the lab in the parts that matter to our checks: who enforces network
# policies, how services work, and which program runs the containers.
set -euo pipefail

get_k3d() {
  curl -fsSL --retry 5 --retry-all-errors -o k3d \
    https://github.com/k3d-io/k3d/releases/download/v5.9.0/k3d-linux-amd64
  echo "06d8f25bc3a971c4eb29e0ff08429b180402db0f4dec838c9eac427e296800a0  k3d" | sha256sum --check --quiet
  chmod +x k3d
}

case "$1" in
  k3s) # flannel, with k3s' own enforcement of network policies
    get_k3d
    ./k3d cluster create other --image docker.io/rancher/k3s:v1.36.8-k3s1 --agents 2 --wait
    ;;
  k3s-without-policies) # the same, but nothing enforces network policies: they are only stored
    # k3s cannot load this kernel module from inside a container, and the part that we switch off is
    # the one that usually brings it along. Without it, pods cannot reach a service whose pod runs on
    # their own node. ClusterProof noticed: Falco could not send its alerts.
    sudo modprobe br_netfilter
    get_k3d
    ./k3d cluster create other --image docker.io/rancher/k3s:v1.36.8-k3s1 --agents 2 --wait \
      --k3s-arg "--disable-network-policy@server:*"
    ;;
  minikube-crio-calico) # containers run by CRI-O instead of containerd, policies enforced by Calico
    minikube start --nodes 3 --driver docker --container-runtime cri-o --cni calico --wait all
    ;;
  kind-cilium) # no kube-proxy: Cilium does services and network policies in the kernel
    kind create cluster --name other --config - <<'KIND'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: true, kubeProxyMode: none}
nodes: [{role: control-plane}, {role: worker}, {role: worker}]
KIND
    helm install cilium cilium --repo https://helm.cilium.io --version 1.20.6 --namespace kube-system \
      --set kubeProxyReplacement=true --set ipam.mode=kubernetes --set operator.replicas=1 \
      --set k8sServiceHost=other-control-plane --set k8sServicePort=6443 --wait --timeout 6m
    ;;
  *)
    echo "unknown kind of cluster: $1" >&2
    exit 2
    ;;
esac
kubectl wait nodes --all --for=condition=Ready --timeout=180s
kubectl get nodes -o wide
