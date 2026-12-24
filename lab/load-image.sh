#!/usr/bin/env bash
# Put images into every node of the lab, so that no test depends on a download at the wrong moment.
#
#   bash lab/load-image.sh docker.io/library/alpine:3.22
#
# "kind load docker-image" fails for images made for several kinds of processors, because Docker
# only downloads the part for this machine.
set -euo pipefail
for image in "$@"; do
  for try in 1 2 3 4 5; do
    docker pull --quiet "$image" && break
    [ "$try" -lt 5 ] && sleep 15
  done
  for node in $(kind get nodes --name clusterproof-lab); do
    docker save "$image" | docker exec -i "$node" \
      ctr --namespace k8s.io images import --platform "linux/$(docker version -f '{{.Server.Arch}}')" - >/dev/null &
  done
  wait
done
for node in $(kind get nodes --name clusterproof-lab); do
  for image in "$@"; do
    docker exec "$node" crictl inspecti -q "$image" >/dev/null || { echo "$image is missing on $node"; exit 1; }
  done
done
