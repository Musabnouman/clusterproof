# ClusterProof as a container image, for running it inside a cluster (deploy/schedule.yaml).
#
#   docker build -t clusterproof .
#   docker run --rm clusterproof --help

FROM docker.io/library/python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS build
COPY requirements.txt /
# Only ready-made packages, each checked against its hash. They go into a folder of their own, so pip
# itself stays behind in this stage.
RUN python -m pip install --no-cache-dir --require-hashes --only-binary=:all: \
      --target /clusterproof -r /requirements.txt
COPY src/clusterproof /clusterproof/clusterproof
RUN python -m compileall -q /clusterproof

FROM docker.io/library/python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e
# A running copy never installs anything, so the installer can go. The base image is often a few weeks
# behind with the fixes for its own system packages, so they are fetched here.
RUN python -m pip uninstall --yes --quiet --root-user-action=ignore pip && apk upgrade --no-cache
COPY --from=build /clusterproof /clusterproof
ENV PYTHONPATH=/clusterproof PYTHONDONTWRITEBYTECODE=1 COLUMNS=110
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["python", "-m", "clusterproof"]
