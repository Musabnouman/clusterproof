"""ClusterProof: prove that Kubernetes security controls actually work."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("clusterproof")
except PackageNotFoundError:  # running from a source folder that was never installed
    __version__ = "0.0.0+unknown"
