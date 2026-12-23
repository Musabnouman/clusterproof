"""Small helpers shared by the ground-truth scripts. Standard library only."""

import os
import subprocess
from pathlib import Path

# The lab's own kubeconfig, so these scripts can never touch your normal cluster by accident.
KUBECONFIG = os.environ.get(
    "CLUSTERPROOF_KUBECONFIG", str(Path.home() / ".kube" / "clusterproof-lab.yaml")
)

NODES = {
    "control-plane": "clusterproof-lab-control-plane",
    "worker": "clusterproof-lab-worker",
    "gpu-worker": "clusterproof-lab-worker2",
}


def kubectl(*args, stdin=None):
    """Run kubectl against the lab cluster. Returns (exit code, stdout, stderr)."""
    result = subprocess.run(
        ["kubectl", "--kubeconfig", KUBECONFIG, *args],
        input=stdin,
        capture_output=True,
        text=True,
    )
    return result.returncode, result.stdout, result.stderr


def check(label, observed, expected):
    """Print one finding and whether it matches what we expected. Returns True on a match."""
    ok = observed == expected
    print(f"[{'MATCH' if ok else 'MISMATCH'}] {label}: observed={observed!r} expected={expected!r}")
    return ok
