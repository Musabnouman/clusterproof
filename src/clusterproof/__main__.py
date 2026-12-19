"""Lets `python -m clusterproof` work the same as the `clusterproof` command."""

from clusterproof.cli import app

app(prog_name="clusterproof")
