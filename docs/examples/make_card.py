"""Draw docs/images/report-card.svg from docs/examples/report.json. It shows five of the twelve
checks, because the whole card is too long for the top of the README.

Run it after changing how reports are printed: python docs/examples/make_card.py
"""

import io
from pathlib import Path

from rich.console import Console

from clusterproof.model import Report
from clusterproof.render import render

DOCS = Path(__file__).parents[1]
SHOWN = {
    "admission/privileged-pod",
    "detection/test-attacks",
    "detection/alert-delivery",
    "network/ingress-policy",
    "access/secret-read",
}

report = Report.model_validate_json((DOCS / "examples" / "report.json").read_bytes())
report.results = [result for result in report.results if result.check_id in SHOWN]
console = Console(record=True, width=96, file=io.StringIO(), force_terminal=True)
render(report, console)
console.save_svg(str(DOCS / "images" / "report-card.svg"), title="clusterproof check --canaries")
