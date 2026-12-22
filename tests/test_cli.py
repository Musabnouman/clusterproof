"""The command line, run the way a person would run it."""

import io
import json

from rich.console import Console
from typer.testing import CliRunner

from clusterproof import __version__
from clusterproof.cli import app
from clusterproof.model import Report
from clusterproof.render import render

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"clusterproof {__version__}"


def test_schema_describes_the_report_format() -> None:
    result = runner.invoke(app, ["schema"])
    assert result.exit_code == 0
    schema = json.loads(result.output)
    assert schema["title"] == "Report"
    assert {"schema_version", "target", "results"} <= set(schema["properties"])


def test_show_prints_a_report_card(sample_path) -> None:
    result = runner.invoke(app, ["show", str(sample_path)])
    assert result.exit_code == 0, result.output
    expected_text = ("ADMISSION", "RUNTIME-DETECTION", "FAILED", "INCONCLUSIVE", "2 of 5 proven")
    for expected in (*expected_text, "control test passed", "control test failed"):
        assert expected in result.output


def test_show_refuses_a_file_that_is_not_a_report(tmp_path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema_version": "1"}', encoding="utf-8")
    result = runner.invoke(app, ["show", str(bad)])
    assert result.exit_code == 2
    assert "is not a valid ClusterProof report" in result.output


def test_text_from_the_cluster_is_printed_literally(sample_report: Report) -> None:
    sample_report.results[0].reason = "message with [red]brackets[/red] and spec.containers[0]"
    out = io.StringIO()
    render(sample_report, Console(file=out, width=120, color_system=None))
    text = out.getvalue()
    assert "[red]brackets[/red]" in text
    assert "spec.containers[0]" in text
    assert text.index("ADMISSION") < text.index("RUNTIME-DETECTION") < text.index("NETWORK")
