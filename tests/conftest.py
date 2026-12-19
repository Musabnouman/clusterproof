"""Shared test fixtures."""

from pathlib import Path

import pytest

from clusterproof.model import Report

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def sample_path() -> Path:
    """An illustrative report (made up, not a real run) with every kind of verdict."""
    return FIXTURES / "sample-report.json"


@pytest.fixture
def sample_report(sample_path: Path) -> Report:
    return Report.model_validate_json(sample_path.read_text(encoding="utf-8"))
