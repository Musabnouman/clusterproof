"""The documentation must keep matching the program."""

import re
from pathlib import Path

import pytest
from typer.main import get_command

from clusterproof import __version__
from clusterproof.checks import access, admission, delivery, detection, network
from clusterproof.cli import app
from clusterproof.model import Report, Verdict

ROOT = Path(__file__).parents[1]
PAGES = [
    *(ROOT / name for name in ("README.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md")),
    # HANDOFF.md holds the author's own notes and is not part of the repository.
    *sorted(page for page in (ROOT / "docs").glob("*.md") if page.name != "HANDOFF.md"),
    *sorted((ROOT / "research").glob("*/README.md")),
]


def read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def anchors(page: Path) -> set[str]:
    """The link targets GitHub makes from a page's headings."""
    headings = re.findall(r"^#+ (.+)$", page.read_text(encoding="utf-8"), re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in headings}


@pytest.mark.parametrize("page", PAGES, ids=lambda page: page.relative_to(ROOT).as_posix())
def test_links_between_pages_work(page: Path) -> None:
    text = re.sub(r"```.*?```", "", page.read_text(encoding="utf-8"), flags=re.S)
    for link in re.findall(r"\]\((?!https?:)([^)\s]+)\)", text):
        path, _, anchor = link.partition("#")
        target = (page.parent / path).resolve() if path else page
        assert target.exists(), link
        if anchor:
            assert anchor in anchors(target), link


def test_the_docs_name_the_newest_release() -> None:
    newest = re.search(r"^## (\d+\.\d+\.\d+) \(\d{4}-\d\d-\d\d\)$", read("CHANGELOG.md"), re.M)[1]
    for page in (*PAGES, *(ROOT / "deploy").glob("*.yaml")):
        text = page.read_text(encoding="utf-8")
        named = re.findall(r"clusterproof(?:@v|:)(\d+\.\d+\.\d+)", text)
        assert {*named} <= {newest}, page.name
    assert f"clusterproof@v{newest}" in read("README.md")
    assert f"clusterproof@v{newest}" in read("docs/github-action.md")
    assert read("deploy/schedule.yaml").count(f"clusterproof:{newest}") == 2
    # The code is that release, or already on the way to a later one. Then its version says so.
    numbers, _, unreleased = __version__.partition(".dev")
    as_numbers = [tuple(map(int, version.split("."))) for version in (numbers, newest)]
    assert as_numbers[0] > as_numbers[1] if unreleased else numbers == newest


def test_what_people_run_is_what_the_tests_ran_with() -> None:
    def versions(name: str) -> dict[str, str]:
        return dict(re.findall(r"^([a-z0-9._-]+)==(\S+)", read(name), re.M))

    run, tested = versions("requirements.txt"), versions("requirements-dev.txt")
    assert {"kubernetes", "pydantic", "rich", "typer", "urllib3"} <= run.keys()
    assert run.items() <= tested.items()


def test_every_option_is_documented_and_every_documented_option_exists() -> None:
    check = get_command(app).commands["check"]
    exists = {name for option in check.params for name in option.opts if name.startswith("--")}
    table = read("docs/usage.md").split("## Options of `check`")[1].split("##")[0]
    documented = set(re.findall(r"--[a-z][a-z-]+", table))
    assert documented == exists


def test_the_design_page_names_every_file_of_the_program() -> None:
    page = read("docs/how-it-works.md")
    files = {path.name for path in (ROOT / "src" / "clusterproof").rglob("*.py")}
    assert {name for name in files if name not in page} <= {"__init__.py", "__main__.py"}


def test_every_check_has_a_section() -> None:
    page = read("docs/checks.md")
    ids = [detection.CHECK_ID, delivery.CHECK_ID]
    ids += [danger.check_id for danger in admission.DANGERS]
    ids += [name for name, _ in (access.SECRETS, access.POWER, access.STRANGERS)]
    ids += [name for name, _ in network.CHECKS.values()]
    for check_id in ids:
        assert f"`{check_id}`" in page, check_id


def test_the_messages_in_the_help_table_are_the_real_ones() -> None:
    sources = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "src").rglob("*.py"))
    code = re.sub(r'"\s+f?"', "", sources)  # join strings that are split over several lines
    table = read("docs/usage.md").split("## When something goes wrong")[1]
    messages = re.findall(r"^\| `([^`]+)` \|", table, re.M)
    assert len(messages) >= 8
    for message in messages:
        for part in re.split(r"'?…'?|: ErrImagePull", message):
            assert part in code, message


def test_the_example_report_shows_what_the_readme_says() -> None:
    report = Report.model_validate_json(read("docs/examples/report.json"))
    failed = {result.scope for result in report.results if result.verdict is Verdict.FAILED}
    assert failed == {"namespace/payments", "namespace/shop", "node/gpu-1"}
    assert all(result.fix for result in report.results if result.verdict is Verdict.FAILED)
