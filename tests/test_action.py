"""action.yml and its guide: they match each other and the program."""

import re
from pathlib import Path

import typer.main
import yaml

from clusterproof import __version__
from clusterproof.cli import app

ROOT = Path(__file__).parents[1]
TEXT = (ROOT / "action.yml").read_text(encoding="utf-8")
ACTION = yaml.safe_load(TEXT)
GUIDE = (ROOT / "docs" / "github-action.md").read_text(encoding="utf-8")
SCRIPTS = [step["run"] for step in ACTION["runs"]["steps"]]


def test_nothing_from_outside_is_pasted_into_a_script() -> None:
    # GitHub fills in ${{ ... }} before the shell reads the script, so a namespace called
    # "$(some command)" would run that command.
    assert not [script for script in SCRIPTS if "${{" in script]


def test_every_setting_reaches_the_script_and_is_documented() -> None:
    used = set(re.findall(r"\$\{\{ inputs\.(\w+) \}\}", TEXT))
    table = GUIDE.split("## Settings")[1].split("The action has one output")[0]
    first_column = "".join(line.split("|")[1] for line in table.splitlines() if "|" in line)
    documented = set(re.findall(r"`(\w+)`", first_column))
    assert used == documented == set(ACTION["inputs"])


def test_the_options_it_uses_exist() -> None:
    check = typer.main.get_command(app).commands["check"]
    exists = {name for option in check.params for name in option.opts}
    used = set(re.findall(r"\(?(--[a-z-]+)", SCRIPTS[1]))
    assert used
    assert used <= exists


def test_the_example_is_valid_and_names_this_version() -> None:
    example = yaml.safe_load(re.search(r"```yaml\n(.*?)```", GUIDE, re.S)[1])
    [job] = example["jobs"].values()
    ours = job["steps"][-1]
    assert ours["uses"] == f"Musabnouman/clusterproof@v{__version__.partition('.dev')[0]}"
    assert ours["with"].keys() <= ACTION["inputs"].keys()


def test_actions_are_pinned_to_the_same_commits_everywhere() -> None:
    pinned: dict[str, set[str]] = {}
    pages = [*(ROOT / ".github" / "workflows").glob("*.yml"), ROOT / "docs" / "github-action.md"]
    for page in pages:
        for name, ref in re.findall(r"uses: ([\w-]+/[\w-]+)@(\S+)", page.read_text("utf-8")):
            pinned.setdefault(name, set()).add(ref)
    del pinned["Musabnouman/clusterproof"]
    assert pinned
    for name, refs in pinned.items():
        assert len(refs) == 1, name
        assert re.fullmatch(r"[0-9a-f]{40}", refs.pop()), name
