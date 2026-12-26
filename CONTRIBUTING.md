# Contributing

Bug reports, questions and ideas are welcome as GitHub issues. For security problems, please follow [SECURITY.md](SECURITY.md) instead.

## Set up

You need Python 3.12 or newer and [uv](https://docs.astral.sh/uv/). In a clone of this repository:

```shell
uv venv --python 3.12
uv pip install --require-hashes -r requirements-dev.txt
uv pip install --no-deps --no-build-isolation -e .
```

Then run the style check and the tests. Windows PowerShell:

```powershell
.\.venv\Scripts\ruff check .
.\.venv\Scripts\ruff format --check .
.\.venv\Scripts\python -m pytest
```

Linux and macOS:

```shell
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/python -m pytest
```

These tests need no cluster and take about a minute. The same commands run on GitHub for every pull request.

## Test against a real cluster

Some tests need the [lab](docs/lab.md). They freeze, break and remove Falco on purpose, so they only ever talk to the lab cluster, and only when you ask for it:

```powershell
$env:CLUSTERPROOF_LAB = "1"
.\.venv\Scripts\python -m pytest tests/integration
```

You do not have to: GitHub runs them for every pull request, each part on a fresh cluster ([lab.yml](.github/workflows/lab.yml)).

## Add a check

1. **Find the question.** One sentence a person would ask, such as "can ordinary pods read Secrets?".
2. **Try it by hand in the lab first**, both with the protection working and with it broken. Write down the cluster's exact answers.
3. **Choose the control test.** What shows that your test itself works? Without a good answer, the check is not ready.
4. **Write `src/clusterproof/checks/<name>.py`** with a `check()` that asks the cluster and an `interpret()` that turns the answers into a result. Requests to Kubernetes belong in `cluster.py`.
5. **Every *failed* result needs a fix**, and every printed fix must have been run. Commands must work in both Bash and PowerShell.
6. **Add tests**: `interpret()` with recorded answers, and a lab test with a known outcome. Break your rule on purpose once, to see the test fail.
7. **Describe it** in [docs/checks.md](docs/checks.md). If it asks a cluster for anything new, add that to [docs/threat-model.md](docs/threat-model.md).

## Publish a release

For maintainers:

1. Set the version in `src/clusterproof/__init__.py`, and say what is new in [CHANGELOG.md](CHANGELOG.md). Name the new version in the documentation and in `deploy/schedule.yaml` too; a test finds the places you forgot.
2. Try it on other clusters and versions of Kubernetes: `gh workflow run other-clusters.yml --ref YOUR_BRANCH`. This takes about ten minutes.
3. Open a pull request, and wait until CI and the lab tests have passed. If one test fails, find out why before you start it again: the last hour before 0.2.0 found a real bug that way.
4. Merge and tag in one step, so that the documentation never names a version that nobody can install yet: `git tag v1.2.3 YOUR_BRANCH`, then `git push --atomic origin YOUR_BRANCH:main v1.2.3`. [release.yml](.github/workflows/release.yml) builds, tries and signs everything, publishes the image, and prepares the release page as a draft.
5. Open the draft on GitHub and read it once more. Tick *Publish this Action to the GitHub Marketplace*, and press *Publish release*. GitHub offers the Marketplace only on that page.
6. Set the next version with `.dev0` at the end, such as `1.3.0.dev0`. So a bug report from the newest code is not mistaken for one about the release.

## Good to know

- Recorded answers must not contain real names, addresses or tokens.
- To change a dependency, edit `pyproject.toml`, then make both locked lists again, in this order. The first has everything the tests need. The second, for the GitHub Action and the container image, takes its versions from the first. A test compares them.

  ```shell
  uv pip compile pyproject.toml --universal --generate-hashes --python-version 3.12 --extra dev -o requirements-dev.txt
  uv pip compile pyproject.toml --universal --generate-hashes --python-version 3.12 --constraint requirements-dev.txt -o requirements.txt
  ```

- If you change how reports are printed, redraw the picture in the README: `python docs/examples/make_card.py`.
