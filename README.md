# Dependency Doctor

**Live dashboard:** [Open Dependency Doctor](https://dependencydoctor.onrender.com) — explore the demo or open your own report JSON locally.

Review changes to Python and npm dependencies before merging a pull request.

Compare two project folders and see which findings are new, how a nested package reached the lockfile, and what to review next. The interactive report is a single offline HTML file. No server, account, extension or API key is required.

![Review of a fictional Python and npm project](docs/report-preview.png)

## Try it in one command

Use Python 3.11 or later. The distribution ZIP includes a standalone Python zipapp and the source. From the extracted folder, run

~~~bash
python3 depdoctor.pyz demo --html review.html --json review.json --patch demo.patch
~~~

Open **review.html** in a browser. The sample has six findings, including a lockfile mismatch and an indirect advisory. Select **ripple-core** to trace the dependency path. Inspect **demo.patch** to see the proposed pin change. All demo packages and advisories are fictional.

Replace the sample path below with a directory you want to review. Use a new filename for each output.

~~~bash
python3 depdoctor.pyz scan ~/projects/my-app --html my-review.html
~~~

## Install from source

Use a virtual environment in a trusted checkout. A Python package index is needed for a fresh installation. The portable launcher already contains its runtime dependency.

~~~bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
depdoctor --version
depdoctor demo --html demo.html
~~~

The installed command is equivalent to the portable launcher. To rebuild the launcher, run the build script shown under Development.

## Review a change

Given two checkouts of a project, run

~~~bash
depdoctor scan ./proposed --base ./previous --new-only --fail-on medium \
  --html review.html --json review.json --markdown review.md
~~~

- **Findings** distinguishes new problems from pre-existing ones.
- **Packages** lists declarations and lock entries.
- **Changes** shows additions, removals and version moves.
- **No longer seen** lists findings missing from the new scan. A file rename or removed declaration can cause this too.

The scanner runs offline by default. It reads project files as data, without importing your code, installing your dependencies, running package scripts or editing manifests.

## Check published advisories

If the project allows sharing dependency coordinates, run

~~~bash
depdoctor scan ./proposed --osv --html advisory-review.html --patch proposed.patch
~~~

The online check sends ecosystems, names and exact versions to [OSV](https://google.github.io/osv.dev/post-v1-querybatch/). Comparison mode includes both revisions. Patch generation also queries candidate versions. Keep the default offline mode for confidential package names.

OSV records with explicit shared aliases are grouped per coordinate. Eligible Python pins can produce a unified diff. Check the diff from the target repository with the following command.

~~~bash
git apply --check /path/to/proposed.patch
~~~

Review every proposed version and test it in an isolated environment. Regenerate related lockfiles before merging. The OSV recheck cannot confirm registry availability, successful installation or application compatibility.

## CI policy

| Exit code | Meaning |
| --- | --- |
| 0 | No finding met the threshold, or the demo completed |
| 1 | At least one finding met the threshold |
| 2 | The review was incomplete due to an input, lookup, output or command-line error |

The default threshold is high. Select **--fail-on medium**, **--fail-on low** or **--fail-on none** to adjust it. **--new-only** needs a base directory and changes gating without hiding earlier findings. **--quiet** suppresses normal console output. Supply unused filenames in existing directories.

The [GitHub Actions guide](docs/github-actions.md) includes a read-only PR review and an opt-in draft PR workflow. This repository's active workflow tests Dependency Doctor itself.

## Supported inputs

| Input | Coverage |
| --- | --- |
| requirements*.txt | Python requirements, pin conflicts, version ranges, continuations and hash-bearing lines |
| pyproject.toml | Standard project dependencies, optional extras and list entries in dependency groups |
| uv.lock and poetry.lock | Registry versions and same-directory comparisons with pyproject declarations |
| package.json | Production, development and optional dependencies, exact versions and floating declarations |
| package-lock.json v2 and v3 | Locked versions, direct mismatches, missing entries and reachable regular or optional dependency chains |

Read the [rules and coverage limits](docs/rules.md) before setting a merge gate. The scan cannot prove a project is secure or that a major upgrade breaks your application.

## Development

~~~bash
python -m pip install -e .
python -m unittest discover -s tests -v
python tools/build_portable.py
python -I -S depdoctor.pyz demo
~~~

The unit tests run offline. See [CONTRIBUTING.md](CONTRIBUTING.md) for examples and [SECURITY.md](SECURITY.md) for responsible reporting.

## License

Source is under the [MIT License](LICENSE). See [third-party notices](docs/third-party.md) for the bundled launcher.
