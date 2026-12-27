# Local verification for 0.1.0

The offline suite passed on Python 3.12 and 3.13. The portable launcher ran with site packages disabled. A wheel was built, installed into a fresh virtual environment and used to generate the demo report.

Browser checks exercised filtering, search, the nested path, tab changes and JSON download. The sample report fit eleven viewport widths between 320 and 1440 pixels without page-level horizontal overflow.

Online smoke checks used public sample package coordinates. One Python example returned linked advisories and produced a patch that passed git apply --check. The candidate was not installed or tested in a real application. An npm lockfile scan also completed. OSV results can change over time.

Workflow YAML and embedded shell commands were parsed locally. The GitHub-hosted workflows and draft PR creation have not been run. The CI matrix includes additional Python versions beyond the two local test runs.

Reproduce the offline checks from a trusted source directory after installing the dependencies listed in pyproject.toml.

~~~bash
python -m unittest discover -s tests -v
python tools/build_portable.py
python -I -S depdoctor.pyz demo --html check.html --json check.json
~~~
