# Contributing

Reproduce an issue with the smallest synthetic manifest that shows the problem. Include expected and observed results, CLI version and Python version. Remove credentials, internal names, private URLs and machine paths.

For parser changes, test both valid and unsupported inputs. Inject an offline transport for advisory tests. For report changes, exercise desktop and mobile layouts, keyboard navigation, filters and JSON export. Keep scans read-only and online lookups opt-in.

~~~bash
python -m unittest discover -s tests -v
ruff check depdoctor tests tools
ruff format --check depdoctor tests tools
~~~

Ruff is an optional development tool. Describe what changed, the limitations and which tests you ran. Document any changes to exit codes and exported fields.
