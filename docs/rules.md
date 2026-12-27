# Rules and coverage

| Rule | Priority | Meaning |
| --- | --- | --- |
| PY_CONFLICT | High | Python constraints in one group cannot be satisfied together or no observed lock candidate matches |
| NPM_DRIFT | High | A resolved direct version violates a supported range |
| NPM_MISSING | High | A direct declaration has no top-level entry in a v2 or v3 lock |
| MAJOR | Medium | A major version or Python epoch increased |
| DOWNGRADE | Medium | An observed version decreased |
| PY_FLOAT or NPM_FLOAT | Low | A dependency lacks an exact deployment pin or lock entry |
| ADVISORY | Variable | OSV returned an advisory for an exact coordinate |

Recognized database severities are mapped to review priority. Critical or high becomes high, moderate or medium becomes medium and low stays low. Unrated records receive high review priority to draw attention to missing data. No CVSS score is inferred.

## Matching and limitations

- Entries are grouped by relative file, ecosystem, package and slot. A slot identifies a Python group and marker expression or an npm lock path. The same package can appear in several files. The checked count refers to unique exact coordinates in the current tree.
- Comparisons also use the rule and advisory ID. File moves and changes in alias selection can affect grouping. An advisory that persists on a different version in the same slot is reported as existing.
- Each requirements file is evaluated independently using packaging. Marker expressions are grouped separately and all branches can appear. The tool does not solve entire environments, inspect installed packages or evaluate extras in combination. Includes are skipped. Matching files can still be discovered independently.
- uv and Poetry versions are inventoried across platforms. Multiple lock candidates in one directory are treated as alternatives. Non-registry sources are skipped when recognized. There is no Python transitive path resolution. Library ranges in pyproject.toml alone do not trigger floating-pin warnings.
- npm supports stable three-part versions, exact, caret, tilde, comparator sets, logical OR and a bare wildcard. Unsupported forms yield notes where a range cannot be checked. Prereleases can be inventoried without range evaluation. Paths follow regular and optional edges, prefer nearer nested installations and show one shortest route. Links, workspaces, aliases and peer resolution are only partially covered. Unsupported lockfile versions cause an incomplete scan.
- Private packages can share public names and versions. OSV results may be irrelevant, and missing matches do not prove safety. The scanner does not assess runtime reachability.
- Common build folders, virtual environments, node_modules, symlinked directories and VCS metadata are skipped. Matching symlinked files, malformed manifests or files over 16 MiB cause an error. See notes for further skipped declarations. Other file formats are outside scope.
- OSV batch or detail failure returns exit 2. Queries use batches of up to 100 coordinates and up to 20 pages. The client fetches up to four details concurrently with a 12-second socket timeout.
- A fixed boundary is an upstream record's version marker. Branches may have different fixes. These are hints for review.

## Patch scope

Only simple Python pins of the form name==X.Y.Z are considered. Complex files, comments, markers, hashes, duplicate declarations, non-LF endings and missing final newlines can prevent generation. The proposed update uses the highest of the first eligible same-major numeric fixes for each advisory and rechecks that version against OSV. A remaining match suppresses the proposal. No eligible candidate means no patch file. npm, lockfiles and Python ranges require manual updates.

## Report schema

Schema 1 includes the project and base names, UTC generation time, mode, file paths, exact and checked counters, package entries, findings, changes, absent findings, errors and notes. A finding includes package context, rule, priority, state, explanation and suggested action. Advisory entries can include aliases, fixed boundaries and an external OSV link.

Reports can contain internal names, file paths and version details. Review their contents before sharing. HTML reports run locally, with an external page opened only when you choose an advisory link.
