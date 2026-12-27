"""Generate narrow, review-only Python pin diffs. Never modify a manifest."""

import difflib
import re
from collections import defaultdict

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .advisories import LookupFailure, lookup
from .inventory import read_text


def propose(inv, report, client=lookup):
    if report["errors"] or report["mode"] not in {"online", "demo"}:
        raise ValueError("Patch generation requires a complete online or demo review.")
    groups = defaultdict(list)
    for f in report["findings"]:
        if f["rule"] == "ADVISORY" and f["ecosystem"] == "PyPI" and f["line"]:
            groups[(f["source"], f["name"], f["line"])].append(f)
    plans = []
    snapshots = {}
    for (source, name, line), issues in groups.items():
        matches = [p for p in inv.packages if p.name == name and p.source == source]
        reason = f"{source}:{line} · {name} requires a manual update."
        if len(matches) != 1 or not re.fullmatch(r"[\w./-]+", source):
            report["notes"].append(reason)
            continue
        pkg = matches[0]
        current = Version(pkg.version)
        path = inv.root / source
        text = read_text(path)
        lines = text.splitlines(keepends=True)
        if line > len(lines):
            raise LookupFailure("A requirements file changed. Rerun the review.")
        snapshots[source] = lines
        simple = re.fullmatch(r"([A-Za-z0-9._-]+==)([0-9]+\.[0-9]+\.[0-9]+)(\n?)", lines[line - 1])
        if (
            not simple
            or simple[2] != pkg.version
            or canonicalize_name(simple[1][:-2]) != name
            or any(
                row.strip() and not re.fullmatch(r"[A-Za-z0-9._-]+[<>=!~0-9.,*]+", row.strip())
                for row in lines
            )
            or "--hash" in text
            or "\r" in path.read_bytes().decode()
            or path.read_bytes().startswith(b"\xef\xbb\xbf")
            or not text.endswith("\n")
        ):
            report["notes"].append(reason)
            continue
        options = []
        for issue in issues:
            per_issue = []
            for v in issue.get("fixes", []):
                if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", v):
                    continue
                try:
                    version = Version(v)
                except InvalidVersion:
                    continue
                if version.major == current.major and version > current:
                    per_issue.append(version)
            if not per_issue:
                options = []
                break
            options.append(min(per_issue))
        if not options:
            report["notes"].append(reason)
            continue
        plans.append((pkg, simple[1], str(max(options))))
    coords = {("PyPI", p.name, v) for p, _, v in plans}
    verified = client(coords) if coords else {}
    if set(verified) != coords:
        raise LookupFailure("Could not recheck every proposed version.")
    changes = defaultdict(list)
    for pkg, prefix, version in plans:
        if verified[pkg.ecosystem, pkg.name, version]:
            report["notes"].append(f"{pkg.name} · candidate has advisories. Update manually.")
            continue
        changes[pkg.source].append((pkg.line, prefix + version + "\n"))
    patch = []
    for source, edits in sorted(changes.items()):
        before = read_text(inv.root / source).splitlines(keepends=True)
        if snapshots[source] != before:
            raise LookupFailure("A requirements file changed. Rerun the review.")
        after = before.copy()
        for line, value in edits:
            after[line - 1] = value
        patch.extend(difflib.unified_diff(before, after, "a/" + source, "b/" + source))
    return "".join(patch)
