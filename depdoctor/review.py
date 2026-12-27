"""Compare manifests without running git or trusting a project's configuration."""

from collections import defaultdict
from dataclasses import asdict, replace
from datetime import UTC, datetime

from .advisories import LookupFailure, annotate, lookup
from .versions import upgrade_kind

PRIORITY = {"high": 3, "medium": 2, "low": 1, "none": 4}


def key(issue):
    return tuple(
        issue.get(k, "") for k in ("rule", "source", "ecosystem", "name", "slot", "advisory")
    )


def changes(before, current):
    entries = defaultdict(lambda: [set(), set()])
    for index, inv in enumerate([before, current]):
        for pkg in inv.packages:
            entries[pkg.identity][index].add(pkg.version or pkg.spec or "unresolved")
    for identity, (left, right) in sorted(entries.items()):
        if left == right:
            continue
        old = ", ".join(sorted(left))
        new = ", ".join(sorted(right))
        kind = (
            "added"
            if not left
            else ("removed" if not right else upgrade_kind(identity[1], old, new))
        )
        yield {
            "source": identity[0],
            "ecosystem": identity[1],
            "name": identity[2],
            "slot": identity[3],
            "old": old,
            "new": new,
            "kind": kind,
        }


def review(current, base=None, *, online=False, fixture=None, client=lookup):
    current = replace(current, findings=[f.copy() for f in current.findings])
    if base is not None:
        base = replace(base, findings=[f.copy() for f in base.findings])
    compared = base is not None
    inventories = [base, current] if compared else [current]
    exact = {p.coordinate for p in current.packages if p.version}
    mode, checked = "offline", 0
    notes = list(current.notes)
    errors = list(current.errors)
    if compared:
        errors += ["Base · " + e for e in base.errors]
        notes += ["Base · " + e for e in base.notes]
    if online or fixture is not None:
        mode = "demo" if fixture is not None else "online"
        coordinates = {p.coordinate for inv in inventories for p in inv.packages if p.version}
        try:
            records = fixture if fixture is not None else client(coordinates)
            if fixture is None and set(records) != coordinates:
                raise LookupFailure("Some requested versions were not checked.")
            for inv in inventories:
                annotate(inv, records, fixture is not None)
            checked = len(exact)
        except (LookupFailure, TypeError, AttributeError, KeyError, ValueError) as exc:
            errors.append(
                str(exc) if isinstance(exc, LookupFailure) else "Unexpected advisory response."
            )
            mode = "incomplete"
    diff = list(changes(base, current)) if compared else []
    package_map = {p.identity: p for p in current.packages}
    for change in diff:
        if change["kind"] not in {"major", "downgrade"}:
            continue
        p = package_map[tuple(change[k] for k in ("source", "ecosystem", "name", "slot"))]
        major = change["kind"] == "major"
        current.issue(
            p,
            "MAJOR" if major else "DOWNGRADE",
            "medium",
            "Major version changed" if major else "Version downgraded",
            f"{change['old']} → {change['new']}. "
            + (
                "A major upgrade may change public APIs."
                if major
                else "Check that the downgrade is intentional."
            ),
            "Read the release notes and run the tests that exercise this dependency.",
        )
    old_keys = {key(f) for f in base.findings} if compared else set()
    for f in current.findings:
        f["state"] = ("existing" if key(f) in old_keys else "new") if compared else "current"
    findings = sorted(
        current.findings,
        key=lambda f: (
            -PRIORITY[f["level"]],
            f["state"] == "existing",
            f["name"],
            f["source"],
            f["rule"],
        ),
    )
    now = {key(f) for f in findings}
    gone = [f for f in base.findings if key(f) not in now] if compared else []
    return {
        "schema": 1,
        "project": current.root.name or "Project",
        "base": base.root.name if compared else "",
        "compared": compared,
        "generated": datetime.now(UTC).isoformat(timespec="seconds"),
        "mode": mode,
        "files": sorted(current.files),
        "checked": checked,
        "exact": len(exact),
        "packages": [
            asdict(p) for p in sorted(current.packages, key=lambda p: (p.name, p.source, p.version))
        ],
        "findings": findings,
        "changes": diff,
        "absent": gone,
        "errors": errors,
        "notes": sorted(set(notes)),
    }


def exit_code(report, fail_on="high", new_only=False):
    if report["errors"]:
        return 2
    return int(
        any(
            PRIORITY[f["level"]] >= PRIORITY[fail_on] and (not new_only or f["state"] == "new")
            for f in report["findings"]
        )
    )
