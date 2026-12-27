"""Opt-in OSV client. Only exact coordinates are sent, never a path or source line."""

import json
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from urllib import error, request

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .versions import TRIPLE

API = "https://api.osv.dev/v1/"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}")


class LookupFailure(Exception):
    """At least one part of the requested lookup was incomplete."""


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise LookupFailure("Unexpected redirect from OSV.")


def fetch(endpoint, payload=None):
    body = json.dumps(payload).encode() if payload is not None else None
    req = request.Request(
        API + endpoint,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "depdoctor/0.1"},
    )
    try:
        with request.build_opener(NoRedirect).open(req, timeout=12) as response:
            raw = response.read(4_000_001)
            if len(raw) > 4_000_000:
                raise LookupFailure("OSV response exceeded the size limit.")
            return json.loads(raw)
    except (OSError, HTTPException, error.URLError, ValueError, RecursionError) as exc:
        raise LookupFailure("OSV request failed. Check connectivity and retry.") from exc


def lookup(keys, transport=fetch):
    """Return a complete mapping or raise. Preserve positional batch order across pages."""
    ids = defaultdict(set)
    keys = sorted(set(keys))
    for i in range(0, len(keys), 100):
        pending = [(key, "") for key in keys[i : i + 100]]
        for _ in range(20):
            queries = []
            for (eco, name, version), token in pending:
                q = {"package": {"name": name, "ecosystem": eco}, "version": version}
                if token:
                    q["page_token"] = token
                queries.append(q)
            data = transport("querybatch", {"queries": queries})
            rows = data.get("results") if isinstance(data, dict) else None
            if not isinstance(rows, list) or len(rows) != len(pending):
                raise LookupFailure("Incomplete OSV batch response.")
            more = []
            for (key, _), row in zip(pending, rows, strict=False):
                if not isinstance(row, dict) or not isinstance(row.get("vulns", []), list):
                    raise LookupFailure("Invalid OSV result.")
                for item in row.get("vulns", []):
                    ident = item.get("id") if isinstance(item, dict) else None
                    if not isinstance(ident, str) or not ID.fullmatch(ident):
                        raise LookupFailure("Invalid OSV advisory identifier.")
                    ids[key].add(ident)
                if token := row.get("next_page_token"):
                    if not isinstance(token, str):
                        raise LookupFailure("Invalid OSV page token.")
                    more.append((key, token))
            pending = more
            if not pending:
                break
        if pending:
            raise LookupFailure("OSV pagination limit reached.")

    def detail(ident):
        record = transport("vulns/" + ident)
        if not isinstance(record, dict) or record.get("id") != ident:
            raise LookupFailure("Incomplete OSV advisory record.")
        return ident, record

    with ThreadPoolExecutor(max_workers=4) as pool:
        records = dict(pool.map(detail, sorted(set().union(*ids.values()))))
    return {
        key: merge_aliases(
            [records[i] for i in sorted(ids[key]) if not records[i].get("withdrawn")]
        )
        for key in keys
    }


def merge_aliases(records):
    """Coalesce records linked by an explicit alias. Keep affected ranges from each source."""
    groups = []
    for record in records:
        aliases = {record["id"], *record.get("aliases", [])}
        members = [record]
        for other, rows in groups.copy():
            if aliases & other:
                groups.remove((other, rows))
                aliases |= other
                members.extend(rows)
        groups.append((aliases, members))
    combined = []
    rank = {"critical": 4, "high": 3, "moderate": 2, "medium": 2, "low": 1}
    for aliases, rows in groups:

        def priority(row):
            level = str((row.get("database_specific") or {}).get("severity", "")).lower()
            return rank.get(level, 0), bool(row.get("summary")), row["id"]

        primary = max(rows, key=priority)
        combined.append(
            {
                **primary,
                "aliases": sorted(aliases - {primary["id"]}),
                "affected": [part for row in rows for part in row.get("affected", [])],
            }
        )
    return sorted(combined, key=lambda row: row["id"])


def fixes(key, record):
    """Show upstream fixed boundaries for this package. These are not resolved upgrades."""
    eco, name, current = key
    values = set()
    for entry in record.get("affected", []):
        package = entry.get("package", {})
        other = package.get("name", "")
        if package.get("ecosystem") != eco:
            continue
        if (canonicalize_name(other) if eco == "PyPI" else other) != name:
            continue
        for span in entry.get("ranges", []):
            if span.get("type") not in {"ECOSYSTEM", "SEMVER"}:
                continue
            for event in span.get("events", []):
                fixed = event.get("fixed")
                if not isinstance(fixed, str) or len(fixed) > 80:
                    continue
                if eco == "npm" and not all(re.fullmatch(TRIPLE, v) for v in (fixed, current)):
                    continue
                try:
                    if Version(fixed) > Version(current):
                        values.add(fixed)
                except (InvalidVersion, ValueError):
                    continue
    return sorted(values, key=lambda v: (Version(v), v))


def annotate(inv, results, demo=False):
    for pkg in inv.packages:
        for rec in results.get(pkg.coordinate, []):
            raw = str((rec.get("database_specific") or {}).get("severity", "")).lower()
            severity = {
                "critical": "high",
                "high": "high",
                "moderate": "medium",
                "medium": "medium",
                "low": "low",
            }.get(raw, "high")
            level_text = (
                raw if raw in {"critical", "high", "moderate", "medium", "low"} else "unrated"
            )
            fixed = fixes(pkg.coordinate, rec)
            ident = rec["id"]
            prefix = "Illustrative advisory" if demo else "OSV advisory"
            detail = (
                f"{prefix} {ident} ({level_text}). "
                + str(rec.get("summary") or "Review the upstream record.")[:600]
            )
            if fixed:
                detail += (
                    " Upstream fixed versions above this version: " + ", ".join(fixed[:6]) + "."
                )
            action = "Check compatibility, regenerate the lock, rerun the advisory scan and run your tests."
            if pkg.scope == "transitive":
                action = f"Review {pkg.chain[0]} first. " + action
            inv.issue(
                pkg,
                "ADVISORY",
                severity,
                "Known advisory" if not demo else "Sample advisory",
                detail,
                action,
                advisory=ident,
                aliases=rec.get("aliases", []),
                fixes=fixed,
                url="" if demo else "https://osv.dev/vulnerability/" + ident,
            )
