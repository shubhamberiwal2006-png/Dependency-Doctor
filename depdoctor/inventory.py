"""Read manifests as data. Never import, execute or install the project under review."""

import json
import os
import re
import tomllib
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .versions import NPM_EXACT, NPM_NAME, npm_allows

EXCLUDE = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".tox",
    ".venv",
    "venv",
    "dist",
    "__pycache__",
    "build",
    ".nox",
    ".mypy_cache",
    ".pytest_cache",
    ".cache",
}
FILES = {"pyproject.toml", "package.json", "package-lock.json", "uv.lock", "poetry.lock"}
LIMIT = 16 * 1024 * 1024


@dataclass
class Package:
    ecosystem: str
    name: str
    version: str
    source: str
    line: int = 0
    scope: str = "declared"
    chain: list[str] = field(default_factory=list)
    spec: str = ""
    slot: str = ""

    @property
    def coordinate(self):
        return (self.ecosystem, self.name, self.version)

    @property
    def identity(self):
        return (self.source, self.ecosystem, self.name, self.slot)


@dataclass
class Inventory:
    root: Path
    packages: list[Package] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def issue(self, pkg, rule, level, title, detail, action, **extra):
        self.findings.append(
            dict(
                asdict(pkg),
                rule=rule,
                level=level,
                title=title,
                detail=detail,
                action=action,
                **extra,
            )
        )


def manifests(root):
    def fail(exc):
        raise ValueError("A directory could not be read. Check the project permissions.") from exc

    for folder, dirs, names in os.walk(root, onerror=fail, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs if d not in EXCLUDE and not (Path(folder) / d).is_symlink()
        )
        for name in sorted(names):
            if name in FILES or re.fullmatch(r"requirements[\w.-]*\.txt", name):
                yield Path(folder) / name


def read_text(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > LIMIT:
        raise ValueError("not a regular file or over 16 MiB")
    return path.read_text(encoding="utf-8-sig")


def read_requirements(text, source, inv):
    buf = ""
    for n, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        buf += line.strip()
        if buf.endswith("\\"):
            buf = buf[:-1] + " "
            continue
        value, buf = re.split(r"\s+#", buf, maxsplit=1)[0].strip(), ""
        if not value or value.startswith("#"):
            continue
        if value.startswith("-"):
            inv.notes.append(
                f"{source}:{start} · pip directive skipped. Includes are not followed."
            )
            continue
        yield start, re.split(r"\s+--hash(?:=|\s)", value, maxsplit=1)[0], "requirements"
    if buf:
        inv.errors.append(f"{source} · unfinished line continuation")


def read_project(data, source, inv):
    project = data.get("project", {})
    if "dependencies" in project.get("dynamic", []):
        inv.notes.append(f"{source} · dynamic dependencies skipped.")
    if "poetry" in data.get("tool", {}) and not project.get("dependencies"):
        inv.notes.append(f"{source} · legacy Poetry declarations skipped. Include poetry.lock.")
    groups = {"main": project.get("dependencies", [])}
    groups.update({"extra:" + k: v for k, v in project.get("optional-dependencies", {}).items()})
    groups.update({"group:" + k: v for k, v in data.get("dependency-groups", {}).items()})
    for group, rows in groups.items():
        if not isinstance(rows, list):
            raise ValueError("invalid dependency list")
        for row in rows:
            if not isinstance(row, str):
                inv.notes.append(f"{source} · group reference skipped.")
                continue
            yield 0, row, group


def python_declarations(inv, source, rows, locked):
    groups = defaultdict(list)
    for line, value, slot in rows:
        try:
            req = Requirement(value)
        except (InvalidRequirement, ValueError):
            inv.errors.append(f"{source}:{line} · unable to parse a requirement")
            continue
        name = canonicalize_name(req.name)
        if req.url:
            inv.notes.append(f"{source}:{line} · direct URL for {name} skipped.")
            continue
        marker = str(req.marker or "")
        if marker:
            inv.notes.append(
                f"{source}:{line} · {name} is conditional. All marker branches are inventoried."
            )
        spec = str(req.specifier)
        pins = sorted(
            {s.version for s in req.specifier if s.operator == "==" and "*" not in s.version}
        )
        pin = pins[0] if len(pins) == 1 else ""
        pkg = Package("PyPI", name, pin, source, line, spec=spec, slot=slot + "|" + marker)
        inv.packages.append(pkg)
        groups[(name, slot, marker)].append((pkg, req.specifier, pins))
    for (name, _, _), declarations in groups.items():
        pins = sorted({x for _, _, values in declarations for x in values})
        candidates = locked.get(name, []) or pins
        pkg = declarations[0][0]
        constraints = SpecifierSet(",".join(str(spec) for _, spec, _ in declarations if spec))
        if constraints.is_unsatisfiable():
            inv.issue(
                pkg,
                "PY_CONFLICT",
                "high",
                "Incompatible Python constraints",
                f"No version can satisfy {constraints} together in this group.",
                "Align the version ranges, regenerate the lock and run your test suite.",
            )
        elif candidates and not any(
            all(spec.contains(v, prereleases=True) for _, spec, _ in declarations)
            for v in candidates
        ):
            inv.issue(
                pkg,
                "PY_CONFLICT",
                "high",
                "Incompatible Python constraints",
                f"Declared {', '.join(p.spec or '*' for p, _, _ in declarations)}. "
                f"No match among {', '.join(candidates)}.",
                "Align the constraints for this environment, regenerate the lock and run the test suite.",
            )
        elif not candidates and Path(source).name == "pyproject.toml":
            inv.notes.append(f"{source} · {name} has no exact version for advisory matching.")
        elif not candidates and Path(source).name != "pyproject.toml":
            inv.issue(
                pkg,
                "PY_FLOAT",
                "low",
                "No exact version",
                "The installed version can vary between environments.",
                "Compile a pinned requirements file for deployment. Keep library ranges in pyproject.toml.",
            )


def python_lock(inv, source, data):
    locked = defaultdict(list)
    for row in data["package"]:
        name = canonicalize_name(row["name"], validate=True)
        version = str(Version(row["version"]))
        location = row.get("source", {})
        if any(
            k in location for k in ("editable", "virtual", "directory", "git", "path", "url")
        ) or location.get("type") in {"git", "directory", "file", "url"}:
            inv.notes.append(f"{source} · skipped local or non-registry package {name}.")
            continue
        locked[name].append(version)
        inv.packages.append(Package("PyPI", name, version, source, scope="locked"))
    return locked


def declarations(data, root=False):
    sections = ["dependencies", "optionalDependencies"]
    if root:
        sections.insert(0, "devDependencies")
    result = {}
    for section in sections:
        values = data.get(section, {})
        if not isinstance(values, dict) or not all(isinstance(v, str) for v in values.values()):
            raise ValueError("invalid dependency section")
        result.update(values)
    return result


def npm_paths(packages, direct):
    """Find one shortest chain through regular and optional edges, accounting for hoisting."""
    queue = deque([("", direct)])
    chains = {}
    while queue:
        owner, edges = queue.popleft()
        for name in sorted(edges):
            parent = owner
            while True:
                key = (parent + "/" if parent else "") + "node_modules/" + name
                if key in packages:
                    if key not in chains:
                        chains[key] = chains.get(owner, []) + [name]
                        queue.append((key, declarations(packages[key])))
                    break
                if not parent:
                    break
                parent = parent.rpartition("/node_modules/")[0]
    return chains


def node_project(inv, manifest, data, lock, lock_data):
    if lock_data is not None and lock_data.get("lockfileVersion") not in (2, 3):
        inv.errors.append(f"{lock} · expected npm lockfileVersion 2 or 3")
        lock_data = None
    packages = lock_data["packages"] if lock_data is not None else {}
    root_data = packages.get("", {})
    direct = declarations(data if data is not None else root_data, True)
    chains = npm_paths(packages, direct)
    installed = {}
    for key, row in sorted(packages.items()):
        if not key:
            continue
        if "node_modules/" not in key or row.get("link"):
            inv.notes.append(f"{lock} · workspace or link skipped.")
            continue
        name = row.get("name") or key.rsplit("node_modules/", 1)[-1]
        v = row.get("version", "")
        if not NPM_NAME.fullmatch(name) or not NPM_EXACT.fullmatch(v):
            inv.notes.append(f"{lock} · entry without a registry name or exact version skipped.")
            continue
        chain = chains.get(key, [])
        scope = ("direct" if len(chain) == 1 else "transitive") if chain else "locked"
        pkg = Package("npm", name, v.removeprefix("v"), lock, scope=scope, chain=chain, slot=key)
        inv.packages.append(pkg)
        installed[key] = pkg
    for name, spec in sorted(direct.items()):
        if not NPM_NAME.fullmatch(name) or re.search(r"[:/@\\]", spec):
            inv.notes.append(f"{manifest or lock} · non-registry npm declaration skipped.")
            continue
        key = "node_modules/" + name
        if key in installed:
            pkg = installed[key]
            match = npm_allows(spec, pkg.version)
            pkg.spec = spec if match is not None else ""
            if match is False:
                inv.issue(
                    pkg,
                    "NPM_DRIFT",
                    "high",
                    "Lockfile disagrees with manifest",
                    f"{manifest or lock} requires {spec}, but the lock resolves to {pkg.version}.",
                    "Review the declared range, rebuild the lock with npm install --package-lock-only "
                    "--ignore-scripts and test the resulting diff.",
                )
            elif match is None:
                inv.notes.append(
                    f"{manifest or lock} · range for {name} is outside the supported npm subset."
                )
            continue
        if key in packages:
            continue
        exact = spec.removeprefix("v") if NPM_EXACT.fullmatch(spec) else ""
        pkg = Package(
            "npm",
            name,
            exact,
            manifest or lock,
            scope="direct",
            chain=[name],
            spec=spec if npm_allows(spec, "0.0.0") is not None else "",
        )
        inv.packages.append(pkg)
        if lock_data is not None:
            inv.issue(
                pkg,
                "NPM_MISSING",
                "high",
                "Dependency missing from lockfile",
                "This direct declaration has no top-level entry in the lock.",
                "Regenerate the lockfile and check it into version control with the manifest.",
            )
        elif not exact:
            inv.issue(
                pkg,
                "NPM_FLOAT",
                "low",
                "No locked version",
                "Only a version range is available. Advisory matching needs an exact version.",
                "Generate a package-lock.json and review its resolved versions.",
            )


def scan(root):
    inv = Inventory(Path(root).resolve())
    if not inv.root.is_dir():
        raise ValueError("Expected a project directory.")
    folders = defaultdict(dict)
    for path in manifests(inv.root):
        source = path.relative_to(inv.root).as_posix()
        inv.files.append(source)
        try:
            raw = read_text(path)
            if path.name.endswith(".json"):
                value = json.loads(raw)
            elif path.name.endswith(".txt"):
                value = raw
            else:
                value = tomllib.loads(raw)
            folders[path.parent][path.name] = (source, value)
        except (ValueError, OSError, RecursionError, OverflowError):
            inv.errors.append(f"{source} · unreadable, oversized or malformed manifest")
    if not inv.files:
        raise ValueError("No supported manifests found in this directory.")
    invalid = (
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        InvalidVersion,
        RecursionError,
        OverflowError,
    )
    for files in folders.values():
        lock_versions = defaultdict(list)
        for key in ("uv.lock", "poetry.lock"):
            if key in files:
                source, data = files[key]
                try:
                    for name, versions in python_lock(inv, source, data).items():
                        lock_versions[name].extend(versions)
                except invalid:
                    inv.errors.append(f"{source} · invalid Python lockfile")
        for filename, (source, data) in files.items():
            try:
                if filename.endswith(".txt"):
                    python_declarations(inv, source, read_requirements(data, source, inv), {})
                if filename == "pyproject.toml":
                    python_declarations(inv, source, read_project(data, source, inv), lock_versions)
            except invalid:
                inv.errors.append(f"{source} · invalid Python declarations")
        if "package.json" in files or "package-lock.json" in files:
            manifest, data = files.get("package.json", ("", None))
            lock, resolved = files.get("package-lock.json", ("", None))
            try:
                if (manifest and not isinstance(data, dict)) or (
                    lock and not isinstance(resolved, dict)
                ):
                    raise ValueError
                node_project(inv, manifest, data, lock, resolved)
            except invalid:
                inv.errors.append(f"{manifest or lock} · invalid npm metadata")
    return inv
