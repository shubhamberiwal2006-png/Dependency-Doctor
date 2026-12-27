"""Local, deliberately synthetic fixtures. Never merged with live results."""

from importlib import resources
from pathlib import Path
from tempfile import TemporaryDirectory

from .inventory import scan
from .proposals import propose
from .review import review


def sample_advisories():
    result = {}
    for eco, name, version, fixed, level, ident, title in [
        (
            "PyPI",
            "aurora-render",
            "1.6.0",
            "1.6.2",
            "HIGH",
            "DEMO-001",
            "The renderer needs a maintenance update.",
        ),
        (
            "npm",
            "ripple-core",
            "2.0.1",
            "2.0.4",
            "MODERATE",
            "DEMO-002",
            "A nested dependency is affected by an illustrative advisory.",
        ),
    ]:
        result[(eco, name, version)] = [
            {
                "id": ident,
                "summary": title,
                "database_specific": {"severity": level},
                "affected": [
                    {
                        "package": {"ecosystem": eco, "name": name},
                        "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": fixed}]}],
                    }
                ],
            }
        ]
    return result


def example():
    with TemporaryDirectory() as directory:
        root = Path(directory)
        src = resources.files("depdoctor").joinpath("sample")
        for project in ("before", "orbit-shop"):
            for sub in ("api", "web"):
                dest = root / project / sub
                dest.mkdir(parents=True)
                for f in src.joinpath(project).joinpath(sub).iterdir():
                    if f.is_file():
                        (dest / f.name.removesuffix(".example")).write_bytes(f.read_bytes())
        current = scan(root / "orbit-shop")
        base = scan(root / "before")
        fixture = sample_advisories()
        report = review(current, base, fixture=fixture)
        patch = propose(current, report, lambda keys: {k: fixture.get(k, []) for k in keys})
        return report, patch
