"""A deliberately small npm range checker. None means unsupported syntax."""

import re

from packaging.version import InvalidVersion, Version

TRIPLE = r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
NPM_EXACT = re.compile(r"v?" + TRIPLE + r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
NPM_NAME = re.compile(r"(?:@[a-zA-Z0-9._~-]+/)?[a-zA-Z0-9_~-][a-zA-Z0-9._~-]*")


def npm_allows(spec: str, resolved: str) -> bool | None:
    """Handle stable x.y.z, caret, tilde and whitespace-separated comparator sets."""
    if not re.fullmatch(TRIPLE, resolved):
        return None
    v = tuple(map(int, resolved.split(".")))
    if spec.strip() == "*":
        return True
    group_results = []
    for group in spec.split("||"):
        if not group.strip():
            return None
        ok = True
        for token in group.split():
            m = re.fullmatch(r"(\^|~|>=|<=|=|>|<)?v?" + TRIPLE, token)
            if not m:
                return None
            op = m[1] or "="
            a, b, c = map(int, m.groups()[1:])
            base = (a, b, c)
            upper = (a + 1, 0, 0) if a else ((0, b + 1, 0) if b else (0, 0, c + 1))
            ok &= {
                "=": v == base,
                ">": v > base,
                "<": v < base,
                ">=": v >= base,
                "<=": v <= base,
                "^": base <= v < upper,
                "~": base <= v < (a, b + 1, 0),
            }[op]
        group_results.append(ok)
    return any(group_results)


def upgrade_kind(ecosystem, old, new):
    if ecosystem == "npm" and not all(re.fullmatch(TRIPLE, x) for x in (old, new)):
        return "changed"
    try:
        a, b = Version(old), Version(new)
    except (InvalidVersion, ValueError):
        return "changed"
    if b < a:
        return "downgrade"
    if b == a:
        return "equivalent"
    if a.major != b.major or a.epoch != b.epoch:
        return "major"
    if a.minor != b.minor:
        return "minor"
    return "patch" if a.micro != b.micro else "changed"
