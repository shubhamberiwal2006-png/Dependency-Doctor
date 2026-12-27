"""Static exports. Treat every repository string as untrusted text."""

import html
import json
import re
from collections import Counter
from importlib import resources


def clean(value):
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", " ", str(value))


def mode_label(data):
    return {
        "online": f"OSV · {data['checked']} unique versions checked",
        "offline": "Offline · advisory lookup disabled",
        "incomplete": "OSV · incomplete results",
        "demo": "DEMO · fictional packages and advisories",
    }[data["mode"]]


def terminal(data):
    levels = Counter(i["level"] for i in data["findings"])
    lines = [
        f"Dependency Doctor  /  {data['project']}",
        mode_label(data),
        f"{len(data['files'])} files · {len(data['packages'])} entries · "
        f"{levels['high']} high · {levels['medium']} medium · {levels['low']} low",
    ]
    if data["compared"]:
        lines.append(
            f"vs {data['base']} · {len(data['changes'])} changes · "
            f"{sum(f['state'] == 'new' for f in data['findings'])} new findings · "
            f"{len(data['absent'])} no longer seen"
        )
    for f in data["findings"]:
        loc = f["source"] + (f":{f['line']}" if f["line"] else "")
        state = " · " + f["state"] if data["compared"] else ""
        lines += [
            "",
            f"[{f['level'].upper()}{state}] {f['name']} {f['version']} · {f['title']}",
            f"  {loc} · {f['rule']}",
            "  " + f["detail"],
        ]
        if f.get("aliases"):
            lines.append("  Aliases: " + ", ".join(f["aliases"]))
        if len(f["chain"]) > 1:
            lines.append("  " + " → ".join(f["chain"]))
        lines.append("  Next: " + f["action"])
        if f.get("url"):
            lines.append("  " + f["url"])
    if data["compared"] and data["changes"]:
        lines += ["", "Version changes"]
        for d in data["changes"]:
            lines.append(f"  {d['name']} · {d['old'] or '—'} → {d['new'] or '—'} · {d['source']}")
    if not data["findings"]:
        lines.append("No findings in the checks performed.")
    lines += ["Note: " + n for n in data["notes"]]
    lines += ["ERROR: " + e for e in data["errors"]]
    return "\n".join(map(clean, lines)) + "\n"


def markdown(data):
    # Indented code protects against active links, untrusted tags and closing fences.
    return "## Dependency Doctor\n\n" + "".join(
        "    " + html.escape(line, quote=False) + "\n" for line in terminal(data).splitlines()
    )


def html_report(data):
    blob = json.dumps(data, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")
    template = resources.files("depdoctor").joinpath("report.html").read_text(encoding="utf-8")
    return template.replace("<!--REPORT_DATA-->", blob)
