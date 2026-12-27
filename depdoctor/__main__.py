"""Command-line entry point."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .advisories import LookupFailure
from .demo import example
from .inventory import scan
from .proposals import propose
from .render import clean, html_report, markdown, terminal
from .review import PRIORITY, exit_code, review


def parser():
    cli = argparse.ArgumentParser(
        prog="depdoctor", description="Review dependency changes without installing them."
    )
    cli.add_argument("--version", action="version", version=__version__)
    commands = cli.add_subparsers(dest="action", required=True)
    audit = commands.add_parser("scan", help="Read a local project or monorepo")
    audit.add_argument("project", type=Path, nargs="?", default=Path("."))
    audit.add_argument("--base", type=Path, help="Directory containing the previous revision")
    audit.add_argument(
        "--osv",
        action="store_true",
        help="Send exact package names, ecosystems and versions to OSV",
    )
    audit.add_argument(
        "--new-only", action="store_true", help="Only new findings fail the gate (requires --base)"
    )
    audit.add_argument(
        "--fail-on",
        choices=PRIORITY.keys(),
        default="high",
        help="Minimum review priority for exit 1",
    )
    demo = commands.add_parser("demo", help="Run a synthetic, offline example")
    for sub in [audit, demo]:
        for kind in ["html", "json", "markdown", "patch"]:
            sub.add_argument(
                "--" + kind,
                type=Path,
                metavar="FILE",
                help="Write a new " + kind + " file. Never overwrite existing files.",
            )
        sub.add_argument("--quiet", action="store_true", help="Suppress normal console output")
    return cli


def main(argv=None):
    cli = parser()
    args = cli.parse_args(argv)
    try:
        outputs = [p for p in (args.json, args.html, args.markdown, args.patch) if p]
        if any(p.exists() or p.is_symlink() for p in outputs) or len(
            {p.resolve() for p in outputs}
        ) != len(outputs):
            raise ValueError("Use distinct, unused output paths. Existing files are preserved.")
        if any(not p.parent.is_dir() for p in outputs):
            raise ValueError("Create the output directory before scanning.")
        if args.action == "demo":
            data, patch = example()
            code = 0
        else:
            if args.new_only and not args.base:
                cli.error("--new-only requires --base")
            if args.patch and not args.osv:
                cli.error("--patch requires --osv to recheck candidate versions")
            current = scan(args.project)
            base = scan(args.base) if args.base else None
            data = review(current, base, online=args.osv)
            patch = ""
            if args.patch and not data["errors"]:
                try:
                    patch = propose(current, data)
                except LookupFailure as exc:
                    data["errors"].append(str(exc))
            code = exit_code(data, args.fail_on, args.new_only)
        targets = [
            (args.html, lambda: html_report(data)),
            (args.markdown, lambda: markdown(data)),
            (args.json, lambda: json.dumps(data, indent=2, ensure_ascii=True) + "\n"),
        ]
        if args.patch and patch:
            targets.append((args.patch, lambda: patch))
        elif args.patch:
            print("No eligible patch. Review findings manually.", file=sys.stderr)
        for path, render in targets:
            if path:
                with path.open("x", encoding="utf-8", newline="\n") as fp:
                    fp.write(render())
        if not args.quiet:
            print(terminal(data), end="")
        elif data["errors"]:
            for message in data["errors"]:
                print(clean(message), file=sys.stderr)
        return code
    except (OSError, ValueError, LookupFailure) as exc:
        print("depdoctor: " + clean(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
