import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from depdoctor.__main__ import main
from depdoctor.advisories import LookupFailure, fixes, lookup, merge_aliases
from depdoctor.demo import example, sample_advisories
from depdoctor.inventory import scan
from depdoctor.proposals import propose
from depdoctor.render import html_report, markdown, terminal
from depdoctor.review import exit_code, review

KEY = ("PyPI", "aurora-render", "1.6.0")


class LookupTests(unittest.TestCase):
    def test_order_and_pagination(self):
        seen = []

        def transport(url, body=None):
            if url.startswith("vulns/"):
                return {"id": url.split("/")[-1]}
            seen.append(body)
            if len(seen) == 1:
                return {"results": [{"vulns": [{"id": "EX-1"}], "next_page_token": "A"}, {}]}
            return {"results": [{"vulns": [{"id": "EX-2"}]}]}

        out = lookup([KEY, ("npm", "bar", "2.0.0")], transport)
        self.assertEqual(len(out[KEY]), 2)
        self.assertEqual(len(seen[1]["queries"]), 1)
        self.assertEqual(seen[1]["queries"][0]["page_token"], "A")
        self.assertEqual(set(seen[0]["queries"][0]), {"package", "version"})

    def test_batch_size(self):
        calls = []

        def transport(url, body):
            calls.append(len(body["queries"]))
            return {"results": [{} for q in body["queries"]]}

        lookup([("PyPI", "p" + str(i), "1") for i in range(205)], transport)
        self.assertEqual(calls, [100, 100, 5])

    def test_withdrawn(self):
        def transport(url, payload=None):
            return (
                {"results": [{"vulns": [{"id": "EX-1"}]}]}
                if payload
                else {"id": "EX-1", "withdrawn": "2025"}
            )

        self.assertEqual(lookup([KEY], transport)[KEY], [])

    def test_bad_responses(self):
        for result in [
            {},
            {"results": []},
            {"results": [None]},
            {"results": [{"vulns": [{"id": "../bad"}]}]},
        ]:
            with self.assertRaises(LookupFailure):
                lookup([KEY], lambda *args, result=result: result)

    def test_explicit_aliases(self):
        out = merge_aliases(
            [
                {"id": "EX-1", "aliases": ["CVE-X"]},
                {"id": "EX-2", "aliases": ["CVE-X"], "database_specific": {"severity": "HIGH"}},
                {"id": "EX-3"},
            ]
        )
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["id"], "EX-2")
        self.assertEqual(set(out[0]["aliases"]), {"CVE-X", "EX-1"})

    def test_fixed_scope(self):
        rec = sample_advisories()[KEY][0]
        self.assertEqual(fixes(KEY, rec), ["1.6.2"])
        self.assertEqual(fixes(("PyPI", "other", "1.6.0"), rec), [])
        self.assertEqual(fixes(("PyPI", KEY[1], "1.7.0"), rec), [])


class ReviewTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "requirements.txt"
        self.path.write_text("aurora-render==1.6.0\n")
        self.fixture = {KEY: sample_advisories()[KEY]}

    def test_demo(self):
        report, diff = example()
        self.assertEqual(len(report["findings"]), 6)
        self.assertEqual(len(report["changes"]), 6)
        self.assertEqual(len(report["absent"]), 1)
        self.assertIn("+aurora-render==1.6.2", diff)
        self.assertEqual(report["mode"], "demo")

    def test_offline(self):
        data = review(scan(self.root), client=lambda *_: self.fail("network called"))
        self.assertEqual(data["checked"], 0)
        self.assertEqual(data["mode"], "offline")

    def test_api_failure_exit(self):
        def failed(_):
            raise LookupFailure("offline")

        data = review(scan(self.root), online=True, client=failed)
        self.assertEqual(exit_code(data, "none"), 2)
        self.assertEqual(data["mode"], "incomplete")
        self.assertEqual(data["checked"], 0)

    def test_policy(self):
        report = review(scan(self.root), scan(self.root), fixture=self.fixture)
        self.assertEqual(exit_code(report), 1)
        self.assertEqual(exit_code(report, new_only=True), 0)
        self.assertEqual(exit_code(report, fail_on="none"), 0)

    def test_diff_only_guard(self):
        inv = scan(self.root)
        report = review(inv, fixture=self.fixture)
        diff = propose(inv, report, lambda keys: {k: [] for k in keys})
        self.assertIn("+aurora-render==1.6.2", diff)
        self.assertEqual(self.path.read_text(), "aurora-render==1.6.0\n")

    def test_multiple_boundaries(self):
        inv = scan(self.root)
        report = review(inv, fixture=self.fixture)
        report["findings"].append({**report["findings"][0], "fixes": ["1.7.1"]})
        diff = propose(inv, report, lambda keys: {k: [] for k in keys})
        self.assertIn("+aurora-render==1.7.1", diff)

    def test_changed_during_recheck(self):
        inv = scan(self.root)
        report = review(inv, fixture=self.fixture)

        def change(keys):
            self.path.write_text("other==1.2.3\n")
            return {k: [] for k in keys}

        with self.assertRaises(LookupFailure):
            propose(inv, report, change)

    def test_inventory_can_be_reused(self):
        inv = scan(self.root)
        self.assertTrue(review(inv, fixture=self.fixture)["findings"])
        self.assertFalse(review(inv)["findings"])

    def test_still_flagged(self):
        inv = scan(self.root)
        report = review(inv, fixture=self.fixture)
        self.assertFalse(propose(inv, report, lambda keys: {k: ["issue"] for k in keys}))

    def test_hashed_or_sensitive_file(self):
        for extra in ["--index-url https://hidden@host", "other==1 --hash=sha256:abc", "# comment"]:
            self.path.write_text("aurora-render==1.6.0\n" + extra + "\n")
            inv = scan(self.root)
            self.assertFalse(
                propose(inv, review(inv, fixture=self.fixture), lambda *_: self.fail())
            )

    def test_hostile_data(self):
        data = review(scan(self.root))
        data["project"] = "</script><script>alert(0)</script>\x1b[31m"
        self.assertNotIn("</script><script>alert", html_report(data))
        self.assertNotIn("\x1b", terminal(data))
        self.assertNotIn("<script>", markdown(data))

    def test_cli_all_exports(self):
        paths = {
            fmt: self.root / ("report." + fmt) for fmt in ["json", "html", "markdown", "patch"]
        }
        args = ["demo", "--quiet"]
        for fmt, p in paths.items():
            args += ["--" + fmt, str(p)]
        self.assertEqual(main(args), 0)
        self.assertTrue(all(p.exists() for p in paths.values()))
        self.assertEqual(json.loads(paths["json"].read_text())["mode"], "demo")

    def test_no_overwrite(self):
        with redirect_stderr(io.StringIO()):
            self.assertEqual(main(["demo", "--quiet", "--html", str(self.path)]), 2)
        self.assertEqual(self.path.read_text(), "aurora-render==1.6.0\n")

    def test_no_network_default_cli(self):
        with (
            patch("urllib.request.OpenerDirector.open", side_effect=AssertionError()),
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(main(["scan", str(self.root)]), 0)

    def test_invalid_cli_combination(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as e:
            main(["scan", str(self.root), "--new-only"])
        self.assertEqual(e.exception.code, 2)
