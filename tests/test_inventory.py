import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from depdoctor.inventory import scan
from depdoctor.review import exit_code, review
from depdoctor.versions import npm_allows, upgrade_kind


class Project(unittest.TestCase):
    def setUp(self):
        td = TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)

    def file(self, name, value):
        path = self.root / name
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf8")
        return path

    def audit(self):
        return scan(self.root)


class PythonTests(Project):
    def test_normalize_names(self):
        self.file("requirements-dev.txt", "A_b.c[fast]==1.0.2 # hi\n")
        self.assertEqual(self.audit().packages[0].coordinate, ("PyPI", "a-b-c", "1.0.2"))

    def test_conflicting_pins(self):
        self.file("requirements.txt", "foo==1.0.0\nFoo>=2\n")
        self.assertEqual(self.audit().findings[0]["rule"], "PY_CONFLICT")

    def test_multi_pins_same_line(self):
        self.file("requirements.txt", "foo==1.0,==2.0\n")
        self.assertEqual(self.audit().findings[0]["level"], "high")

    def test_different_projects(self):
        for d, version in [("api", "2"), ("worker", "3")]:
            self.file(f"{d}/requirements.txt", "example==" + version)
        self.assertEqual(self.audit().findings, [])

    def test_marker_branches(self):
        self.file(
            "requirements.txt",
            'Foo==1; python_version < "3.11"\nFoo==2; python_version >= "3.11"\n',
        )
        inv = self.audit()
        self.assertEqual(len(inv.packages), 2)
        self.assertEqual(inv.findings, [])
        self.assertTrue(inv.notes)

    def test_incompatible_ranges(self):
        self.file("requirements.txt", "tool>=3\ntool<2\n")
        self.assertEqual([f["rule"] for f in self.audit().findings], ["PY_CONFLICT"])

    def test_pinned_lock_disagreement(self):
        self.file("pyproject.toml", '[project]\ndependencies=["thing==1.0.0"]')
        self.file("uv.lock", '[[package]]\nname="thing"\nversion="2.0.0"')
        self.assertEqual(self.audit().findings[0]["rule"], "PY_CONFLICT")

    def test_hash_continuation(self):
        self.file("requirements.txt", "thing==1.0.0 \\\n  --hash=sha256:012345\nother\n")
        inv = self.audit()
        self.assertEqual([(p.line, p.version) for p in inv.packages], [(1, "1.0.0"), (3, "")])

    def test_no_url_in_report(self):
        self.file("requirements.txt", "-i https://pass@host\nabc @ https://pass@host/lib.whl\n")
        data = review(self.audit())
        self.assertNotIn("pass@", json.dumps(data))
        self.assertFalse(data["packages"])

    def test_legacy_invalid_pip(self):
        self.file("requirements.txt", "not valid==abc\nnormal==3")
        data = review(self.audit())
        self.assertEqual(exit_code(data, "none"), 2)
        self.assertEqual(len(data["packages"]), 1)

    def test_standard_toml(self):
        self.file(
            "pyproject.toml",
            '[project]\ndependencies=["bar>=2"]\n'
            '[project.optional-dependencies]\nextra=["baz==3"]\n[dependency-groups]\ndev=["tox>=3"]\n',
        )
        self.assertEqual(len(self.audit().packages), 3)
        self.assertFalse(self.audit().findings)

    def test_uv_and_poetry(self):
        for filename in ["uv.lock", "poetry.lock"]:
            with self.subTest(filename):
                self.file("pyproject.toml", '[project]\ndependencies=["bar>=2"]')
                p = self.file(filename, '[[package]]\nname="bar"\nversion="1.3"\n')
                self.assertEqual(self.audit().findings[0]["rule"], "PY_CONFLICT")
                p.unlink()

    def test_local_uv_excluded(self):
        self.file("uv.lock", '[[package]]\nname="app"\nversion="1.0"\nsource={editable="."}\n')
        self.assertFalse(self.audit().packages)

    def test_skip_venv(self):
        self.file(".venv/requirements.txt", "fake==1")
        with self.assertRaises(ValueError):
            self.audit()

    def test_symlink_rejected(self):
        source = self.file("local.txt", "name==1")
        try:
            (self.root / "requirements.txt").symlink_to(source)
        except OSError:
            self.skipTest("symlinks unavailable")
        self.assertTrue(self.audit().errors)
        self.assertFalse(self.audit().packages)


class NodeTests(Project):
    def test_semver(self):
        cases = [
            ("^0.0.3", "0.0.4", False),
            ("^0.1.2", "0.1.9", True),
            ("^1.1.0", "2.0.0", False),
            ("~2.4.1", "2.4.8", True),
            (">=1.0.0 <2.0.0", "1.9.9", True),
            ("1.0.0 || 2.0.0", "2.0.0", True),
            ("^1", "1.3.0", None),
            ("~1.2.0", "1.3.0", False),
            ("*", "1.0.0-beta", None),
            ("1.1.1", "1.1.1", True),
        ]
        for spec, version, expected in cases:
            with self.subTest(spec):
                self.assertIs(npm_allows(spec, version), expected)

    def test_hoisted_and_nested(self):
        self.file(
            "package-lock.json",
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"@org/app": "^1.0.0"}},
                    "node_modules/@org/app": {"version": "1.0.0", "dependencies": {"b": "2.0.0"}},
                    "node_modules/@org/app/node_modules/b": {
                        "version": "2.0.0",
                        "dependencies": {"c": "3.0.0"},
                    },
                    "node_modules/c": {"version": "3.0.0", "dependencies": {"@org/app": "1.0.0"}},
                },
            },
        )
        packages = {p.name: p for p in self.audit().packages}
        self.assertEqual(packages["c"].chain, ["@org/app", "b", "c"])
        self.assertEqual(packages["@org/app"].scope, "direct")

    def test_missing_and_drift(self):
        self.file("package.json", {"dependencies": {"bar": "^3.0.0", "foo": "1.0.0"}})
        self.file(
            "package-lock.json",
            {"lockfileVersion": 2, "packages": {"node_modules/bar": {"version": "1.0.0"}}},
        )
        self.assertEqual({f["rule"] for f in self.audit().findings}, {"NPM_MISSING", "NPM_DRIFT"})

    def test_missing_lock(self):
        self.file("package.json", {"devDependencies": {"one": "1.0.0", "two": "^2.0.0"}})
        inv = self.audit()
        self.assertEqual(len(inv.findings), 1)
        self.assertEqual(inv.findings[0]["rule"], "NPM_FLOAT")

    def test_malformed_files(self):
        for content in ["{", "[]", '{"dependencies":[42]}', "null"]:
            self.file("package.json", content)
            self.assertTrue(self.audit().errors)
        self.file("package.json", {})
        self.file("package-lock.json", {"lockfileVersion": 1})
        self.assertTrue(self.audit().errors)

    def test_no_external_locations(self):
        self.file("package.json", {"dependencies": {"other": "file:../local"}})
        self.assertFalse(self.audit().packages)
        self.assertTrue(self.audit().notes)

    def test_version_kind(self):
        self.assertEqual(upgrade_kind("PyPI", "2.2", "3.0"), "major")
        self.assertEqual(upgrade_kind("npm", "1.6.0", "1.0.0"), "downgrade")
        self.assertEqual(upgrade_kind("npm", "1.6.0", "^1.6.0"), "changed")
