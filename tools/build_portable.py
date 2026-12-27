"""Bundle the current source, installed packaging library and its notices."""

import importlib.metadata
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "depdoctor.pyz"


def build():
    dist = importlib.metadata.distribution("packaging")
    contents = {
        "__main__.py": b"from depdoctor.__main__ import main\nraise SystemExit(main())\n",
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "THIRD_PARTY.txt": f"packaging {dist.version} · BSD-2-Clause or Apache-2.0\n".encode(),
    }
    for path in (ROOT / "depdoctor").rglob("*"):
        if path.is_file() and path.suffix in (".py", ".html", ".example"):
            contents[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    for path in dist.files or []:
        if str(path).startswith("packaging/") and path.suffix == ".py":
            contents[str(path)] = Path(dist.locate_file(path)).read_bytes()
        elif path.name.startswith("LICENSE"):
            contents["licenses/packaging/" + path.name] = Path(dist.locate_file(path)).read_bytes()
    if not any(k.startswith("licenses/packaging/") for k in contents):
        raise RuntimeError("Cannot package without the third-party license")
    with zipfile.ZipFile(OUTPUT, "w") as z:
        for filename, raw in sorted(contents.items()):
            z.writestr(zipfile.ZipInfo(filename), raw, compress_type=zipfile.ZIP_DEFLATED)
    print(f"Built {OUTPUT.name} with packaging {dist.version}")


if __name__ == "__main__":
    build()
