"""The evidence package: the only link between acquire.py and analyze.py.

case folder/
    package.zip       evidence/, manifest.json, case.json, acquisition.log
    package.sha256    SHA-256 of package.zip
"""
import json
import zipfile
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .hashing import sha256_file

PACKAGE = "package.zip"
SEAL = "package.sha256"
MANIFEST = "manifest.json"
CASE = "case.json"
LOG = "acquisition.log"

ORIGINAL = "original"        # copied, or saved by a Windows tool, as it was on the computer
DERIVED = "derived"          # made from an original that is also in the package
LIVE_EXPORT = "live_export"  # read directly from the running system


@dataclass
class Item:
    """One collected file and how we got it."""
    path: str
    sha256: str
    size: int
    source: str
    method: str
    kind: str
    acquired: str = ""
    created: str | None = None
    modified: str | None = None
    derived_from: str | None = None
    derived_from_sha256: str | None = None
    note: str = ""


@dataclass
class Check:
    """Hash of one file at acquisition and now."""
    path: str
    expected: str
    actual: str

    @property
    def match(self) -> bool:
        return self.expected == self.actual


@dataclass
class Verification:
    package_ok: bool = False
    typed: bool = False  # was the handwritten hash compared too?
    expected: str = ""
    actual: str = ""
    in_custody: bool = False  # was there a hash from the acquisition to compare with?
    checks: list[Check] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.package_ok and not self.problems


def write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_manifest(staging: Path, items: list[Item], skipped: list[dict]) -> None:
    write_json(staging / MANIFEST, {"items": [asdict(i) for i in items], "skipped": skipped})


def seal(staging: Path, case_dir: Path) -> str:
    """Zip the collected files and store the hash of the zip next to it."""
    target = case_dir / PACKAGE
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as archive:
        for path in sorted(staging.rglob("*")):
            if path.is_file():
                archive.write(path, path.relative_to(staging).as_posix())
    digest = sha256_file(target)
    (case_dir / SEAL).write_text(f"{digest}  {PACKAGE}\n", encoding="ascii")
    return digest


def verify(case_dir: Path, work_dir: Path, written_hash: str | None = None) -> Verification:
    """Check the zip, unpack it into work_dir, then check every file against the manifest."""
    result = Verification()
    package, seal_file = case_dir / PACKAGE, case_dir / SEAL
    if not package.is_file():
        result.problems.append(f"{PACKAGE} is missing")
        return result
    result.actual = sha256_file(package)
    if seal_file.is_file():
        result.expected = (seal_file.read_text(encoding="ascii", errors="replace").split() or [""])[0].lower()
    else:
        result.problems.append(f"{SEAL} is missing")
    if seal_file.is_file() and not result.expected:
        result.problems.append(f"{SEAL} is empty")
    result.package_ok = result.expected == result.actual
    if result.expected and not result.package_ok:
        result.problems.append(f"{PACKAGE} does not match {SEAL}")
    result.typed = bool(written_hash)
    if written_hash and written_hash.strip().lower() != result.actual:
        result.package_ok = False
        result.problems.append(f"{PACKAGE} does not match the hash typed by the operator")
    try:
        with zipfile.ZipFile(package) as archive:
            archive.extractall(work_dir)
        items = [Item(**i) for i in read_json(work_dir / MANIFEST)["items"]]
    except (zipfile.BadZipFile, zlib.error, OSError, EOFError, ValueError, KeyError, TypeError,
            NotImplementedError, RuntimeError) as error:
        result.problems.append(f"{PACKAGE} cannot be read: {error}")
        return result
    _check_files(work_dir, items, result)
    return result


def compare_with_custody(result: Verification, entries: list[dict]) -> None:
    """The first custody entry holds the hash from the acquisition. package.sha256 alone is easy to replace."""
    acquired = next((e["sha256"] for e in entries if e["action"] == "acquired"), None)
    result.in_custody = bool(acquired)
    if acquired and result.actual and acquired != result.actual:
        result.package_ok = False
        result.problems.append(f"{PACKAGE} does not match the hash in the chain of custody")


def _check_files(work_dir: Path, items: list[Item], result: Verification) -> None:
    known = {item.path: item for item in items}
    for item in items:
        path = work_dir / item.path
        actual = sha256_file(path) if path.is_file() else "missing"
        result.checks.append(Check(item.path, item.sha256, actual))
        if actual != item.sha256:
            result.problems.append(f"{item.path}: {'missing' if actual == 'missing' else 'content changed'}")
        if item.kind == DERIVED:
            original = known.get(item.derived_from or "")
            if original is None or original.sha256 != item.derived_from_sha256:
                result.problems.append(f"{item.path}: the original it was made from does not match")
    for path in sorted(work_dir.rglob("*")):
        name = path.relative_to(work_dir).as_posix()
        if path.is_file() and name not in known and name not in (MANIFEST, CASE, LOG):
            result.problems.append(f"{name}: not listed in the manifest")
