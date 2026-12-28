"""The only module that writes evidence. Every file is hashed, logged and listed in the manifest."""
import os
import shutil
import subprocess
from pathlib import Path

from common.hashing import sha256_file
from common.package import DERIVED, LOG, ORIGINAL, Item
from common.times import from_timestamp, iso, utc_now


def decode(raw: bytes) -> str:
    """Windows tools answer in UTF-16 or in the code page of the console."""
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", errors="replace")
    if raw[1:2] == b"\x00":
        return raw.decode("utf-16-le", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("oem" if os.name == "nt" else "latin-1", errors="replace")


def file_times(path: Path) -> tuple[str, str]:
    """Created and modified time of a file."""
    info = os.stat(path)
    created = getattr(info, "st_birthtime", info.st_ctime)
    return iso(from_timestamp(created)), iso(from_timestamp(info.st_mtime))


class Recorder:
    def __init__(self, staging: Path, run=subprocess.run):
        self.staging = staging
        self.run = run
        self.items: list[Item] = []
        self.skipped: list[dict] = []
        staging.mkdir(parents=True, exist_ok=True)

    def log(self, message: str) -> None:
        with open(self.staging / LOG, "a", encoding="utf-8") as f:
            f.write(f"{iso(utc_now())}  {message}\n")

    def skip(self, source: str, reason: str) -> None:
        self.skipped.append({"source": source, "reason": reason})
        self.log(f"SKIPPED {source}: {reason}")

    def copy_file(self, source: Path, dest: str) -> Item | None:
        """Copy one file. The source is hashed before and after, because a log can grow meanwhile."""
        target = self._target(dest)
        try:
            created, modified = file_times(source)
            before = sha256_file(source)
            shutil.copyfile(source, target)  # content only; the times are in the manifest
            after = sha256_file(source)
        except OSError as error:
            target.unlink(missing_ok=True)
            self.skip(str(source), str(error))
            return None
        item = self._add(dest, str(source), "file copy", ORIGINAL)
        item.created, item.modified = created, modified
        if before != after:
            item.note = "source changed during acquisition"
        elif item.sha256 != before:
            item.note = "copy differs from the source"
        if item.note:
            self.log(f"NOTE {dest}: {item.note}")
        return item

    def run_to_file(self, command: list[str], dest: str, source: str) -> Item | None:
        """Run a Windows tool that writes the output file itself, e.g. 'reg save'."""
        target = self._target(dest)
        full_command = command + [str(target)]
        if self._execute(full_command, source) is None:
            target.unlink(missing_ok=True)  # the tool may have written a part of the file
            return None
        if not target.is_file():
            self.skip(source, "the command did not create a file")
            return None
        return self._add(dest, source, " ".join(command), ORIGINAL)

    def run_and_save(self, command: list[str], dest: str, source: str, derived_from: Item,
                     wrap: tuple[str, str]) -> Item | None:
        """Run a Windows tool on a saved original and store the text it prints."""
        output = self._execute(command, source)
        if output is None:
            return None
        text = f"{wrap[0]}\n{decode(output).strip()}\n{wrap[1]}\n"
        return self.save_bytes(text.encode("utf-8"), dest, source, " ".join(command), DERIVED, derived_from)

    def save_bytes(self, data: bytes, dest: str, source: str, method: str, kind: str,
                   derived_from: Item | None = None) -> Item:
        self._target(dest).write_bytes(data)
        return self._add(dest, source, method, kind, derived_from)

    def _target(self, dest: str) -> Path:
        target = self.staging / dest
        target.parent.mkdir(parents=True, exist_ok=True)
        return target

    def _execute(self, command: list[str], source: str) -> bytes | None:
        self.log("RUN " + " ".join(command))
        try:
            result = self.run(command, capture_output=True)
        except OSError as error:
            self.skip(source, str(error))
            return None
        if result.returncode != 0:
            self.skip(source, f"error {result.returncode}: {decode(result.stderr).strip()}")
            return None
        return result.stdout

    def _add(self, dest: str, source: str, method: str, kind: str, derived_from: Item | None = None) -> Item:
        path = self.staging / dest
        item = Item(path=dest, sha256=sha256_file(path), size=path.stat().st_size, source=source, method=method,
                    kind=kind, acquired=iso(utc_now()))
        if derived_from:
            item.derived_from, item.derived_from_sha256 = derived_from.path, derived_from.sha256
        self.items.append(item)
        self.log(f"SAVED {dest}  sha256={item.sha256}  source={source}")
        return item
