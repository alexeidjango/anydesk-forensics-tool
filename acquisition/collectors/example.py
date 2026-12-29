"""Example of a collector. It works, but acquire.py does not use it. Copy this file to start your own.

It takes the Windows log of device installations, which also names USB drives.
Try it alone, from the project folder:  python -m acquisition.collectors.example
"""
import os
import tempfile
from pathlib import Path

from acquisition.recorder import Recorder

SOURCE = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "INF" / "setupapi.dev.log"


def collect(recorder, scope) -> None:
    """Every collector has this one function.

    recorder: the only way to save evidence. It hashes the file, writes the log and adds the file to the manifest.
    scope: what the operator chose, e.g. scope.user.path, scope.incidents, scope.elevated (administrator or not).
           This example does not need it.
    """
    if not SOURCE.is_file():
        recorder.skip("device installation log", "the file was not found")  # always say why something is missing
        return
    recorder.copy_file(SOURCE, f"evidence/devices/{SOURCE.name}")  # if copying fails, the recorder notes the reason


if __name__ == "__main__":  # only for trying it out; the copy is deleted at the end
    with tempfile.TemporaryDirectory() as folder:
        trial = Recorder(Path(folder))
        collect(trial, scope=None)
        for item in trial.items:
            print(f"SAVED {item.path}, {item.size} bytes, sha256={item.sha256}")
        for entry in trial.skipped:
            print(f"SKIPPED {entry['source']}: {entry['reason']}")
