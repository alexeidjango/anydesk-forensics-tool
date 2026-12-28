"""AnyDesk's own logs and settings.

The installed program writes to ProgramData, the portable one mostly to the user's AppData. We look in both.
"""
import os
from pathlib import Path

PATTERNS = ("*.trace", "*.trace.old", "connection_trace.txt", "file_transfer_trace.txt", "*.conf")
SERVICE_FOLDER = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "AnyDesk"


def collect(recorder, scope) -> None:
    folders = {"appdata": scope.user.path / "AppData" / "Roaming" / "AnyDesk", "programdata": SERVICE_FOLDER}
    for name, folder in folders.items():
        if not folder.is_dir():
            recorder.skip(f"AnyDesk folder {folder}", "folder not found")
            continue
        for pattern in PATTERNS:
            for path in sorted(folder.glob(pattern)):
                recorder.copy_file(path, f"evidence/anydesk/{name}/{path.name}")
