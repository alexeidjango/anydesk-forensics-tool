"""Chrome and Edge history. Both use the same SQLite database."""
import shutil
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from common.times import from_filetime

from .model import Event

VISITS = "SELECT visits.visit_time, urls.url, urls.title FROM visits JOIN urls ON visits.url = urls.id"
DOWNLOADS = "SELECT start_time, tab_url, target_path FROM downloads"


def is_anydesk(url: str) -> bool:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:  # a malformed address
        return False
    return host == "anydesk.com" or host.endswith(".anydesk.com")


def parse(path: Path, profile: str) -> list[Event]:
    """Work on a temporary copy: SQLite may write into the file when it opens it."""
    with tempfile.TemporaryDirectory() as folder:
        for part in path.parent.glob("History*"):
            shutil.copy2(part, folder)
        with closing(sqlite3.connect(Path(folder) / "History")) as database:
            visits = database.execute(VISITS).fetchall()
            downloads = database.execute(DOWNLOADS).fetchall()
    source = f"Browser {profile}"
    events = []
    for time, url, title in visits:
        events.append(_event(time, f"Visited {url}", source, {"type": "visit", "url": url, "title": title or "",
                                                              "related": is_anydesk(url)}))
    for time, url, target in downloads:
        name = (target or "").replace("\\", "/").split("/")[-1]
        events.append(_event(time, f"Downloaded {name} from {url}", source,
                             {"type": "download", "url": url or "", "file": name,
                              "related": is_anydesk(url or "") or "anydesk" in name.lower()}))
    return [e for e in events if e.time]


def _event(chromium_time: int, text: str, source: str, data: dict) -> Event:
    """Chromium counts microseconds since 1601; FILETIME counts tenths of a microsecond."""
    return Event(from_filetime((chromium_time or 0) * 10), text, source, "browser", data)
