"""AnyDesk's short logs: connection_trace.txt and file_transfer_trace.txt. They store minutes, not seconds (UTC)."""
import re
from datetime import datetime, timezone
from pathlib import Path

from .model import Event

# Incoming    2026-12-18, 10:12    User        Alias        123456789
CONNECTION = re.compile(r"^\s*(Incoming|Outgoing)\s+(\d{4}-\d{2}-\d{2}, \d{2}:\d{2})\s+(\S+)\s+(.*?)\s{2,}(\d+)\s*$")
TIME = re.compile(r"\d{4}-\d{2}-\d{2}, \d{2}:\d{2}")


def read_lines(path: Path) -> list[str]:
    """These files are UTF-16 without a mark at the start; other versions may use UTF-8."""
    raw = path.read_bytes()
    encoding = "utf-16" if raw.startswith(b"\xff\xfe") else "utf-16-le" if raw[1:2] == b"\x00" else "utf-8-sig"
    return [line for line in raw.decode(encoding, errors="replace").splitlines() if line.strip()]


def _time(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%d, %H:%M").replace(tzinfo=timezone.utc)


def parse_connections(path: Path, source: str) -> tuple[list[Event], int]:
    """Return the events and the number of lines that were not understood."""
    events, unreadable = [], 0
    for number, line in enumerate(read_lines(path), 1):
        match = CONNECTION.match(line)
        if not match:
            unreadable += 1
            continue
        direction, time, accepted, alias, remote_id = match.groups()
        data = {"direction": direction.lower(), "accepted": accepted, "alias": alias, "remote_id": remote_id}
        events.append(Event(_time(time), f"{direction} connection, ID {remote_id} ({alias}), accepted by: {accepted}",
                            f"{source}:{number}", "connection", data, precise=False))
    return events, unreadable


def parse_transfers(path: Path, source: str) -> tuple[list[Event], int]:
    events, unreadable = [], 0
    for number, line in enumerate(read_lines(path), 1):
        match = TIME.search(line)
        if not match:
            unreadable += 1
            continue
        text = " ".join(line.replace(match.group(), "").split())
        events.append(Event(_time(match.group()), f"File transfer: {text}", f"{source}:{number}", "transfer",
                            {"detail": text}, precise=False))
    return events, unreadable
