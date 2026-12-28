"""Loads an unpacked package: calls every parser. A damaged file becomes a note and the others are still read."""
import sqlite3
import struct
import xml.etree.ElementTree as ET
from pathlib import Path

from common.package import CASE, MANIFEST, read_json
from common.times import parse_iso

from . import anydesk_logs, browser, connection_logs, eventlogs, prefetch, registry
from .model import Event, Evidence

DAMAGED = (OSError, ValueError, KeyError, TypeError, AttributeError, ET.ParseError, sqlite3.Error, struct.error)


def load(work_dir: Path) -> Evidence:
    manifest = read_json(work_dir / MANIFEST)
    evidence = Evidence(case=read_json(work_dir / CASE), items=manifest["items"], skipped=manifest["skipped"])
    opened: dict[str, dict] = {}  # sessions that continue from ad.trace.old in ad.trace, so .old files are read first
    for item in sorted(evidence.items, key=lambda i: not i["path"].endswith(".old")):
        path = work_dir / item["path"]
        try:
            _load_file(evidence, path, item["path"].removeprefix("evidence/"), opened)
        except DAMAGED as error:
            evidence.notes.append(f"{item['path']} could not be read ({type(error).__name__}: {error})")
    evidence.events += _file_dates(evidence.items)
    evidence.events.sort(key=lambda e: e.time)
    evidence.sessions.sort(key=lambda s: s.start)
    for number, session in enumerate(evidence.sessions, 1):
        session.number = number
    return evidence


def _load_file(evidence: Evidence, path: Path, name: str, opened: dict) -> None:
    """Choose the parser by the place of the file in the package."""
    if name.startswith("anydesk/"):
        _load_anydesk(evidence, path, name.removeprefix("anydesk/"), opened)
    elif name.startswith("eventlogs/derived/"):
        evidence.events += eventlogs.parse(path, path.stem)
    elif name.startswith("prefetch/derived/"):
        evidence.events += prefetch.parse(path)
    elif name.startswith("registry/export/"):
        evidence.events += registry.parse(path)
    elif name.startswith("browser/") and path.name == "History":
        evidence.events += browser.parse(path, "/".join(name.split("/")[1:3]))


def _load_anydesk(evidence: Evidence, path: Path, name: str, opened: dict) -> None:
    unreadable = 0
    if ".trace" in path.name:
        trace = anydesk_logs.parse_trace(path, name)
        evidence.traces[name] = trace
        evidence.sessions += anydesk_logs.extract_sessions(trace, opened.setdefault(name.removesuffix(".old"), {}))
        evidence.events += anydesk_logs.extract_transfers(trace) + anydesk_logs.extract_details(trace)
        unreadable = trace.unreadable
    elif path.name == "connection_trace.txt":
        events, unreadable = connection_logs.parse_connections(path, name)
        evidence.events += events
    elif path.name == "file_transfer_trace.txt":
        events, unreadable = connection_logs.parse_transfers(path, name)
        evidence.events += events
    if path.name in connection_logs.FILES and not connection_logs.read_lines(path):
        evidence.blank.append(f"evidence/anydesk/{name}")
    if unreadable:
        evidence.notes.append(f"{name}: {unreadable} lines were not understood and are not in the timeline")


def _file_dates(items: list[dict]) -> list[Event]:
    """The creation time of AnyDesk's own files shows that AnyDesk was present."""
    return [Event(parse_iso(item["created"]), f"AnyDesk file created: {item['path'].split('/')[-1]}",
                  f"File time {item['path'].removeprefix('evidence/')}", "presence", {"path": item["path"]})
            for item in items
            if item["path"].startswith(("evidence/anydesk/", "evidence/prefetch/original/")) and item.get("created")]
