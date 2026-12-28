"""Prefetch: how many times AnyDesk ran, and the last eight start times."""
import struct
from datetime import datetime
from pathlib import Path

from common.times import from_filetime

from .model import Event

VERSIONS = (26, 30, 31)  # Windows 8, 10 and 11


def read_header(data: bytes) -> tuple[str, int, list[datetime]]:
    """Program name, run count, run times (newest first). The positions are fixed by the file format."""
    if len(data) < 0xD4 or data[4:8] != b"SCCA":
        raise ValueError("not a prefetch file")
    version = struct.unpack_from("<I", data, 0)[0]
    if version not in VERSIONS:
        raise ValueError(f"prefetch version {version} is not supported")
    name = data[16:76].decode("utf-16-le", errors="replace").split("\x00")[0]
    times = [from_filetime(value) for value in struct.unpack_from("<8Q", data, 0x80)]
    # newer files have a shorter header, so the run count sits 8 bytes earlier
    header_end = struct.unpack_from("<I", data, 0x54)[0]
    count = struct.unpack_from("<I", data, 0xD0 if header_end == 0x130 else 0xC8)[0]
    return name, count, [t for t in times if t]


def parse(path: Path) -> list[Event]:
    name, count, times = read_header(path.read_bytes())
    source = f"Prefetch {path.name.removesuffix('.bin')}"
    return [Event(time, f"Program started: {name} (run count {count})", source, "run", {"run_count": count})
            for time in times]
