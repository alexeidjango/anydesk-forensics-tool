"""Registry export: traces that AnyDesk was installed, and UserAssist (programs the user started)."""
import codecs
import struct
from pathlib import Path

from common.package import read_json
from common.times import from_filetime, parse_iso

from .model import Event


def parse(path: Path) -> list[Event]:
    events = []
    for key, content in read_json(path).items():
        if not content["found"]:
            continue
        if "UserAssist" in key:
            events += _user_assist(content["values"])
        elif key.endswith("AnyDesk"):
            if content["last_write"]:
                events.append(Event(parse_iso(content["last_write"]), "Registry key of AnyDesk last changed",
                                    f"Registry {key}", "presence"))
        else:
            for name, value in content["values"].items():
                if "anydesk" in f"{name} {value['data']}".lower():
                    events.append(Event(parse_iso(content["last_write"]), f"AnyDesk starts with Windows ({name})",
                                        f"Registry {key}", "presence"))
    return events


def _user_assist(values: dict) -> list[Event]:
    """Names are written in ROT13. The count is at byte 4 and the last start time at byte 60."""
    events = []
    for name, value in values.items():
        program = codecs.decode(name, "rot13")
        if "anydesk" not in program.lower():
            continue
        data = bytes.fromhex(value["data"])
        if len(data) < 68:
            continue
        count, last = struct.unpack_from("<I", data, 4)[0], from_filetime(struct.unpack_from("<Q", data, 60)[0])
        if last:
            events.append(Event(last, f"User started {program} (recorded {count} times)", "Registry UserAssist", "run"))
    return events
