"""Chain of custody: who handled the evidence, when, why and how.

custody.json is the program's own record. custody.xlsx shows the same data to people and is rebuilt on every change.
"""
from dataclasses import asdict
from pathlib import Path

from .package import Check, Item, read_json, write_json
from .times import iso, utc_now
from .xlsx import Sheet, write_xlsx

RECORD = "custody.json"
SPREADSHEET = "custody.xlsx"
FIELDS = {"no", "time", "person", "role", "action", "item", "location", "size", "sha256", "note"}  # of one entry


def create(case_dir: Path, header: dict, items: list[Item]) -> None:
    _save(case_dir, {"header": header, "entries": [], "items": [asdict(i) for i in items], "checks": []})


def load(case_dir: Path) -> dict:
    return read_json(case_dir / RECORD)


def add_entry(case_dir: Path, *, person: str, role: str, action: str, item: str, location: str,
              size: int | None, sha256: str, note: str = "") -> None:
    """Add one line. Older lines are never changed."""
    data = load(case_dir)
    data["entries"].append({"no": len(data["entries"]) + 1, "time": iso(utc_now()), "person": person, "role": role,
                            "action": action, "item": item, "location": location, "size": size,
                            "sha256": sha256, "note": note})
    _save(case_dir, data)


def set_checks(case_dir: Path, checks: list[Check]) -> None:
    data = load(case_dir)
    data["checks"] = [{"path": c.path, "expected": c.expected, "actual": c.actual, "match": c.match} for c in checks]
    _save(case_dir, data)


def _save(case_dir: Path, data: dict) -> None:
    write_json(case_dir / RECORD, data)
    try:
        write_xlsx(case_dir / SPREADSHEET, [_custody_sheet(data), _items_sheet(data), _checks_sheet(data)])
    except PermissionError:  # Excel locks an open file; custody.json is already saved
        print(f"  {SPREADSHEET} is open in another program. Close it; it will be updated with the next entry.")


def _custody_sheet(data: dict) -> Sheet:
    header = data["header"]
    rows = [["Chain of custody"],
            ["Case:", header.get("case", "")],
            ["Evidence:", header.get("evidence", "")],
            ["Computer:", header.get("computer", "")],
            ["Time:", f"UTC. Time zone of the computer: {header.get('time_zone', '')}"],
            ["Custodian:", header.get("custodian", "")],
            ["Note:", "This file is rebuilt by the program. Add entries with record_custody.py, not here."],
            [],
            ["No.", "Date", "Time", "Person", "Role", "Action", "Item (file)", "Location", "Size (bytes)", "SHA-256",
             "Note"]]
    for e in data["entries"]:
        rows.append([e["no"], e["time"][:10], e["time"][11:19], e["person"], e["role"], e["action"], e["item"],
                     e["location"], e["size"], e["sha256"], e["note"]])
    rows += [[], ["Handed over by:", "", "", "Signature:", "", "", "Date:"],
             ["Received by:", "", "", "Signature:", "", "", "Date:"]]
    return Sheet("Chain of custody", rows, [16, 12, 10, 20, 16, 22, 20, 30, 13, 68, 50], (1, 9))


def _items_sheet(data: dict) -> Sheet:
    rows = [["File", "Kind", "Source", "Size (bytes)", "SHA-256", "Acquired (UTC)", "Created (UTC)",
             "Modified (UTC)", "Method", "Made from", "SHA-256 of the original", "Note"]]
    for i in data["items"]:
        rows.append([i["path"], i["kind"], i["source"], i["size"], i["sha256"], i["acquired"], i["created"],
                     i["modified"], i["method"], i["derived_from"], i["derived_from_sha256"], i["note"]])
    return Sheet("Items", rows, [55, 12, 55, 13, 68, 21, 21, 21, 60, 50, 68, 40], (1,))


def _checks_sheet(data: dict) -> Sheet:
    rows = [["File", "SHA-256 at acquisition", "SHA-256 at verification", "Match"]]
    for c in data["checks"]:
        rows.append([c["path"], c["expected"], c["actual"], "yes" if c["match"] else "NO"])
    return Sheet("Integrity check", rows, [55, 68, 68, 8], (1,))
