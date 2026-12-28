"""Questions for the operator. Wrong input is explained and asked again.

Every function gets 'read', normally the built-in input(). Tests and rehearsals pass prepared answers instead.
"""
import os
import re
from datetime import datetime, timedelta
from pathlib import Path

from .scope import Incident, UserProfile

TIME_FORM = re.compile(r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?")

CASE_QUESTIONS = [
    ("number", "Case number (letters, digits, - _ .)"),
    ("operator", "Your name"),
    ("role", "Your role"),
    ("organisation", "Organisation"),
    ("device", "Device (description, serial number)"),
    ("reason", "Reason for the acquisition"),
    ("authorisation", "Who authorised it"),
    ("storage", "Where the package will be stored (e.g. USB drive label)"),
]


def ask(prompt: str, read=input, check=lambda text: text != "", problem="An answer is needed.") -> str:
    while True:
        answer = read(f"  {prompt}: ").strip()
        if check(answer):
            return answer
        print(f"    {problem}")


def ask_yes(prompt: str, read=input) -> bool:
    answer = ask(f"{prompt} (yes/no)", read, lambda t: t.lower() in ("yes", "no"), "Please type yes or no.")
    return answer.lower() == "yes"


def ask_case(read=input) -> dict:
    case = {}
    for key, prompt in CASE_QUESTIONS:
        if key == "number":
            case[key] = ask(prompt, read, lambda t: bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]", t)),
                            "Use only letters, digits and - _ . (at least two characters).")
        else:
            case[key] = ask(prompt, read)
    return case


def parse_time(text: str, end_of_day: bool = False) -> datetime:
    """ISO date, with or without time, in the local time of this computer."""
    if not TIME_FORM.fullmatch(text):
        raise ValueError(text)
    moment = datetime.fromisoformat(text)
    if len(text) == 10 and end_of_day:
        moment += timedelta(hours=23, minutes=59, seconds=59)
    return moment.astimezone()


def ask_time(prompt: str, end_of_day: bool, read=input) -> datetime | None:
    while True:
        text = read(f"  {prompt}: ").strip()
        if not text:
            return None
        try:
            return parse_time(text, end_of_day)
        except ValueError:
            print("    Use 2026-12-20 or 2026-12-20 15:00, or press Enter to leave it open.")


def ask_clock(read=input) -> dict:
    """Compare the clock of this computer with a reference, e.g. a phone."""
    reference = ask_time("Time on a reference clock now (YYYY-MM-DD HH:MM:SS, Enter to skip)", False, read)
    system = datetime.now().astimezone()
    if reference is None:
        return {"checked": False}
    return {"checked": True, "reference": reference.isoformat(), "system": system.isoformat(timespec="seconds"),
            "system_ahead_seconds": round((system - reference).total_seconds())}


def ask_user(users: list[UserProfile], read=input) -> UserProfile:
    for n, user in enumerate(users, 1):
        print(f"    {n}. {user.name}  ({user.path})")
    allowed = [str(n) for n in range(1, len(users) + 1)]
    return users[int(ask("Windows user to examine (number)", read, lambda t: t in allowed, "Type one of the numbers.")) - 1]


def ask_incidents(read=input) -> list[Incident]:
    print("  Suspected incidents, one by one. Times are in the local time of this computer.")
    print("  Format: 2026-12-20 or 2026-12-20 15:00. Press Enter to leave an end open.")
    incidents = []
    while True:
        label = read(f"  Incident {len(incidents) + 1}, short name (Enter = no more): ").strip()
        if not label:
            return incidents
        while True:
            start = ask_time("From", False, read)
            end = ask_time("To", True, read)
            if start and end and end < start:
                print("    'To' is before 'From'. Please enter both again.")
                continue
            break
        incidents.append(Incident(label, start, end))


def clean_id(text: str) -> str:
    """AnyDesk shows IDs with spaces; the logs have none."""
    return "".join(text.split())


def parse_ids(text: str) -> list[str]:
    return [clean_id(part) for part in text.split(",") if part.strip()]


def parse_known(text: str) -> dict[str, str]:
    """'111 222 333=IT support; 444 555 666=Accountant' -> ID and description."""
    known = {}
    for part in text.split(";"):
        number, _, label = part.partition("=")
        if number.strip():
            known[clean_id(number)] = label.strip() or "known"
    return known


def on_system_drive(folder: Path) -> bool:
    return folder.resolve().drive.lower() == os.environ.get("SystemDrive", "C:").lower()
