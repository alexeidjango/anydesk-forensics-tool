"""Replaces personal data in the output, so that a real case can be shown to others."""
import re

from .browser import is_anydesk
from .eventlogs import is_person
from .model import Evidence, Incident

URL = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://\S+|(?<=Visited )\S+")
PROFILE = re.compile(r"(\\Users\\)(?:[^\\/:*?\"<>|\n]+(?=\\)|[^\\\s]+)", re.I)  # a profile name can contain spaces
SID = re.compile(r"S-1-5-21[-\d]+")
OWN_WORDS = ("known", "user", "unknown", "incoming", "outgoing", "anydesk", "anydesk.exe")  # the report itself uses them
IP = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")
IPV6 = re.compile(r"(?<![\w:])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:)+(?::[0-9a-f]{1,4})+)(?![\w:])", re.I)
LONG_NUMBER = re.compile(r"\b\d{9,10}\b")  # any AnyDesk ID that is left


class Masker:
    def __init__(self, evidence: Evidence):
        self.replacements: dict[str, str] = {}
        ids, aliases, accounts, texts = [], [], [], []
        for session in evidence.sessions:
            ids.append(session.remote_id)
            aliases.append(session.alias)
        for event in evidence.events:
            data = event.data
            if event.kind in ("connection", "rejected"):
                ids.append(data["remote_id"])
                aliases.append(data["alias"])
            elif event.kind == "logon":
                accounts += [data.get(k, "") for k in ("TargetUserName", "SubjectUserName") if is_person(data.get(k, ""))]
            elif event.kind == "transfer":
                texts.append(data.get("file") or event.text.removeprefix("File transfer: "))
            elif event.kind == "browser":
                texts.append(data.get("file"))  # page titles are never written to the output
        scope = evidence.case.get("scope", {})
        ids += [*scope.get("known_ids", {}), *scope.get("suspected_ids", [])]
        aliases += scope.get("known_ids", {}).values()
        accounts = [scope.get("user", {}).get("name"), *scope.get("other_users", []), *accounts]
        self._add(ids, "ID")
        self._add(aliases, "ALIAS")
        self._add(accounts, "ACCOUNT")
        self._add([evidence.case.get("system", {}).get("computer")], "COMPUTER")
        self._add(texts, "DETAILS")
        # longer values first, so that a short one does not damage a longer one
        self.order = sorted(self.replacements, key=len, reverse=True)

    def _add(self, values, label: str) -> None:
        number = 0
        for value in values:
            if value and value != "-" and value not in self.replacements and value.lower() not in OWN_WORDS:
                number += 1
                self.replacements[value] = f"{label}-{number}"

    def apply(self, text: str) -> str:
        for value in self.order:
            if value in text:
                text = re.sub(rf"(?<!\w){re.escape(value)}(?!\w)", self.replacements[value], text)
        text = URL.sub(lambda m: re.split(r"[?#]", m.group())[0] if is_anydesk(m.group()) else "<address>", text)
        text = SID.sub("<sid>", PROFILE.sub(r"\1<account>", text))
        return LONG_NUMBER.sub("ID-?", IP.sub("<ip>", IPV6.sub("<ip>", text)))


def hide_people(case: dict, incidents: list[Incident], entries: list[dict]) -> None:
    """Free text about people cannot be recognised by a pattern, so these fields are replaced completely."""
    for field in ("operator", "role", "organisation", "device", "reason", "authorisation", "storage"):
        case["case"][field] = "<hidden>"
    for number, incident in enumerate(incidents, 1):
        incident.label = f"Incident {number}"
    for entry in entries:
        entry.update(person="<hidden>", role="<hidden>", location="<hidden>")
