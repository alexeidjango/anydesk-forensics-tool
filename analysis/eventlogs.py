"""Windows events from the exported XML. An event is recognised by provider AND number, never by number alone."""
import xml.etree.ElementTree as ET
from pathlib import Path

from common.times import parse_iso

from .model import Event

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
AUDIT = "Microsoft-Windows-Security-Auditing"
EVENTLOG = "Microsoft-Windows-Eventlog"
SCM = "Service Control Manager"

SIMPLE = {
    (EVENTLOG, 1102): ("log_cleared", "Windows Security log was cleared"),
    (EVENTLOG, 104): ("log_cleared", "A Windows event log was cleared"),
    ("Microsoft-Windows-Power-Troubleshooter", 1): ("power", "Computer woke up"),
    ("Microsoft-Windows-Kernel-Power", 42): ("power", "Computer went to sleep"),
    ("Microsoft-Windows-Kernel-Power", 107): ("power", "Computer resumed from sleep"),
    ("Microsoft-Windows-Kernel-Power", 506): ("power", "Computer went to standby"),
    ("Microsoft-Windows-Kernel-Power", 507): ("power", "Computer left standby"),
    ("EventLog", 6005): ("power", "Windows started"),
    ("EventLog", 6006): ("power", "Windows was shut down"),
    ("EventLog", 6008): ("power", "The previous shutdown was unexpected"),
    ("Microsoft-Windows-Kernel-General", 1): ("clock", "System clock was changed"),
}
SERVICE_SIDS = ("S-1-5-18", "S-1-5-19", "S-1-5-20")  # the names of these accounts depend on the language of Windows
SERVICE_ACCOUNTS = ("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON", "-", "")


def is_person(account: str) -> bool:
    return not (account.upper() in SERVICE_ACCOUNTS or account.endswith("$")
                or account.upper().startswith(("DWM-", "UMFD-")))


def parse(path: Path, log: str) -> list[Event]:
    events = []
    for element in ET.parse(path).getroot().iter(f"{NS}Event"):
        system = element.find(f"{NS}System")
        provider = system.find(f"{NS}Provider").get("Name")
        number = int(system.find(f"{NS}EventID").text)
        time = parse_iso(system.find(f"{NS}TimeCreated").get("SystemTime"))
        data = {d.get("Name") or f"value{n}": d.text or "" for n, d in enumerate(element.iter(f"{NS}Data"))}
        described = _describe(log, provider, number, data)
        if described:
            kind, text = described
            events.append(Event(time, text, f"{log} log, event {number}", kind, data))
    return events


def _describe(log: str, provider: str, number: int, data: dict) -> tuple[str, str] | None:
    """Kind and text of an event, or None if it is not interesting."""
    if (provider, number) in SIMPLE:
        return SIMPLE[provider, number]
    if (provider, number) == (SCM, 7045):
        name = data.get("ServiceName", "?")
        is_anydesk = "anydesk" in (name + data.get("ImagePath", "")).lower()
        return ("presence" if is_anydesk else "service"), f"Service installed: {name}"
    if provider == AUDIT and number == 4688:
        program = data.get("NewProcessName", "")
        return ("run", f"Process started: {program}") if "anydesk" in program.lower() else None
    if provider == AUDIT and number in (4624, 4625, 4672):
        account = data.get("TargetUserName") or data.get("SubjectUserName") or ""
        if not is_person(account) or (data.get("TargetUserSid") or data.get("SubjectUserSid")) in SERVICE_SIDS:
            return None
        action = {4624: "Logon", 4625: "FAILED logon", 4672: "Logon with administrator rights"}[number]
        return "logon", f"{action}: {account}" + (f" (type {data['LogonType']})" if "LogonType" in data else "")
    if log == "Application":
        return "application", f"{provider}: warning or error {number}"
    return None
