"""Windows event logs: the full .evtx file, plus the relevant events as XML.

The XML is made from the saved .evtx file, not from the running system, so the step can be repeated.
Events are chosen by provider AND number, because different programs use the same numbers.
"""
from datetime import datetime

AUDIT = "Microsoft-Windows-Security-Auditing"
EVENTLOG = "Microsoft-Windows-Eventlog"

# (provider, event numbers, only around the incident?)
EVENTS = {
    "Security": [
        (AUDIT, (4624, 4625, 4672, 4688), True),    # logon, failed logon, admin rights, process start
        (EVENTLOG, (1102,), False),                 # Security log cleared
    ],
    "System": [
        ("Service Control Manager", (7045,), False),               # service installed
        (EVENTLOG, (104,), False),                                 # log cleared
        ("Microsoft-Windows-Power-Troubleshooter", (1,), False),   # wake
        ("Microsoft-Windows-Kernel-Power", (42, 107, 506, 507), False),  # sleep, wake
        ("EventLog", (6005, 6006, 6008), False),                   # start, shutdown, unexpected shutdown
        ("Microsoft-Windows-Kernel-General", (1,), False),         # clock changed
    ],
}


def _between(start: datetime, end: datetime) -> str:
    form = "%Y-%m-%dT%H:%M:%S.000Z"
    return f"TimeCreated[@SystemTime>='{start.strftime(form)}' and @SystemTime<='{end.strftime(form)}']"


def build_query(log: str, start: datetime, end: datetime) -> str:
    """The filter in the XPath form that wevtutil understands."""
    if log == "Application":
        return f"*[System[(Level>=1 and Level<=3) and {_between(start, end)}]]"  # critical, error, warning
    groups = []
    for provider, numbers, limited in EVENTS[log]:
        ids = " or ".join(f"EventID={n}" for n in numbers)
        limit = f" and {_between(start, end)}" if limited else ""
        groups.append(f"(Provider[@Name='{provider}'] and ({ids}){limit})")
    return f"*[System[{' or '.join(groups)}]]"


def collect(recorder, scope) -> None:
    start, end = scope.event_interval()
    for log in ("Security", "System", "Application"):
        if log == "Security" and not scope.elevated:
            recorder.skip("Security event log", "administrator rights are needed")
            continue
        original = recorder.run_to_file(["wevtutil", "epl", log], f"evidence/eventlogs/original/{log}.evtx",
                                        f"{log} event log")
        if original is None:
            continue
        command = ["wevtutil", "qe", str(recorder.staging / original.path), "/lf:true", "/f:xml", "/uni:true",
                   f"/q:{build_query(log, start, end)}"]
        recorder.run_and_save(command, f"evidence/eventlogs/derived/{log}.xml", f"{log} event log", original,
                              ("<Events>", "</Events>"))
