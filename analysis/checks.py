"""Consistency checks F1-F8. A flag says what was seen, what it may mean, and an innocent explanation."""
from collections import defaultdict
from datetime import datetime, timedelta

from common.times import parse_iso

from .correlate import TOLERANCE
from .model import Evidence, Flag, Incident

SESSION_LOG = "ad.trace"      # written by the program window; holds the sessions
SERVICE_LOG = "ad_svc.trace"  # written by the background service
FOLDERS = {"appdata": SESSION_LOG, "programdata": SERVICE_LOG}
SHORT_LOGS = ("connection_trace.txt", "file_transfer_trace.txt")
LOCAL_CODES = ("F3", "F4", "F5", "F6", "F8")  # tied to a moment, so they can lie outside the incident window
SILENCE = timedelta(hours=2)


def utc_text(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def run(evidence: Evidence, incidents: list[Incident], show=utc_text) -> list[Flag]:
    """'show' turns a time into text; the report passes one that uses the time zone of the examined computer."""
    flags = (empty_logs(evidence, show) + late_start(evidence, incidents, show) + time_backwards(evidence, show)
             + one_log_only(evidence, show) + no_end(evidence, show) + silence(evidence, show)
             + windows_log_cleared(evidence, show) + run_without_log(evidence, show))
    return sorted(flags, key=lambda f: (["HIGH", "MEDIUM", "INFO"].index(f.level), f.code))


def split(flags: list[Flag], incidents: list[Incident]) -> tuple[list[Flag], list[Flag]]:
    """Flags to print in full, and flags outside every incident window (only counted)."""
    shown, outside = [], []
    for flag in flags:
        is_far = flag.code in LOCAL_CODES and incidents and not any(i.contains(flag.time) for i in incidents)
        (outside if is_far else shown).append(flag)
    return shown, outside


def _anydesk_items(evidence: Evidence, folder: str) -> dict[str, dict]:
    start = f"evidence/anydesk/{folder}/"
    return {i["path"].removeprefix(start): i for i in evidence.items if i["path"].startswith(start)}


def _short(name: str) -> str:
    return name.split("/")[-1]


def empty_logs(evidence: Evidence, show) -> list[Flag]:
    folders = {folder: _anydesk_items(evidence, folder) for folder in FOLDERS}
    if any(folders.values()):
        found = [text for folder, files in folders.items() for text in _empty_or_missing(evidence, folder, files, show)]
    else:
        ran = any(e.kind in ("run", "presence") for e in evidence.events)
        found = ["no AnyDesk file was found, although other sources show that AnyDesk was on this computer"
                 ] if ran and not _not_collected(evidence, "") else []
    if not found:
        return []
    return [Flag("F1", "HIGH", "AnyDesk log missing or empty", "; ".join(found),
                 "The log was possibly wiped. If a modified time is shown, it is the possible time of the wipe.",
                 "AnyDesk was uninstalled, or reinstalled and not used since, or another Windows user used it.")]


def _empty_or_missing(evidence: Evidence, folder: str, files: dict[str, dict], show) -> list[str]:
    found = []
    main_log = FOLDERS[folder]
    # the portable version has no service, so it has no service log either
    expected = files and (main_log == SESSION_LOG or "service.conf" in files)
    if expected and main_log not in files and not _not_collected(evidence, main_log):
        found.append(f"{main_log} is missing although other AnyDesk files exist in the same folder")
    if folder == "appdata" and not files and any(e.source == "Registry UserAssist" for e in evidence.events):
        found.append("this user started AnyDesk, but has no AnyDesk folder")
    for name, item in files.items():
        trace = evidence.traces.get(f"{folder}/{name}")
        no_text = item["path"] in evidence.blank or (name == main_log and trace is not None and not trace.lines)
        if name in (main_log, *SHORT_LOGS) and (item["size"] == 0 or no_text):
            state = "is empty" if item["size"] == 0 else "has no readable line"
            found.append(f"{name} exists but {state}, last modified {show(parse_iso(item['modified']))}")
    return found


def _not_collected(evidence: Evidence, name: str) -> bool:
    """Was this log (or, without a name, any AnyDesk file) there, but could not be copied?"""
    endings = (name,) if name else (".trace", ".old", ".txt", ".conf")
    return any(s["source"] == "AnyDesk logs and settings" or s["source"].replace("\\", "/").split("/")[-1].endswith(endings)
               for s in evidence.skipped)


def late_start(evidence: Evidence, incidents: list[Incident], show) -> list[Flag]:
    flags = []
    for folder, main_log in FOLDERS.items():
        times = [line.time for name, trace in evidence.traces.items() if name.startswith(f"{folder}/{main_log}")
                 for line in trace.lines]
        created = [parse_iso(i["created"]) for i in _anydesk_items(evidence, folder).values() if i.get("created")]
        if not times or not created or min(times) - min(created) <= timedelta(hours=24):
            continue
        matters = any(i.start is None or i.start < min(times) for i in incidents)
        flags.append(Flag("F2", "MEDIUM" if matters else "INFO", "Log starts later than AnyDesk itself",
                          f"The first AnyDesk file in this folder is from {show(min(created))}, but {main_log} starts at "
                          f"{show(min(times))}."
                          + (" Part of the examined period is not covered by this log." if matters else ""),
                          "The older part was possibly deleted.",
                          "AnyDesk shortens its own logs (rotation).", min(times)))
    return flags


def time_backwards(evidence: Evidence, show) -> list[Flag]:
    flags = []
    for name, trace in evidence.traces.items():
        for before, line in zip(trace.lines, trace.lines[1:]):
            if line.time < before.time - timedelta(seconds=60):
                flags.append(Flag("F3", "HIGH", "Time goes backwards in a log",
                                  f"{_short(name)}: line {line.number} has the time {show(line.time)}, the line before it "
                                  f"{show(before.time)}.",
                                  "A line was possibly inserted or edited.",
                                  "The clock of the computer was corrected.", line.time))
    return flags


def one_log_only(evidence: Evidence, show) -> list[Flag]:
    connections = [e for e in evidence.events if e.kind == "connection" and e.data["direction"] == "incoming"]
    if not connections and not any(i["path"].endswith("connection_trace.txt") and i["size"] for i in evidence.items):
        return []  # there is no second log to compare with
    flags = []
    for session in evidence.sessions:
        if session.direction == "incoming" and not session.second_log:
            flags.append(Flag("F4", "MEDIUM", "Session is missing in connection_trace.txt",
                              f"Session S{session.number} ({show(session.start)}, ID {session.remote_id}) is in "
                              f"{_short(session.source)} but not in connection_trace.txt.",
                              "The entry was possibly deleted, or the session was added to the log.",
                              "The request was not accepted, so no connection was made.", session.start))
    matched = [id(e) for s in evidence.sessions for e in s.second_log]
    for event in connections:
        if id(event) not in matched and _covered(evidence, event.time):
            flags.append(Flag("F4", "MEDIUM", "Connection is missing in the session log",
                              f"connection_trace.txt records ID {event.data['remote_id']} at {show(event.time)}. {SESSION_LOG} "
                              "covers that time but has no such session.",
                              "Lines were possibly deleted from the session log.",
                              "Another Windows user was logged in; AnyDesk writes a separate log for each user.", event.time))
    return flags


def _covered(evidence: Evidence, moment: datetime) -> bool:
    """Is this time between the first and the last line of a session log?"""
    return any(SESSION_LOG in name and trace.lines and trace.lines[0].time <= moment <= trace.lines[-1].time
               for name, trace in evidence.traces.items())


def no_end(evidence: Evidence, show) -> list[Flag]:
    flags = []
    for session in evidence.sessions:
        trace = evidence.traces.get(session.source.split(":")[0])
        if session.end or not trace or trace.lines[-1].time - session.start <= timedelta(minutes=5):
            continue
        flags.append(Flag("F5", "MEDIUM", "Session without an end",
                          f"Session S{session.number} starts at {show(session.start)} and has no end, but the log goes on "
                          f"until {show(trace.lines[-1].time)}.",
                          "Lines were possibly deleted.", "The computer or AnyDesk was stopped suddenly.", session.start))
    return flags


def silence(evidence: Evidence, show) -> list[Flag]:
    """The service writes regularly while the computer is on. A long gap needs a reason, e.g. sleep."""
    system_log = [e.time for e in evidence.events if e.source.startswith("System log")]
    power = [e.time for e in evidence.events if e.kind == "power"]
    flags = []
    for name, trace in evidence.traces.items():
        if SERVICE_LOG not in name:
            continue
        for a, b in zip(trace.lines, trace.lines[1:]):
            if b.time - a.time <= SILENCE or a.pid != b.pid or any(a.time < p < b.time for p in power):
                continue  # short gap, service restarted, or the computer slept
            unknown = not system_log or min(system_log) > a.time
            flags.append(Flag("F6", "INFO" if unknown else "MEDIUM", "Long silence in the service log",
                              f"{_short(name)} has nothing between {show(a.time)} and {show(b.time)}"
                              + (". No Windows System events are available for that time, so sleep cannot be checked."
                                 if unknown else ", and Windows recorded no sleep or shutdown."),
                              "Lines were possibly deleted.", "The service had nothing to write.", a.time))
    return flags


def windows_log_cleared(evidence: Evidence, show) -> list[Flag]:
    groups = defaultdict(list)
    for event in evidence.events:
        if event.kind == "log_cleared":
            groups[event.source, event.time.date()].append(event.time)
    return [Flag("F7", "HIGH", "Windows event log was cleared",
                 f"{source}: {len(times)} time(s), first at {show(times[0])}.",
                 "Traces were possibly hidden.", "Routine maintenance by an administrator.", times[0])
            for (source, _), times in groups.items()]


def run_without_log(evidence: Evidence, show) -> list[Flag]:
    lines = [line.time for trace in evidence.traces.values() for line in trace.lines]
    return [Flag("F8", "MEDIUM", "AnyDesk ran, but its log is silent",
                 f"{event.source} shows a start at {show(event.time)}. {SESSION_LOG} covers that time, but no AnyDesk log has a "
                 "line near it.",
                 "Lines were possibly deleted.",
                 "Another copy or another user ran AnyDesk, or only a helper process started.", event.time)
            for event in evidence.events
            if event.kind == "run" and _covered(evidence, event.time)
            and not any(abs(event.time - moment) <= TOLERANCE for moment in lines)]
