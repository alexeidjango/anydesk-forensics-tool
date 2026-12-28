"""Connects the sources: which records belong to a session, and how good our time anchor is."""
from datetime import datetime, timedelta

from .model import Event, Evidence, Incident, Session

TOLERANCE = timedelta(minutes=2)   # AnyDesk writes with a delay, and its short logs store only minutes
NEAR = timedelta(minutes=30)       # context events are shown only this close to AnyDesk activity
SIGNS = ("presence", "run", "connection", "rejected", "transfer")  # AnyDesk was on the computer
CONTEXT = ("logon", "power", "clock", "service", "application", "browser")

ANCHORS = {
    1: "AnyDesk session logs (to the second; the end may be missing)",
    2: "AnyDesk connection or transfer log (to the minute, no end)",
    3: "Program start times only (AnyDesk ran; a connection is not shown)",
    4: "AnyDesk was present; only outer limits in time",
    5: "No evidence; only the window from the statement",
}


def last_moment(session: Session) -> datetime:
    return session.end or session.start


def confirm_sessions(evidence: Evidence) -> None:
    """Attach to every session the records that support it."""
    for event in evidence.events:
        if event.kind in ("connection", "rejected"):
            _attach_connection(evidence, event)
        elif event.kind == "transfer":
            _attach_transfer(evidence, event)
    for session in evidence.sessions:
        for event in evidence.events:
            near_start = abs(event.time - session.start) <= TOLERANCE
            if event.kind == "run" and near_start:
                session.confirmations.append(event)
        session.ambiguous = any(other is not session and other.start <= last_moment(session)
                                and session.start <= last_moment(other) for other in evidence.sessions)


def _is_during(event: Event, session: Session) -> bool:
    return session.start - TOLERANCE <= event.time <= last_moment(session) + TOLERANCE


def _attach_connection(evidence: Evidence, event: Event) -> None:
    """One line of connection_trace.txt belongs to one session: the closest one that has no line yet."""
    possible = [s for s in evidence.sessions if _is_during(event, s) and _same_connection(event, s)]
    possible = [s for s in possible if not s.second_log] or possible
    if possible:
        session = min(possible, key=lambda s: abs(s.start - event.time))
        session.second_log.append(event)
        session.accepted = event.data["accepted"]


def _attach_transfer(evidence: Evidence, event: Event) -> None:
    """Prefer the sessions that were open at that time; otherwise take the closest one within the tolerance."""
    inside = [s for s in evidence.sessions
              if s.start.replace(second=0, microsecond=0) <= event.time <= max(last_moment(s), _open_until(evidence, s))]
    near = [s for s in evidence.sessions if _is_during(event, s)]
    closest = [min(near, key=lambda s: min(abs(s.start - event.time), abs(last_moment(s) - event.time)))] if near else []
    for session in inside or closest:
        session.transfers.append(event)


def _open_until(evidence: Evidence, session: Session) -> datetime:
    """A session without a recorded end can last until the next session or until its log stops."""
    trace = evidence.traces.get(session.source.split(":")[0])
    if session.end or not trace or not trace.lines:
        return session.start
    return min([trace.lines[-1].time] + [s.start for s in evidence.sessions if s.start > session.start])


def _same_connection(event: Event, session: Session) -> bool:
    return event.data["remote_id"] == session.remote_id and event.data["direction"] == session.direction


def position(session: Session, incident: Incident) -> str:
    """Where the session lies compared with the incident window."""
    start_in, end_in = incident.contains(session.start), incident.contains(last_moment(session))
    if start_in and end_in:
        return "inside"
    covers_window = (incident.start and incident.end
                     and session.start < incident.start and last_moment(session) > incident.end)
    return "overlapping" if start_in or end_in or covers_window else "outside"


def in_window(evidence: Evidence, incident: Incident, *kinds: str) -> list[Event]:
    return [e for e in evidence.events if e.kind in kinds and incident.contains(e.time)]


def anchor_level(evidence: Evidence, incident: Incident) -> int:
    """The best source for placing AnyDesk activity inside the window: 1 is the best, 5 means none."""
    if any(position(s, incident) != "outside" for s in evidence.sessions):
        return 1
    if in_window(evidence, incident, "connection", "rejected", "transfer"):
        return 2
    if in_window(evidence, incident, "run"):
        return 3
    if any(e.kind in SIGNS for e in evidence.events) or evidence.sessions:
        return 4
    return 5


def visible(event: Event, incidents: list[Incident]) -> bool:
    """Browser history outside the windows is private and is not shown, unless it is about AnyDesk."""
    return event.kind != "browser" or event.data["related"] or any(i.contains(event.time) for i in incidents)


def id_note(evidence: Evidence, remote_id: str | None) -> str:
    """What the operator told us about this AnyDesk ID."""
    scope = evidence.case.get("scope", {})
    if remote_id in scope.get("known_ids", {}):
        return f"declared known by the operator: {scope['known_ids'][remote_id]}"
    if remote_id in scope.get("suspected_ids", []):
        return "suspected by the operator"
    return ""


def session_events(evidence: Evidence) -> list[Event]:
    events = []
    for s in evidence.sessions:
        data = {"session": s.number}
        name = f"S{s.number}"
        events.append(Event(s.start, f"{name} {s.direction} session, ID {s.remote_id or 'unknown'}", s.source,
                            "session_start", data))
        if s.end:
            events.append(Event(s.end, f"{name} session ended", s.source.split(":")[0], "session_end", data))
    return events


def full_timeline(evidence: Evidence, incidents: list[Incident]) -> list[Event]:
    events = [e for e in evidence.events if visible(e, incidents)] + session_events(evidence)
    return sorted(events, key=lambda e: e.time)


def without_noise(events: list[Event]) -> tuple[list[Event], int]:
    """Keeps AnyDesk events, and Windows or browser events close to them. Also returns how many were left out."""
    activity = [e.time for e in events if e.kind not in CONTEXT or e.data.get("related")]
    shown = [e for e in events if e.kind not in CONTEXT or e.data.get("related")
             or any(abs(e.time - moment) <= NEAR for moment in activity)]
    return shown, len(events) - len(shown)


def csv_timeline(evidence: Evidence, incidents: list[Incident]) -> tuple[list[Event], int]:
    """Events for timeline.csv: the whole recorded period, not only the incident windows."""
    return without_noise(full_timeline(evidence, incidents))


def window_timeline(evidence: Evidence, incident: Incident, windows: list[Incident]) -> tuple[list[Event], int]:
    """Events for the report: only those inside one incident window."""
    return without_noise([e for e in full_timeline(evidence, windows) if incident.contains(e.time)])
