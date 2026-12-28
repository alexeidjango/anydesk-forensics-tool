"""AnyDesk trace logs (ad.trace, ad_svc.trace): lines and sessions. AnyDesk writes these times in UTC."""
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .model import Event, Session, Trace, TraceLine

# level, date and time, process, pid, thread, sometimes one more number, component - message
LINE = re.compile(r"^\s*(?:info|auth|warning|error|debug|fatal)\s+(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3})"
                  r"\s+\S+\s+(\d+)\s+\d+(?:\s+\d+)?\s+(\S+) - (.*)$")
CUT_LINE = re.compile(r"^\s*\w+\s+\d{4}-\d{2}")  # starts like a log line, but the rest is missing or damaged
DECORATION = re.compile(r"^[\s*]*$|^\s*\d+ times: ")  # banners, and "the last line was repeated 9 times"
STARTUP = "* AnyDesk Windows Startup *"
INCOMING = re.compile(r"Incoming session request: (.*) \((\d+)\)\s*$")
OUTGOING = re.compile(r'Connecting to "(\d+)"|Sending a connection request for address (\d+)')
TRANSFER = re.compile(r"preparing files|(download|upload)(ing|ed)? (of )?files?\b"
                      r"|^download (started|finished)|file transfer (started|finished|completed?)|(sending|receiving|transferring) files?\b", re.I)
SESSION_PARTS = ("app.backend_session", "app.frontend_session")  # incoming, outgoing
LOGGED_IN = re.compile(r"Logged in from (\S+):\d+ on relay")
ACCEPTED = "Authenticated by local user."
NEAR = timedelta(seconds=60)


def parse_trace(path: Path, name: str) -> Trace:
    trace = Trace(name, [], 0, False)
    for number, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if DECORATION.match(raw):
            continue
        match = LINE.match(raw)
        if not match:
            if trace.lines and raw.startswith((" ", "\t")) and not CUT_LINE.match(raw):  # a long message continues on the next line
                trace.lines[-1].message += " " + raw.strip()
            else:
                trace.unreadable += 1
            continue
        time, pid, component, message = match.groups()
        try:
            moment = datetime.strptime(time, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=timezone.utc)
        except ValueError:  # an impossible date, e.g. month 13
            trace.unreadable += 1
            continue
        trace.lines.append(TraceLine(number, moment, int(pid), component, message.strip()))
        trace.has_startup = trace.has_startup or message.strip() == STARTUP
    return trace


def extract_sessions(trace: Trace, open_sessions: dict[int, Session] | None = None) -> list[Session]:
    """A session belongs to one AnyDesk process, so lines are connected through the process number (pid).

    'open_sessions' carries sessions over from the older part of the same log (.trace.old).
    """
    sessions: list[Session] = []
    open_sessions = {} if open_sessions is None else open_sessions
    called: list[tuple[datetime, str]] = []  # IDs this computer tried to reach
    for line in trace.lines:
        outgoing = OUTGOING.search(line.message)
        if outgoing:
            called.append((line.time, outgoing.group(1) or outgoing.group(2)))
        if line.component not in SESSION_PARTS:
            continue
        incoming = INCOMING.search(line.message)
        source = f"{trace.name}:{line.number}"
        if incoming:
            session = Session("incoming", line.time, None, incoming.group(2), incoming.group(1).strip() or None, source)
        elif line.component == "app.frontend_session" and line.message == "Requesting session.":
            session = Session("outgoing", line.time, None, None, None, source)
        else:
            if line.pid in open_sessions:
                _add_detail(open_sessions, line)
            continue
        sessions.append(session)
        open_sessions[line.pid] = session
    for session in sessions:
        if session.direction == "outgoing":
            near = [(abs(time - session.start), number) for time, number in called if abs(time - session.start) <= NEAR]
            session.remote_id = min(near)[1] if near else None
    return sessions


def _add_detail(open_sessions: dict[int, Session], line: TraceLine) -> None:
    session = open_sessions[line.pid]
    if line.message.startswith("Remote OS:"):
        session.remote_os = line.message.removeprefix("Remote OS:").split(",")[0].strip()
    elif line.message.startswith("Remote version:"):
        session.remote_version = line.message.removeprefix("Remote version:").strip()
    elif line.message == "Session stopped.":
        session.end = line.time
        del open_sessions[line.pid]


def extract_details(trace: Trace) -> list[Event]:
    """More facts about a connection: address of the other side, moment of acceptance, use of the clipboard."""
    events = []
    for line in trace.lines:
        source = f"{trace.name}:{line.number}"
        address = LOGGED_IN.search(line.message)
        if address and line.component == "anynet.any_socket":
            events.append(Event(line.time, f"The other side logged in from {address.group(1)} (as seen by the AnyDesk server)",
                                source, "detail"))
        elif line.component == "app.session" and line.message.endswith(ACCEPTED):
            events.append(Event(line.time, "Connection accepted by the local user", source, "detail"))
        elif line.component == "app.ctrl_clip_comp" and line.message.startswith("Got a text offer"):
            events.append(Event(line.time, "Clipboard text was offered (this does not show that it was pasted)", source, "detail"))
    return events


def extract_transfers(trace: Trace) -> list[Event]:
    """Lines that clearly speak about files being sent or received."""
    return [Event(line.time, f"File transfer: {line.message}", f"{trace.name}:{line.number}", "transfer")
            for line in trace.lines
            if line.component.startswith("app.") and "permissions" not in line.message
            and TRANSFER.search(line.message)]
