"""Data shared by the parsers, the correlation, the checks and the report. All times are UTC."""
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Event:
    """One thing that happened, from any source.

    Kinds: session_start, session_end, connection, rejected (a refused request),
    detail (more about a connection), transfer, run (AnyDesk was started), presence (AnyDesk existed),
    logon, power, clock, service, log_cleared, application, browser.
    """
    time: datetime
    text: str
    source: str
    kind: str
    data: dict = field(default_factory=dict)
    precise: bool = True  # False: the source stores only minutes


@dataclass
class TraceLine:
    number: int
    time: datetime
    pid: int
    component: str
    message: str


@dataclass
class Trace:
    """One AnyDesk .trace log."""
    name: str
    lines: list[TraceLine]
    unreadable: int
    has_startup: bool


@dataclass
class Session:
    direction: str  # incoming or outgoing
    start: datetime
    end: datetime | None
    remote_id: str | None
    alias: str | None
    source: str
    number: int = 0
    remote_os: str | None = None
    remote_version: str | None = None
    accepted: str | None = None                              # how, as written in connection_trace.txt
    second_log: list[Event] = field(default_factory=list)    # the same session in AnyDesk's other log
    transfers: list[Event] = field(default_factory=list)
    confirmations: list[Event] = field(default_factory=list)  # independent of AnyDesk's logs
    ambiguous: bool = False                                  # overlaps another session


@dataclass
class Incident:
    """A window from the victim's statement. An open end is None."""
    label: str
    start: datetime | None
    end: datetime | None

    def contains(self, moment: datetime) -> bool:
        return (self.start is None or moment >= self.start) and (self.end is None or moment <= self.end)


@dataclass
class Flag:
    """A warning. 'innocent' is an explanation without any bad intent."""
    code: str
    level: str  # HIGH, MEDIUM or INFO
    title: str
    seen: str
    meaning: str
    innocent: str
    time: datetime | None = None


@dataclass
class Evidence:
    case: dict = field(default_factory=dict)
    items: list[dict] = field(default_factory=list)     # from the manifest
    skipped: list[dict] = field(default_factory=list)
    traces: dict[str, Trace] = field(default_factory=dict)
    sessions: list[Session] = field(default_factory=list)
    events: list[Event] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)      # problems met while reading
    blank: list[str] = field(default_factory=list)      # short AnyDesk logs without any text
