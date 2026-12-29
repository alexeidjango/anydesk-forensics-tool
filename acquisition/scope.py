"""What the operator asked for. The wizard fills it in, the collectors read it."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from common.times import utc_now

NOT_ANYDESK = "left out on purpose (option --anydesk-only)"  # reason written next to every such source
MARGIN = timedelta(days=1)          # events just before and after the incident are kept too
DEFAULT_SPAN = timedelta(days=30)   # used when the start of the incident is unknown


@dataclass
class UserProfile:
    name: str
    sid: str
    path: Path


@dataclass
class Incident:
    """A suspected incident. Either end may be None (open)."""
    label: str
    start: datetime | None
    end: datetime | None


@dataclass
class Scope:
    user: UserProfile
    incidents: list[Incident]
    known_ids: dict[str, str]   # AnyDesk ID -> who the victim says it is
    suspected_ids: list[str]
    elevated: bool              # are we running as administrator?
    other_users: list[str] = field(default_factory=list)  # they have an AnyDesk folder too, but were not chosen
    anydesk_only: bool = False  # leave out private sources that are not about AnyDesk

    def event_interval(self) -> tuple[datetime, datetime]:
        """One interval that covers all incidents. It limits only the noisy Windows events."""
        starts = [i.start for i in self.incidents]
        ends = [i.end for i in self.incidents]
        end = utc_now() if not ends or None in ends else max(ends)
        if starts and None not in starts:
            start = min(starts)
        else:
            start = min([s for s in starts if s] + [end - DEFAULT_SPAN])
        return start - MARGIN, end + MARGIN
