"""Findings (what the records say) and possible explanations from a fixed list.

The tool does not choose between the explanations. The conclusion is written by a person.
"""
from dataclasses import dataclass

from .checks import utc_text
from .correlate import SIGNS, id_note, in_window, last_moment, position
from .model import Event, Evidence, Incident, Session

INCOMING = [
    ("The user knowingly let a known person in.", "Ask the user, and find out who owns the ID."),
    ("The user was talked into accepting the connection.", "Phone records, messages and the user's statement."),
    ("Somebody at the computer accepted instead of the user.", "Who had physical access at that time; Windows logons."),
]
OUTGOING = [
    ("The user connected to another computer for work.", "Ask the user, and find out who owns the ID."),
    ("Somebody else used this computer.", "Who had physical access at that time; Windows logons."),
]
REJECTED = [
    ("Somebody tried to connect and was refused.", "Ask the user, and find out who owns the ID."),
    ("A later request from the same person was accepted.", "Compare with the other sessions and the user's statement."),
]
TRANSFER = [
    ("The user expected the file.", "Ask the user what was agreed."),
    ("Data was taken or a harmful file was left.", "Find the file on the disk, its hash and its use."),
]
NO_SESSION = [
    ("The session was short or was refused, so little was written.", "Compare with the user's statement."),
    ("The session log was changed or replaced.", "See the warnings; examine a disk image for deleted versions."),
]
ONLY_RAN = [
    ("The user opened AnyDesk and nobody connected.", "Ask the user."),
    ("Somebody connected, but the logs that would show it are gone.", "See the warnings; ask AnyDesk or the network provider."),
]
ONLY_PRESENT = [
    ("AnyDesk was installed for normal support and not used then.", "Ask who installed it and why."),
    ("It was used, but the traces are gone.", "See the warnings; examine a disk image and memory."),
]
NOTHING = [
    ("AnyDesk was not used on this computer in that period.", "Check the time in the statement and other computers."),
    ("The traces were removed, or another program was used.", "See the skipped sources; look for other remote access programs."),
]


@dataclass
class Finding:
    text: str
    sources: list[str]
    confirmation: str
    explanations: list[tuple[str, str]]  # explanation, how to check it


def build(evidence: Evidence, incident: Incident, show=utc_text) -> list[Finding]:
    findings = []
    sessions = [s for s in evidence.sessions if position(s, incident) != "outside"]
    for session in sessions:
        findings.append(_session(evidence, session, show))
        if session.transfers:
            findings.append(_transfers(evidence, session))
    attached = [id(e) for s in evidence.sessions for e in s.second_log + s.transfers + s.confirmations]
    loose = [e for e in in_window(evidence, incident, "connection", "transfer") if id(e) not in attached]
    refused = [e for e in in_window(evidence, incident, "rejected") if id(e) not in attached]
    findings += [Finding(f"A connection or transfer is recorded at {show(event.time)}, without a matching session: "
                         f"{event.text}.", [event.source], "None.", NO_SESSION) for event in loose]
    findings += [Finding(f"A rejected connection request is recorded at {show(event.time)}: {event.text}.",
                         [event.source], "None.", REJECTED) for event in refused]
    runs = [e for e in in_window(evidence, incident, "run") if id(e) not in attached]
    if runs:
        findings.append(_runs(runs, show))
    if not findings:
        findings.append(_nothing(evidence, show))
    return findings


def _session(evidence: Evidence, session: Session, show) -> Finding:
    end = f"to {show(session.end)}" if session.end else "with no recorded end"
    note = id_note(evidence, session.remote_id)
    text = (f"S{session.number}: the logs record an {session.direction} session with ID {session.remote_id or 'unknown'}"
            f"{f' ({note})' if note else ''}, from {show(session.start)} {end}.")
    explanations = INCOMING if session.direction == "incoming" else OUTGOING
    if session.accepted and session.accepted.upper() == "REJECTED":
        text += " The request was rejected."
        explanations = REJECTED
    elif session.accepted:
        text += f" Accepted by: {session.accepted}."
    if session.ambiguous:
        text += " Another session overlaps it, so events in that time cannot be assigned to one of them."
    if session.confirmations:
        confirmation = "Independent: " + ", ".join(sorted({e.source for e in session.confirmations})) + "."
    else:
        confirmation = "No independent confirmation outside AnyDesk's own logs."
    sources = [session.source] + [e.source for e in session.second_log]
    return Finding(text, sources, confirmation, explanations)


def _transfers(evidence: Evidence, session: Session) -> Finding:
    first_minute = session.start.replace(second=0, microsecond=0)  # the transfer log stores only minutes
    during = all(first_minute <= e.time <= last_moment(session) for e in session.transfers)
    shared = any(e is other for s in evidence.sessions if s is not session for other in s.transfers for e in session.transfers)
    names = {way: sorted({e.data["file"] for e in session.transfers if e.data.get("direction") == way})
             for way in ("received", "sent")}
    parts = [f"Files {way}: {', '.join(files)}." for way, files in names.items() if files]
    if shared:
        parts.append("Some of these records fit another session too.")
    return Finding(f"During {'' if during else 'or close to '}S{session.number}, {len(session.transfers)} file transfer "
                   "record(s) were written. "
                   + " ".join(parts + ["'Received' means: came to the examined computer."] if parts else []),
                   sorted({e.source for e in session.transfers}),
                   "The records show a transfer, not whether a file was opened or used.", TRANSFER)


def _runs(runs: list[Event], show) -> Finding:
    times = ", ".join(sorted({show(e.time) for e in runs}))
    return Finding(f"AnyDesk ran at: {times}. This alone does not show that anyone was connected.",
                   sorted({e.source for e in runs}), "None.", ONLY_RAN)


def _nothing(evidence: Evidence, show) -> Finding:
    signs = [e for e in evidence.events if e.kind in SIGNS]
    if signs:
        return Finding(f"AnyDesk was present on the computer (first sign {show(signs[0].time)}, last sign "
                       f"{show(signs[-1].time)}), but no activity is recorded in this window.",
                       sorted({e.source for e in (signs[0], signs[-1])}), "None.", ONLY_PRESENT)
    return Finding("No record of AnyDesk was found in the collected sources.", ["all collected sources"], "None.", NOTHING)
