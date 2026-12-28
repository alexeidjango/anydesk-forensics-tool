"""Writes the analysis report (plain text) and the timeline (CSV)."""
import csv
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from common import VERSION
from common.package import Verification

from . import checks, correlate, findings
from .model import Evidence, Incident, Session

LINE = "-" * 110
REMINDER = """   Written by the investigator, not by the tool. The conclusion must be proportional to the evidence:
   check the explanations in section 7 and state the limits from section 8.

   ______________________________________________________________________________________

   Name, date, signature: _______________________________________________________________"""
LIMITS = [
    "Memory (RAM) was not collected, so data that exists only while AnyDesk runs is missing.",
    "AnyDesk's logs are plain text, so they are easy to edit or delete.",
    "A matching hash shows that the data did not change after acquisition, not that it was true before it.",
    "An AnyDesk ID identifies a program on a computer, not a person.",
    "A file transfer record does not show whether the file was opened.",
    "Browsers: only Chrome and Edge are supported. Private browsing and cleared history leave nothing to read here.",
    "Event 4688 (process start) is usually switched off in Windows, so its absence says nothing.",
    "Other sources to consider: disk image, memory, router and provider logs, records of AnyDesk, the user's phone.",
]


def shorten(text: str) -> str:
    """Web addresses can carry very long parameters. The full text is in timeline.csv."""
    return re.sub(r"\?\S{60,}", "?...", text)


class Report:
    def __init__(self, evidence: Evidence, incidents: list[Incident], verification: Verification, custody: list[dict]):
        self.evidence = evidence
        self.windows = incidents  # only the real ones; they decide which browser events may be shown
        self.incidents = incidents or [Incident("All recorded activity", None, None)]
        self.verification = verification
        self.custody = custody
        self.zone = timezone(timedelta(minutes=evidence.case["system"]["utc_offset_minutes"]))
        self.lines: list[str] = []

    def show(self, moment: datetime | None, precise: bool = True) -> str:
        """Time in the zone of the examined computer."""
        if moment is None:
            return "(open)"
        return moment.astimezone(self.zone).strftime("%Y-%m-%d %H:%M:%S" if precise else "%Y-%m-%d %H:%M")

    def add(self, *lines: str) -> None:
        self.lines += lines

    def render(self) -> str:
        case = self.evidence.case
        self.add("ANALYSIS REPORT: AnyDesk activity", f"Case {case['case']['number']}, created "
                 f"{self.show(datetime.now(timezone.utc))}, anydesk-forensics-tool {VERSION}",
                 f"All times: {self.zone.tzname(None)}, the offset of the examined computer at acquisition.", LINE)
        if not self.verification.ok:
            self.add("WARNING: THE PACKAGE FAILED THE INTEGRITY CHECK. THE RESULTS BELOW ARE NOT RELIABLE.", LINE)
        self._case()
        self.add(*integrity_section(self.verification))
        self._custody()
        self._sources()
        self._sessions()
        self._timeline()
        self._findings()
        self._limits()
        self.add("", "9. INVESTIGATOR'S CONCLUSION", REMINDER)
        self._appendix()
        return "\n".join(self.lines) + "\n"

    def _case(self) -> None:
        case, system, clock = (self.evidence.case[k] for k in ("case", "system", "clock"))
        ahead = clock.get("system_ahead_seconds")
        self.add("", "1. CASE, GOAL AND AUTHORISATION",
                 f"   Goal:           find out if and when AnyDesk was used on this computer, and by which AnyDesk ID",
                 f"   Reason:         {case['reason']}",
                 f"   Authorised by:  {case['authorisation']}",
                 f"   Acquired by:    {case['operator']}, {case['role']}, {case['organisation']}",
                 f"   Device:         {case['device']} (computer {system['computer']}, {system['windows']})",
                 f"   Clock:          " + (f"{abs(ahead)} s {'ahead of' if ahead >= 0 else 'behind'} the reference clock "
                                           "(times below are not corrected)" if clock.get("checked") else "not compared"))
        for incident in self.incidents:
            self.add(f"   Incident:       {incident.label}, {self.show(incident.start)} - {self.show(incident.end)}")

    def _custody(self) -> None:
        self.add("   Chain of custody:")
        for e in self.custody:
            self.add(f"     {e['no']}. {e['time']}  {e['action']}: {e['person']}, {e['role']}, {e['location']}")

    def _sources(self) -> None:
        kinds: dict[str, int] = {}
        for item in self.evidence.items:
            source = item["path"].split("/")[1]
            kinds[source] = kinds.get(source, 0) + 1
        self.add("", "3. SOURCES AND METHOD",
                 "   Originals were copied or saved with Windows tools; readable copies were made from them. Registry values were",
                 "   read from the running system. The method for every file is in section 10 and in custody.xlsx.",
                 "   Collected: " + ", ".join(f"{name} ({n} files)" for name, n in kinds.items()))
        self.add(*[f"   Skipped: {s['source']} - {s['reason']}" for s in self.evidence.skipped])
        self.add(*[f"   Note: {i['path']}: {i['note']}" for i in self.evidence.items if i.get("note")])
        self.add(*[f"   Note: {note}" for note in self.evidence.notes])

    def _sessions(self) -> None:
        self.add("", "4. SESSIONS")
        if not self.evidence.sessions:
            self.add("   No session is recorded in the AnyDesk logs.")
            return
        self.add(f"   {'':4} {'Direction':<9} {'Start':<19}  {'End':<19}  {'Length':>8}  {'Remote ID':<11} {'Accepted':<9} "
                 f"{'Files':<5} {'Confirmed':<9} Window")
        for s in self.evidence.sessions:
            places = [f"{correlate.position(s, i)}: {i.label}" for i in self.incidents
                      if correlate.position(s, i) != "outside"]
            self.add(f"   S{s.number:<3} {s.direction:<9} {self.show(s.start):<19}  "
                     f"{self.show(s.end) if s.end else 'not recorded':<19}  {self._length(s):>8}  {s.remote_id or 'unknown':<11} "
                     f"{s.accepted or '-':<9} {'yes' if s.transfers else 'no':<5} {'yes' if s.confirmations else 'no':<9} "
                     f"{'; '.join(places) or 'outside'}")
            note = correlate.id_note(self.evidence, s.remote_id)
            details = [x for x in (f"alias {s.alias}" if s.alias else "", note, s.remote_os or "", s.remote_version or "") if x]
            if places and details:
                self.add(f"        {', '.join(details)}")
        self.add("   'Accepted' is copied from connection_trace.txt. 'Confirmed' means by a source other than AnyDesk's logs.")

    @staticmethod
    def _length(session: Session) -> str:
        return str(timedelta(seconds=round((session.end - session.start).total_seconds()))) if session.end else "?"

    def _timeline(self) -> None:
        self.add("", "5. TIMELINE")
        for incident in self.incidents:
            level = correlate.anchor_level(self.evidence, incident)
            self.add(f"   INCIDENT: {incident.label}   window {self.show(incident.start)} - {self.show(incident.end)}",
                     f"   Anchor: Level {level}. {correlate.ANCHORS[level]}")
            events, hidden = correlate.window_timeline(self.evidence, incident, self.windows)
            for e in events:
                active = "".join(f"S{s.number} " for s in self.evidence.sessions
                                 if s.start <= e.time <= correlate.last_moment(s))
                self.add(f"     {self.show(e.time, e.precise):<19}  {active:<6} {shorten(e.text)}  [{e.source}]")
            if not events:
                self.add("     No AnyDesk events in this window.")
            if hidden:
                self.add(f"     ({hidden} more events in this window, not close to AnyDesk activity: see the logs in the package)")
            if level > 1:
                self._nearest(incident)
            self.add("")
        events, hidden = correlate.csv_timeline(self.evidence, self.windows)
        self.add(f"   timeline.csv has {len(events)} events from the whole recorded period, not only from the incident windows.",
                 f"   Left out of it: {hidden} Windows and browser events more than 30 minutes away from any AnyDesk activity.",
                 "   Browser history outside the incident windows is private, so it is left out too, unless it is about AnyDesk.",
                 "   Everything is still in the package.", "")

    def _nearest(self, incident: Incident) -> None:
        before = [s for s in self.evidence.sessions if incident.start and s.start < incident.start]
        after = [s for s in self.evidence.sessions if incident.end and s.start > incident.end]
        for label, session in (("before", before[-1:]), ("after", after[:1])):
            text = f"S{session[0].number}, {self.show(session[0].start)}" if session else "none"
            self.add(f"     Nearest session {label} the window: {text}")

    def _findings(self) -> None:
        flags = checks.run(self.evidence, self.incidents, self.show)
        shown, outside = checks.split(flags, self.incidents)
        built = [(i, findings.build(self.evidence, i, self.show)) for i in self.incidents]
        self.add("6. FINDINGS (what the records say)")
        for incident, found in built:
            self.add(f"   Incident: {incident.label}")
            for n, f in enumerate(found, 1):
                self.add(f"     {n}. {f.text}", f"        Sources: {', '.join(f.sources)}. Confirmation: {f.confirmation}")
        self.add("   Warnings (possible signs of tampering or gaps):")
        for f in shown:
            self.add(f"     [{f.level}] {f.code} {f.title}", f"        Seen: {f.seen}")
        if not shown:
            self.add("     none")
        if outside:
            self.add(f"     {len(outside)} more warning(s) about moments outside the incident windows are not shown.")
        self.add("", "7. POSSIBLE EXPLANATIONS AND HOW TO CHECK THEM (from a fixed list; the order has no meaning)")
        for incident, found in built:
            for n, f in enumerate(found, 1):
                self.add(f"   {incident.label}, finding {n}:")
                self.add(*[f"     {'abc'[k]}) {text}  Check: {check}" for k, (text, check) in enumerate(f.explanations)])
        for f in shown:
            self.add(f"   Warning {f.code}:", f"     a) {f.meaning}", f"     b) Innocent explanation: {f.innocent}")

    def _limits(self) -> None:
        self.add("", "8. LIMITS AND FURTHER SOURCES", *[f"   - {text}" for text in LIMITS])

    def _appendix(self) -> None:
        self.add("", "10. APPENDIX: FILES AND HASHES (SHA-256)")
        for item in self.evidence.items:
            self.add(f"   {item['sha256']}  {item['path']}", f"      {item['kind']}, {item['method']}, {item['acquired']}")


def integrity_section(verification: Verification) -> list[str]:
    good = sum(c.match for c in verification.checks)
    success = ("OK, matches package.sha256 and the typed handwritten hash" if verification.typed else
               "OK, matches package.sha256. Not compared with the handwritten hash (option --hash)")
    lines = ["", "2. INTEGRITY AND CHAIN OF CUSTODY",
             f"   package.zip SHA-256 expected: {verification.expected or 'missing'}",
             f"   package.zip SHA-256 now:      {verification.actual or 'missing'}",
             f"   Files that match the manifest: {good} of {len(verification.checks)}",
             f"   Result: {success if verification.ok else 'FAILED (check F0)'}"]
    lines += [f"     - {problem}" for problem in verification.problems]
    if not verification.in_custody:
        lines.append("   WARNING: NOT compared with the hash from the acquisition, because custody.json is missing, damaged "
                     "or has no acquisition entry.")
    return lines


def write_csv(path: Path, report: Report, mask) -> None:
    """AnyDesk events from the whole period, and other events close to them. utf-8-sig lets Excel recognise the encoding."""
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(["time", "utc", "session", "kind", "text", "source"])
        for e in correlate.csv_timeline(report.evidence, report.windows)[0]:
            sessions = " ".join(f"S{s.number}" for s in report.evidence.sessions
                                if s.start <= e.time <= correlate.last_moment(s))
            writer.writerow([report.show(e.time, e.precise), e.time.strftime("%Y-%m-%dT%H:%M:%SZ"), sessions, e.kind,
                             mask(e.text), mask(e.source)])
