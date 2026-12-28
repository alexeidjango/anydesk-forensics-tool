"""AnyDesk analysis: verifies a package made by acquire.py and writes the analysis report. Runs on any system.

Usage:  python3 analyze.py CASE_FOLDER [--mask] [--known ID=NAME] [--from TIME] [--to TIME] [--hash SHA256] [--force]
"""
import argparse
import platform
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import common  # first, because it checks the Python version
from analysis import correlate, evidence as evidence_loader
from analysis.masking import Masker, hide_people
from analysis.model import Evidence, Incident
from analysis.report import Report, integrity_section, write_csv
from common import custody, package
from common.times import parse_iso, parse_local


def read_arguments(argv) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify an AnyDesk evidence package and write the analysis report.")
    parser.add_argument("case", type=Path, help="case folder made by acquire.py")
    parser.add_argument("--mask", action="store_true", help="hide IDs, names, addresses and file names in the output")
    parser.add_argument("--known", action="append", default=[], metavar="ID=NAME", help="an AnyDesk ID the victim recognises")
    parser.add_argument("--from", dest="start", metavar="TIME", help="use this window: 2026-12-20 or '2026-12-20 15:00'")
    parser.add_argument("--to", dest="end", metavar="TIME", help="end of the window")
    parser.add_argument("--hash", help="SHA-256 of package.zip as written on paper")
    parser.add_argument("--force", action="store_true", help="continue even if the integrity check fails")
    parser.add_argument("--person", help="your name, for the chain of custody")
    parser.add_argument("--role", help="your role, for the chain of custody")
    return parser.parse_args(argv)


def choose_incidents(evidence: Evidence, args) -> list[Incident]:
    """The windows typed at acquisition, or the one given on the command line."""
    if args.start or args.end:
        zone = timezone(timedelta(minutes=evidence.case["system"]["utc_offset_minutes"]))
        return [Incident("Window from the command line", parse_local(args.start, False, zone) if args.start else None,
                         parse_local(args.end, True, zone) if args.end else None)]
    return [Incident(i["label"], parse_iso(i["start"]) if i["start"] else None, parse_iso(i["end"]) if i["end"] else None)
            for i in evidence.case["scope"]["incidents"]]


def custody_entries(case_dir: Path) -> list[dict] | None:
    """None if custody.json is missing or damaged."""
    try:
        entries = custody.load(case_dir)["entries"]
        return entries if all(custody.FIELDS <= entry.keys() for entry in entries) else None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def add_custody(case_dir: Path, args, action: str, result: package.Verification, note: str) -> None:
    if custody_entries(case_dir) is None:
        print(f"  {custody.RECORD} is missing or damaged, so this step is not recorded in the chain of custody.")
        return
    custody.add_entry(case_dir, person=args.person, role=args.role, action=action, item=package.PACKAGE,
                      location=platform.node(), size=(case_dir / package.PACKAGE).stat().st_size,
                      sha256=result.actual, note=note)


def analyse(case_dir: Path, work_dir: Path, args) -> int:
    print("[1/5] Verifying the package")
    result = package.verify(case_dir, work_dir, args.hash)
    if not (case_dir / package.PACKAGE).is_file():
        print(f"  {package.PACKAGE} was not found in {case_dir}")
        return 2
    entries = custody_entries(case_dir)
    package.compare_with_custody(result, entries or [])
    if entries is not None:
        custody.set_checks(case_dir, result.checks)
    add_custody(case_dir, args, "received and verified", result, "Integrity check: " + ("OK" if result.ok else "FAILED"))
    output = case_dir / f"analysis-{datetime.now():%Y-%m-%d-%H%M%S-%f}"
    output.mkdir()
    print("\n".join(integrity_section(result)[2:]))
    if not result.ok and not args.force:
        (output / "integrity-report.txt").write_text("\n".join(integrity_section(result)) + "\n", encoding="utf-8")
        print("  Stopped: the evidence cannot be trusted. Use --force to analyse it anyway.")
        return 2

    print("[2/5] Reading the sources")
    try:
        evidence = evidence_loader.load(work_dir)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"  The package cannot be read: {error}")
        return 2
    for text in args.known:
        number, _, name = text.partition("=")
        evidence.case["scope"]["known_ids"]["".join(number.split())] = name or "known"

    print("[3/5] Choosing the time anchor")
    incidents = choose_incidents(evidence, args)
    entries = custody_entries(case_dir) or []
    mask = Masker(evidence).apply if args.mask else (lambda text: text)
    if args.mask:
        hide_people(evidence.case, incidents, entries)
    for incident in incidents:
        print(f"  {incident.label}: level {correlate.anchor_level(evidence, incident)}")

    print("[4/5] Connecting the sources")
    correlate.confirm_sessions(evidence)
    print(f"  Sessions: {len(evidence.sessions)}, other events: {len(evidence.events)}")

    print("[5/5] Checks and report")
    report = Report(evidence, incidents, result, entries)
    (output / "report.txt").write_text(mask(report.render()), encoding="utf-8")
    write_csv(output / "timeline.csv", report, mask)
    add_custody(case_dir, args, "analysed", result, f"Report in {output.name}. The package was not changed.")
    print(f"  Report: {output / 'report.txt'}")
    return 0


def ask(question: str) -> str:
    try:
        return input(question).strip() or "not given"
    except EOFError:  # started by a script, nobody can answer
        return "not given"


def main(argv=None) -> int:
    args = read_arguments(argv)
    try:
        start = parse_local(args.start) if args.start else None
        end = parse_local(args.end, True) if args.end else None
        if start and end and end < start:
            raise ValueError("--to is before --from")
    except ValueError as error:
        print(f"{error}. Use 2026-12-20 or '2026-12-20 15:00'.")
        return 2
    if not args.case.is_dir():
        print(f"Case folder not found: {args.case}")
        return 2
    args.person = args.person or ask("Your name: ")
    args.role = args.role or ask("Your role: ")
    with tempfile.TemporaryDirectory() as folder:  # the zip itself is never changed
        return analyse(args.case, Path(folder), args)


if __name__ == "__main__":
    sys.exit(main())
