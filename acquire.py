"""AnyDesk acquisition: collects evidence on a running Windows computer and documents every step.

Usage (as administrator):  python acquire.py [--output FOLDER] [--anydesk-only] [--answers FILE]
"""
import argparse
import json
import platform
import shutil
import sys
from pathlib import Path

from acquisition import system_info, wizard
from acquisition.collectors import anydesk_files, browser, eventlogs, prefetch, registry
from acquisition.recorder import Recorder
from acquisition.scope import NOT_ANYDESK, Scope
from common import VERSION, custody, package
from common.times import iso, utc_now

# Prefetch is first: Windows keeps a limited number of these files, and running programs creates new ones.
COLLECTORS = [
    ("Prefetch", prefetch.collect),
    ("AnyDesk logs and settings", anydesk_files.collect),
    ("Windows event logs", eventlogs.collect),
    ("Registry", registry.collect),
    ("Browser history", browser.collect),
]
PRIVATE = ("Windows event logs", "Browser history")  # --anydesk-only leaves these out, and the full registry hives


def step(number: int, title: str) -> None:
    print(f"\n[{number}/6] {title}")


def ask_system(read) -> tuple[dict, dict] | None:
    system = system_info.describe()
    print(f"  Computer: {system['computer']}, {system['windows']}")
    print(f"  Time zone: {system['time_zone']}, UTC offset {system['utc_offset_minutes']} minutes")
    print(f"  AnyDesk is {'RUNNING' if system['anydesk_running'] else 'not running'}")
    if not system["elevated"]:
        print("  WARNING: not running as administrator. These sources will be skipped:")
        print("  Prefetch, Security event log, registry hives.")
        if not wizard.ask_yes("Continue anyway?", read):
            return None
    return system, wizard.ask_clock(read)


def ask_scope(system: dict, read, anydesk_only: bool = False) -> Scope | None:
    users = system_info.list_users()
    others = [u.name for u in users]
    if not users:
        print("  WARNING: no Windows user has an AnyDesk folder (deleted, or not readable). Other traces can still exist.")
        users = system_info.list_users(all_profiles=True)
    if not users:
        print("  No Windows user was found.")
        return None
    user = wizard.ask_user(users, read)
    incidents = wizard.ask_incidents(read)
    suspected = wizard.parse_ids(read("  Suspected AnyDesk IDs, separated by commas (Enter = none): "))
    known = wizard.parse_known(read("  Known AnyDesk IDs as ID=name; ID=name (Enter = none): "))
    return Scope(user, incidents, known, suspected, system["elevated"], [name for name in others if name != user.name],
                 anydesk_only)


def collect(recorder: Recorder, scope: Scope) -> None:
    """One source that fails must not stop the others."""
    for name in scope.other_users:
        recorder.skip(f"AnyDesk folder of Windows user {name}", "not selected by the operator")
    for title, collector in COLLECTORS:
        items, skipped = len(recorder.items), len(recorder.skipped)
        try:
            if scope.anydesk_only and title in PRIVATE:
                recorder.skip(title, NOT_ANYDESK)
            else:
                collector(recorder, scope)
        except Exception as error:
            recorder.skip(title, f"unexpected error: {error!r}")
        print(f"  {title}: files collected: {len(recorder.items) - items}")
        for entry in recorder.skipped[skipped:]:
            print(f"    SKIPPED {entry['source']} ({entry['reason']})")


def scope_as_dict(scope: Scope) -> dict:
    start, end = scope.event_interval()
    return {"user": {"name": scope.user.name, "sid": scope.user.sid, "path": str(scope.user.path)},
            "incidents": [{"label": i.label, "start": iso(i.start) if i.start else None,
                           "end": iso(i.end) if i.end else None} for i in scope.incidents],
            "known_ids": scope.known_ids, "suspected_ids": scope.suspected_ids, "other_users": scope.other_users,
            "anydesk_only": scope.anydesk_only,
            "event_interval": {"start": iso(start), "end": iso(end)}}


def hand_over(case_dir: Path, case: dict, system: dict, recorder: Recorder, digest: str) -> None:
    header = {"case": case["number"], "evidence": f"AnyDesk evidence from: {case['device']}",
              "computer": system["computer"], "time_zone": f"{system['time_zone']} ({system['utc_offset_minutes']} min)",
              "custodian": case["operator"]}
    custody.create(case_dir, header, recorder.items)
    custody.add_entry(case_dir, person=case["operator"], role=case["role"], action="acquired", item=package.PACKAGE,
                      location=case["storage"], size=(case_dir / package.PACKAGE).stat().st_size, sha256=digest,
                      note=f"Reason: {case['reason']}. Authorised by: {case['authorisation']}")


def run(output: Path, read, anydesk_only: bool = False) -> int:
    print(f"AnyDesk acquisition {VERSION}. Nothing is collected before you confirm it.")
    step(1, "CASE")
    case = wizard.ask_case(read)
    case_dir = output / case["number"]
    if case_dir.exists():
        print(f"  {case_dir} already exists. Evidence is never overwritten; use another case number.")
        return 2
    if wizard.on_system_drive(output):
        print("  WARNING: the output folder is on the system drive. Writing there can overwrite deleted data.")
        if not wizard.ask_yes("Continue anyway?", read):
            return 1
    step(2, "SYSTEM")
    answer = ask_system(read)
    if answer is None:
        return 1
    system, clock = answer
    step(3, "SCOPE")
    scope = ask_scope(system, read, anydesk_only)
    if scope is None:
        return 2
    print("  Sources: " + ", ".join(title for title, _ in COLLECTORS if not (anydesk_only and title in PRIVATE)))
    if anydesk_only:
        print("  Only AnyDesk traces: no browser history, no Windows event logs, no full registry hives.")
    if not wizard.ask_yes("Start?", read):
        print("  Stopped. Nothing was collected.")
        return 1

    step(4, "COLLECTION")
    staging = case_dir / "staging"
    recorder = Recorder(staging)
    recorder.log(f"START anydesk-forensics-tool {VERSION}, Python {platform.python_version()}, operator {case['operator']}")
    started = iso(utc_now())
    collect(recorder, scope)
    recorder.log("END of collection")

    step(5, "PACKAGING")
    package.write_json(staging / package.CASE, {
        "tool": {"name": "anydesk-forensics-tool", "version": VERSION, "python": platform.python_version()},
        "started": started, "finished": iso(utc_now()), "case": case, "system": system, "clock": clock,
        "scope": scope_as_dict(scope)})
    package.write_manifest(staging, recorder.items, recorder.skipped)
    digest = package.seal(staging, case_dir)
    check_dir = case_dir / "check"
    result = package.verify(case_dir, check_dir)
    shutil.rmtree(check_dir, ignore_errors=True)
    if not result.ok:
        print("  The package could not be verified. The collected files are kept in:", staging)
        for problem in result.problems:
            print("   -", problem)
        return 2
    print(f"  Package verified, files: {len(recorder.items)}")

    step(6, "HANDOVER")
    hand_over(case_dir, case, system, recorder, digest)
    shutil.rmtree(staging, ignore_errors=True)  # everything is in the package now
    if staging.exists():
        print(f"  Please delete this working folder, it holds a copy of the evidence: {staging}")
    print(f"  Folder: {case_dir}")
    print("  Write this SHA-256 down on paper. It is the independent proof that the package was not changed:")
    print(f"\n  {digest}\n")
    print(f"  Chain of custody: {custody.SPREADSHEET} (print it and sign it)")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Collect AnyDesk evidence on Windows and document every step.")
    parser.add_argument("--output", type=Path, default=Path(__file__).resolve().parent / "cases",
                        help="folder for cases (default: 'cases' next to this program)")
    parser.add_argument("--anydesk-only", action="store_true",
                        help="leave out browser history, Windows event logs and full registry hives")
    parser.add_argument("--answers", type=Path, help="JSON list of answers, for rehearsals")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        print("Acquisition runs only on Windows. Use analyze.py on this computer.")
        return 2
    read = input
    if args.answers:
        prepared = iter(json.loads(args.answers.read_text(encoding="utf-8")))

        def read(prompt=""):
            answer = next(prepared)
            print(prompt + answer)
            return answer
    try:
        return run(args.output, read, args.anydesk_only)
    except (KeyboardInterrupt, EOFError):
        print("\nStopped by the operator.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
