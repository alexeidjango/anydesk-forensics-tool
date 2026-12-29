"""Adds a handover to the chain of custody by hand.  Usage:  python3 record_custody.py CASE_FOLDER"""
import sys
from pathlib import Path

from common import custody, package
from common.hashing import sha256_file

QUESTIONS = [("person", "Person"), ("role", "Role"), ("action", "Action (e.g. handed over, received, stored)"),
             ("location", "Location"), ("note", "Reason or note")]


def main(argv=None, read=input) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    case_dir = Path(arguments[0]) if len(arguments) == 1 else None
    if case_dir is None or not (case_dir / custody.RECORD).is_file() or not (case_dir / package.PACKAGE).is_file():
        print(__doc__)
        print("The folder must contain custody.json and package.zip.")
        return 2
    answers = {key: read(f"{prompt}: ").strip() for key, prompt in QUESTIONS}
    path = case_dir / package.PACKAGE
    custody.add_entry(case_dir, item=package.PACKAGE, size=path.stat().st_size, sha256=sha256_file(path), **answers)
    print(f"Added to {case_dir / custody.SPREADSHEET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
