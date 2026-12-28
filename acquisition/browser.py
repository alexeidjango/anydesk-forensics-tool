"""Browser history: a copy of the SQLite database of every Chrome and Edge profile."""
from pathlib import Path

# Another Chromium browser needs only one more line here.
SUPPORTED = {
    "Chrome": "AppData/Local/Google/Chrome/User Data",
    "Edge": "AppData/Local/Microsoft/Edge/User Data",
}
NOT_SUPPORTED = {
    "Firefox": "AppData/Roaming/Mozilla/Firefox/Profiles",
    "Brave": "AppData/Local/BraveSoftware/Brave-Browser/User Data",
    "Opera": "AppData/Roaming/Opera Software/Opera Stable",
    "Vivaldi": "AppData/Local/Vivaldi/User Data",
}
FILES = ("History", "History-wal", "History-journal")  # the last two hold changes not yet in the database


def collect(recorder, scope) -> None:
    for browser, folder in SUPPORTED.items():
        profiles = sorted(p.parent for p in (scope.user.path / folder).glob("*/History"))
        if not profiles:
            recorder.skip(f"{browser} history", "not found")
        for profile in profiles:
            for name in FILES:
                if (profile / name).is_file():
                    recorder.copy_file(profile / name, f"evidence/browser/{browser.lower()}/{profile.name}/{name}")
    for browser, folder in NOT_SUPPORTED.items():
        if (scope.user.path / folder).is_dir():
            recorder.skip(f"{browser} history", "found, not collected (browser not supported)")
