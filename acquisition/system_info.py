"""Facts about the computer we are running on."""
import ctypes
import platform
import subprocess
from datetime import datetime
from pathlib import Path

from .collectors.registry import subkeys, winreg
from .scope import UserProfile

TIME_ZONE = r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation"
PROFILE_LIST = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


def is_admin() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def anydesk_running() -> bool:
    result = subprocess.run(["tasklist", "/FI", "IMAGENAME eq AnyDesk.exe", "/NH"], capture_output=True)
    return b"anydesk.exe" in result.stdout.lower()


def time_zone_name(default: str) -> str:
    """The English name from the registry; Python would give the name in the language of Windows."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TIME_ZONE) as key:
            return winreg.QueryValueEx(key, "TimeZoneKeyName")[0]
    except OSError:
        return default


def describe() -> dict:
    now = datetime.now().astimezone()
    return {
        "computer": platform.node(),
        "windows": f"{platform.system()} {platform.release()} ({platform.version()}, {platform.win32_edition()})",
        "time_zone": time_zone_name(now.tzname()),
        "utc_offset_minutes": int(now.utcoffset().total_seconds() // 60),
        "elevated": is_admin(),
        "anydesk_running": anydesk_running(),
    }


def list_users(all_profiles: bool = False) -> list[UserProfile]:
    """Windows users that have an AnyDesk folder, or all real users (their SID starts with S-1-5-21)."""
    users = []
    for sid in subkeys(winreg.HKEY_LOCAL_MACHINE, PROFILE_LIST):
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"{PROFILE_LIST}\{sid}") as key:
            try:
                path = Path(winreg.ExpandEnvironmentStrings(winreg.QueryValueEx(key, "ProfileImagePath")[0]))
            except OSError:
                continue
        try:
            if all_profiles and sid.startswith("S-1-5-21-") or (path / "AppData" / "Roaming" / "AnyDesk").is_dir():
                users.append(UserProfile(path.name, sid, path))
        except OSError:
            continue  # another user's folder, not readable without administrator rights
    return users
