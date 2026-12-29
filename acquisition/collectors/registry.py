"""Windows registry: full hives saved with 'reg save', plus the relevant keys as JSON.

The JSON is read from the running system, because Python cannot read a saved hive without extra libraries.
SAM and SECURITY are not collected: they hold password hashes and secrets that this investigation does not need.
"""
import json

from common.package import LIVE_EXPORT
from common.times import from_filetime, iso

from ..scope import NOT_ANYDESK

try:
    import winreg
except ImportError:  # not on Windows; the module can still be imported for tests
    winreg = None

CURRENT = r"Microsoft\Windows\CurrentVersion"
MACHINE_KEYS = [
    r"SOFTWARE\AnyDesk", r"SOFTWARE\WOW6432Node\AnyDesk",
    rf"SOFTWARE\{CURRENT}\Run", rf"SOFTWARE\WOW6432Node\{CURRENT}\Run",
    rf"SOFTWARE\{CURRENT}\Uninstall\AnyDesk", rf"SOFTWARE\WOW6432Node\{CURRENT}\Uninstall\AnyDesk",
    r"SYSTEM\CurrentControlSet\Services\AnyDesk",
]
USER_KEYS = [r"Software\AnyDesk", rf"Software\{CURRENT}\Run"]
USER_ASSIST = rf"Software\{CURRENT}\Explorer\UserAssist"  # programs started from the desktop, with counts


def read_key(root, path: str) -> dict:
    """Values of one key and the time of its last change (LastWrite belongs to the key, not to a value)."""
    try:
        key = winreg.OpenKey(root, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except OSError:
        return {"found": False, "last_write": None, "values": {}}
    with key:
        _, value_count, last_write = winreg.QueryInfoKey(key)
        values = {}
        for n in range(value_count):
            name, data, kind = winreg.EnumValue(key, n)
            values[name] = {"type": kind, "data": data.hex() if isinstance(data, bytes) else data}
    moment = from_filetime(last_write)
    return {"found": True, "last_write": iso(moment) if moment else None, "values": values}


def subkeys(root, path: str) -> list[str]:
    try:
        with winreg.OpenKey(root, path) as key:
            return [winreg.EnumKey(key, n) for n in range(winreg.QueryInfoKey(key)[0])]
    except OSError:
        return []


def export_keys(sid: str) -> dict:
    result = {rf"HKLM\{path}": read_key(winreg.HKEY_LOCAL_MACHINE, path) for path in MACHINE_KEYS}
    counts = [rf"{USER_ASSIST}\{name}\Count" for name in subkeys(winreg.HKEY_USERS, rf"{sid}\{USER_ASSIST}")]
    for path in USER_KEYS + counts:
        result[rf"HKU\{path}"] = read_key(winreg.HKEY_USERS, rf"{sid}\{path}")
    return result


def collect(recorder, scope) -> None:
    sid = scope.user.sid
    hives = {"SYSTEM": r"HKLM\SYSTEM", "SOFTWARE": r"HKLM\SOFTWARE",
             "NTUSER": rf"HKU\{sid}", "UsrClass": rf"HKU\{sid}_Classes"}
    for name, key in hives.items():
        if scope.anydesk_only:
            recorder.skip(f"{name} hive", NOT_ANYDESK)
        elif scope.elevated:
            recorder.run_to_file(["reg", "save", key], f"evidence/registry/original/{name}.hiv", f"{name} hive ({key})")
        else:
            recorder.skip(f"{name} hive", "administrator rights are needed")
    if not subkeys(winreg.HKEY_USERS, sid):
        recorder.skip("registry of the selected user", "the user is not logged in")
    data = json.dumps(export_keys(sid), indent=2, ensure_ascii=False).encode("utf-8")
    recorder.save_bytes(data, "evidence/registry/export/registry.json", "registry of the running system",
                        "read with Python winreg", LIVE_EXPORT)
