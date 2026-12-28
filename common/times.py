"""Time helpers. Inside the programs every time is timezone-aware UTC; text is always ISO."""
import re
from datetime import datetime, timedelta, timezone

ISO_INPUT = re.compile(r"\d{4}-\d{2}-\d{2}([ T]\d{2}:\d{2}(:\d{2})?)?")
FILETIME_START = datetime(1601, 1, 1, tzinfo=timezone.utc)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text: str) -> datetime:
    """Read an ISO time. Without a time zone it is taken as UTC."""
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.strip())  # Windows writes 7 decimals, Python reads 6
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def parse_local(text: str, end_of_day: bool = False, zone: timezone | None = None) -> datetime:
    """A date typed by a person, with or without time. Without 'zone' it is the local time of this computer."""
    if not ISO_INPUT.fullmatch(text):
        raise ValueError(f"not an ISO date: {text}")
    moment = datetime.fromisoformat(text)
    if not 2000 <= moment.year <= 2100:  # surely a typing error
        raise ValueError(f"impossible year: {text}")
    if len(text) == 10 and end_of_day:
        moment += timedelta(hours=23, minutes=59, seconds=59)
    return moment.replace(tzinfo=zone) if zone else moment.astimezone()


def from_timestamp(seconds: float) -> datetime:
    return datetime.fromtimestamp(seconds, timezone.utc)


def from_filetime(value: int) -> datetime | None:
    """Windows FILETIME: number of 100-nanosecond steps since 1601. Zero means 'not set'."""
    if value <= 0:
        return None
    try:
        return FILETIME_START + timedelta(microseconds=value // 10)
    except OverflowError:
        return None
