"""Common utilities and timestamp extractors for native parsers."""

from datetime import datetime, timezone
from typing import Any

COMMON_TIMESTAMP_KEYS = [
    "@timestamp",
    "timestamp",
    "event_time",
    "eventTime",
    "EventTime",
    "time",
    "Time",
    "ts",
    "date",
    "datetime",
    "dateTime",
    "TimeCreated",
    "SystemTime",
    "rt",  # CEF receipt time
    "start",  # CEF start time
    "end",  # CEF end time
    "devTime",  # LEEF device time
]


def extract_timestamp_candidate(data: dict[str, Any]) -> tuple[str | None, Any]:
    """Search dictionary for common timestamp field names.

    Returns:
        Tuple of (found_key_name, raw_value) or (None, None).
    """
    for key in COMMON_TIMESTAMP_KEYS:
        if key in data and data[key] is not None:
            return key, data[key]
    return None, None


def parse_timestamp_safe(val: Any) -> tuple[datetime | None, str | None]:
    """Attempt to parse datetime value from string or number.

    Returns:
        Tuple of (parsed_datetime_utc, warning_message).
    """
    if val is None:
        return None, None

    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc), None
        return val.astimezone(timezone.utc), None

    # Handle numeric epoch timestamps
    if isinstance(val, (int, float)):
        try:
            # If greater than 10^11, likely milliseconds epoch
            if val > 1e11:
                return datetime.fromtimestamp(val / 1000.0, tz=timezone.utc), None
            return datetime.fromtimestamp(float(val), tz=timezone.utc), None
        except Exception as exc:
            return None, f"Failed to parse numeric timestamp '{val}': {exc}"

    if isinstance(val, str):
        cleaned = val.strip()
        if not cleaned:
            return None, None

        # Try ISO 8601 / RFC 3339 formats
        try:
            # Handle trailing Z
            iso_str = cleaned.replace("Z", "+00:00") if cleaned.endswith("Z") else cleaned
            dt = datetime.fromisoformat(iso_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc), None
        except Exception:
            pass

        # Try Unix epoch string
        try:
            num = float(cleaned)
            if num > 1e11:
                return datetime.fromtimestamp(num / 1000.0, tz=timezone.utc), None
            return datetime.fromtimestamp(num, tz=timezone.utc), None
        except Exception:
            pass

        # Try BSD Syslog format 'MMM DD HH:MM:SS' (e.g. 'Aug 31 20:00:00' or 'Aug 25 00:30:16.154')
        cur_year = datetime.now(timezone.utc).year
        for fmt in (
            "%b %d %H:%M:%S.%f",
            "%b  %d %H:%M:%S.%f",
            "%b %d %H:%M:%S",
            "%b  %d %H:%M:%S",
        ):
            try:
                dt = datetime.strptime(f"{cur_year} {cleaned}", f"%Y {fmt}")
                dt = dt.replace(tzinfo=timezone.utc)
                return dt, None
            except Exception:
                continue

        for fmt in (
            "%Y-%m-%d %H:%M:%S",
            "%Y/%m/%d %H:%M:%S",
            "%d/%b/%Y:%H:%M:%S %z",
        ):
            try:
                dt = datetime.strptime(cleaned, fmt)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.astimezone(timezone.utc), None
            except Exception:
                continue

        return None, f"Could not parse timestamp string '{cleaned}' into standard datetime"

    return None, f"Unsupported timestamp data type: {type(val).__name__}"
