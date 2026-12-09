from datetime import datetime, timezone


def utc_now() -> str:
    """UTC timestamp with second resolution, safe to sort as text."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_stamp() -> str:
    """Compact UTC stamp for backup file names."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
