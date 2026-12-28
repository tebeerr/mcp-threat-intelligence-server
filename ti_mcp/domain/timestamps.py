"""Timestamp parsing shared by the domain and the connectors."""

from datetime import datetime, timezone


def parse_timestamp(value: object) -> datetime | None:
    """Parse provider timestamps; providers omit the zone but report UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().removesuffix(" UTC").replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
