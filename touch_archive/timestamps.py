"""Decoders converting on-disk date encodings to POSIX timestamps."""

from __future__ import annotations

import re
import struct
import time
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta, timezone

from dateutil import parser as dateutil_parser

from touch_archive.models import MIN_VALID_TIMESTAMP

_COMPACT_ISO = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})$")
_YEAR = re.compile(r"\d{4}")
_FILETIME_UNIX_EPOCH = 116444736000000000
_HFS_UNIX_DELTA = 2082844800
_VHD_UNIX_DELTA = 946684800


def datetime_to_timestamp(value: datetime | date | None) -> float | None:
    """Convert a naive or aware datetime or date to a POSIX timestamp.

    Naive values are interpreted in local time.

    Args:
        value: A ``datetime``, ``date`` or ``None``.

    Returns:
        POSIX seconds, or ``None`` if the value cannot be converted.
    """
    if value is None:
        return None
    try:
        if isinstance(value, datetime):
            return value.timestamp()
        return datetime(value.year, value.month, value.day).timestamp()
    except (OSError, OverflowError, ValueError):
        return None


def dos_datetime_to_timestamp(dos_date: int, dos_time: int) -> float | None:
    """Decode an MS-DOS packed date and time (local time).

    Args:
        dos_date: 16-bit packed date.
        dos_time: 16-bit packed time.

    Returns:
        POSIX seconds, or ``None`` if zero or invalid.
    """
    if dos_date == 0:
        return None
    try:
        moment = datetime(
            ((dos_date >> 9) & 0x7F) + 1980,
            (dos_date >> 5) & 0x0F,
            dos_date & 0x1F,
            (dos_time >> 11) & 0x1F,
            (dos_time >> 5) & 0x3F,
            (dos_time & 0x1F) * 2,
        )
    except ValueError:
        return None
    return datetime_to_timestamp(moment)


def dos_u32_to_timestamp(value: int, *, date_high: bool = True) -> float | None:
    """Decode a 32-bit value holding a DOS date and time.

    Args:
        value: Packed 32-bit value.
        date_high: True if the date occupies the high 16 bits.

    Returns:
        POSIX seconds, or ``None`` if invalid.
    """
    high = (value >> 16) & 0xFFFF
    low = value & 0xFFFF
    if date_high:
        return dos_datetime_to_timestamp(high, low)
    return dos_datetime_to_timestamp(low, high)


def windows_filetime_to_timestamp(filetime: int) -> float | None:
    """Decode a Windows FILETIME (100 ns ticks since 1601-01-01 UTC).

    Args:
        filetime: 64-bit tick count.

    Returns:
        POSIX seconds, or ``None`` if zero.
    """
    if filetime == 0:
        return None
    return (filetime - _FILETIME_UNIX_EPOCH) / 10_000_000.0


def mac_hfs_to_timestamp(mac_seconds: int) -> float | None:
    """Decode seconds since 1904-01-01 UTC.

    Args:
        mac_seconds: Seconds since the HFS epoch.

    Returns:
        POSIX seconds, or ``None`` if zero.
    """
    if mac_seconds == 0:
        return None
    return float(mac_seconds - _HFS_UNIX_DELTA)


def vhd_epoch_to_timestamp(vhd_seconds: int) -> float | None:
    """Decode seconds since 2000-01-01 UTC.

    Args:
        vhd_seconds: Seconds since the VHD epoch.

    Returns:
        POSIX seconds, or ``None`` if zero.
    """
    if vhd_seconds == 0:
        return None
    return float(vhd_seconds + _VHD_UNIX_DELTA)


def ecma167_to_timestamp(raw: bytes) -> float | None:
    """Decode a 12-byte ECMA-167 timestamp.

    Args:
        raw: The 12-byte structure.

    Returns:
        POSIX seconds, or ``None`` if short, zero or invalid.
    """
    if len(raw) < 12:
        return None
    type_tz, year, month, day, hour, minute, second, *_ = struct.unpack(
        "<HhBBBBBBBB", raw[:12]
    )
    if year == 0:
        return None
    zone = UTC
    if (type_tz >> 12) == 1:
        minutes = type_tz & 0x0FFF
        if minutes & 0x800:
            minutes -= 0x1000
        if -1440 <= minutes <= 1440:
            zone = timezone(timedelta(minutes=minutes))
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=zone).timestamp()
    except (OverflowError, ValueError):
        return None


def parse_iso_datetime(text: str) -> float | None:
    """Parse an ISO-8601, RFC or compact ``YYYYMMDDHHMMSS`` date.

    Naive results are interpreted as UTC.

    Args:
        text: Date text.

    Returns:
        POSIX seconds, or ``None`` if unparseable.
    """
    text = text.strip()
    if len(text) < 8 or not _YEAR.search(text):
        return None
    try:
        compact = _COMPACT_ISO.match(text)
        if compact:
            year, month, day, hour, minute, second = map(int, compact.groups())
            moment = datetime(year, month, day, hour, minute, second)
        else:
            try:
                moment = datetime.fromisoformat(text)
            except ValueError:
                moment = dateutil_parser.parse(text, default=datetime(1970, 1, 1))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.timestamp()
    except (OverflowError, OSError, ValueError):
        return None


def newest_valid(
    candidates: Iterable[float | None], *, now: float | None = None
) -> float | None:
    """Return the newest candidate within ``MIN_VALID_TIMESTAMP < ts <= now``.

    Args:
        candidates: Timestamps, possibly ``None``.
        now: Upper bound; defaults to the current time.

    Returns:
        The newest valid timestamp, or ``None`` if none qualify.
    """
    limit = time.time() if now is None else now
    valid = [
        c for c in candidates if c is not None and MIN_VALID_TIMESTAMP < c <= limit
    ]
    return max(valid) if valid else None
