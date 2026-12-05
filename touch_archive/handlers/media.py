"""Media and document handlers: PDF, EXIF images, OpenIOC, OLE2 and hachoir fallback.

These are documents rather than archives, so a parse failure yields ``None``
and is never reported as a corrupt archive.
"""

from __future__ import annotations

import logging
import re
import struct
from datetime import UTC, datetime, timedelta, timezone
from itertools import islice
from pathlib import Path
from typing import ClassVar, Final, Protocol

import exifread
import pypdf
from hachoir.core import config as hachoir_config
from hachoir.field.field import FieldError
from hachoir.metadata import extractMetadata
from hachoir.metadata.metadata import MultipleMetadata
from hachoir.parser import createParser
from hachoir.stream.stream import StreamError

from touch_archive.handlers.base import REGISTRY, ArchiveHandler
from touch_archive.models import (
    MAX_ARCHIVE_ENTRIES,
    MAX_HEADER_ALLOC_BYTES,
    ArchiveSource,
    FileType,
)
from touch_archive.timestamps import (
    datetime_to_timestamp,
    newest_valid,
    parse_iso_datetime,
)

logger: Final[logging.Logger] = logging.getLogger("touch_archive")

logging.getLogger("pypdf").setLevel(logging.ERROR)
logging.getLogger("exifread").setLevel(logging.ERROR)
hachoir_config.quiet = True

_PDF_DATE: Final[re.Pattern[str]] = re.compile(
    r"(?:D:)?"
    r"(?P<year>\d{4})"
    r"(?P<month>\d{2})?"
    r"(?P<day>\d{2})?"
    r"(?P<hour>\d{2})?"
    r"(?P<minute>\d{2})?"
    r"(?P<second>\d{2})?"
    r"(?P<tz_offset>[+-zZ])?"
    r"(?P<tz_hour>\d{2})?"
    r"'?(?P<tz_minute>\d{2})?'?"
)
_EXIF_DATETIME: Final[re.Pattern[str]] = re.compile(
    r"^(?P<year>\d{4}):(?P<month>\d{2}):(?P<day>\d{2})"
    r"[ T](?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)
_EXIF_OFFSET: Final[re.Pattern[str]] = re.compile(r"^([+-])(\d{2}):?(\d{2})$")
_IOC_AUTHORED: Final[re.Pattern[bytes]] = re.compile(
    rb"<authored_date>(.{5,40}?)<", re.DOTALL
)
_IOC_LAST_MODIFIED: Final[re.Pattern[bytes]] = re.compile(
    rb"""\blast-modified\s*=\s*["']([^"']{5,40})["']"""
)
_HACHOIR_DATE_FIELDS: Final[tuple[str, str]] = ("last_modification", "creation_date")
_HACHOIR_ERRORS: Final[tuple[type[Exception], ...]] = (
    FieldError,
    StreamError,
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    OverflowError,
    RecursionError,
    struct.error,
)


class _DatedMetadata(Protocol):
    """The part of a hachoir metadata object used to read dates."""

    def has(self, key: str) -> bool:
        """Return whether ``key`` is set."""
        ...

    def get(self, key: str) -> datetime | None:
        """Return the value of ``key``."""
        ...


def parse_pdf_date(text: str) -> datetime | None:
    """Parse a PDF date string into a timezone-aware ``datetime``.

    Supports ``D:20120321183444+07'00'``, ``D:20200102030405Z`` and partial
    offsets such as ``+07``. A missing zone is taken as UTC.

    Args:
        text: Raw PDF date, with or without enclosing parentheses.

    Returns:
        The parsed value, or ``None`` if the text is not a valid date.
    """
    match = _PDF_DATE.match(text.strip().strip("()"))
    if not match:
        return None
    groups = match.groupdict()
    year = int(groups["year"])
    month = int(groups["month"]) if groups["month"] else 1
    day = int(groups["day"]) if groups["day"] else 1
    hour = int(groups["hour"]) if groups["hour"] else 0
    minute = int(groups["minute"]) if groups["minute"] else 0
    second = int(groups["second"]) if groups["second"] else 0
    sign = groups["tz_offset"]
    zone = UTC
    if sign is not None and sign.lower() != "z":
        delta = timedelta(
            hours=int(groups["tz_hour"] or 0), minutes=int(groups["tz_minute"] or 0)
        )
        try:
            zone = timezone(delta if sign == "+" else -delta)
        except ValueError:
            return None
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=zone)
    except ValueError:
        return None


def parse_exif_datetime(value: str, offset: str | None = None) -> float | None:
    """Parse an EXIF date with an optional UTC offset tag.

    Args:
        value: Date in ``YYYY:MM:DD HH:MM:SS`` form.
        offset: Optional offset such as ``+02:00``. Without it the date is
            taken as local time.

    Returns:
        POSIX seconds, or ``None`` if the date is blank or invalid.
    """
    match = _EXIF_DATETIME.match(value.strip())
    if not match:
        return None
    parts = {key: int(number) for key, number in match.groupdict().items()}
    if parts["year"] == 0 or parts["month"] == 0 or parts["day"] == 0:
        return None
    zone: timezone | None = None
    zone_match = _EXIF_OFFSET.match(offset.strip()) if offset else None
    if zone_match:
        sign = 1 if zone_match.group(1) == "+" else -1
        minutes = int(zone_match.group(2)) * 60 + int(zone_match.group(3))
        try:
            zone = timezone(timedelta(minutes=sign * minutes))
        except ValueError:
            zone = None
    try:
        moment = datetime(**parts, tzinfo=zone)
    except ValueError:
        return None
    return datetime_to_timestamp(moment)


@REGISTRY.register
class PdfHandler(ArchiveHandler):
    """Handler for PDF documents (Info dictionary, then XMP metadata)."""

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.PDF})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the PDF modification date, else its creation date.

        Args:
            source: The detected PDF.

        Returns:
            POSIX seconds, or ``None`` if encrypted, undated or unparseable.
        """
        try:
            reader = pypdf.PdfReader(str(source.path), strict=False)
            if reader.is_encrypted:
                return None
            return self._info_time(reader) or self._xmp_time(reader)
        except (
            pypdf.errors.PyPdfError,
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
            OverflowError,
            RecursionError,
            struct.error,
        ) as exc:
            logger.debug("PDF parse failed for %s: %s", source.path, exc)
            return None

    @staticmethod
    def _info_time(reader: pypdf.PdfReader) -> float | None:
        """Return the date from the Info dictionary, if any."""
        meta = reader.metadata
        if meta is None:
            return None
        for attr in ("modification_date", "creation_date"):
            try:
                ts = datetime_to_timestamp(getattr(meta, attr, None))
            except ValueError:
                ts = None
            if ts is not None:
                return ts
        for raw_attr in ("modification_date_raw", "creation_date_raw"):
            raw = getattr(meta, raw_attr, None)
            if raw:
                ts = datetime_to_timestamp(parse_pdf_date(str(raw)))
                if ts is not None:
                    return ts
        return None

    @staticmethod
    def _xmp_time(reader: pypdf.PdfReader) -> float | None:
        """Return the date from XMP metadata, if any.

        pypdf converts XMP dates to naive datetimes in UTC, so a naive value
        is taken as UTC rather than local time.
        """
        xmp = reader.xmp_metadata
        if xmp is None:
            return None
        for attr in ("xmp_modify_date", "xmp_create_date", "xmp_metadata_date"):
            try:
                value = getattr(xmp, attr, None)
                if isinstance(value, datetime) and value.tzinfo is None:
                    value = value.replace(tzinfo=UTC)
                ts = datetime_to_timestamp(value)
            except (ValueError, TypeError):
                ts = None
            if ts is not None:
                return ts
        return None


@REGISTRY.register
class ExifImageHandler(ArchiveHandler):
    """Handler for images carrying EXIF dates; falls back to hachoir."""

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.IMAGE_EXIF})
    hachoir_fallback: ClassVar[bool] = True

    _TAGS: ClassVar[tuple[tuple[str, str], ...]] = (
        ("EXIF DateTimeOriginal", "EXIF OffsetTimeOriginal"),
        ("EXIF DateTimeDigitized", "EXIF OffsetTimeDigitized"),
        ("Image DateTime", "EXIF OffsetTime"),
    )

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the first valid EXIF capture or modification time.

        Checks ``DateTimeOriginal``, ``DateTimeDigitized`` then ``DateTime``.

        Args:
            source: The detected image.

        Returns:
            POSIX seconds, or ``None`` if no valid EXIF date exists.
        """
        try:
            with source.path.open("rb") as handle:
                tags = exifread.process_file(handle, details=False)
            for tag_name, offset_tag in self._TAGS:
                if tag_name in tags:
                    offset = str(tags[offset_tag]) if offset_tag in tags else None
                    ts = parse_exif_datetime(str(tags[tag_name]), offset)
                    if ts is not None:
                        return ts
        except (
            ValueError,
            TypeError,
            KeyError,
            IndexError,
            AttributeError,
            OverflowError,
            struct.error,
        ) as exc:
            logger.debug("EXIF parse failed for %s: %s", source.path, exc)
        return None


@REGISTRY.register
class IocHandler(ArchiveHandler):
    """Handler for OpenIOC XML (``last-modified`` and ``<authored_date>``)."""

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.IOC})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return the newest of the document's last-modified and authored dates.

        Args:
            source: The detected OpenIOC file.

        Returns:
            POSIX seconds, or ``None`` if no date is present.

        Raises:
            OSError: If the file cannot be read.
        """
        with source.path.open("rb") as handle:
            content = handle.read(MAX_HEADER_ALLOC_BYTES)
        candidates: list[float | None] = []
        for pattern in (_IOC_AUTHORED, _IOC_LAST_MODIFIED):
            found = pattern.search(content)
            if found:
                text = found.group(1).decode("utf-8", errors="replace")
                candidates.append(parse_iso_datetime(text))
        return newest_valid(candidates)


@REGISTRY.register
class Ole2Handler(ArchiveHandler):
    """Handler for OLE2 compound files (legacy Office, MSI, encrypted OOXML).

    A password-protected ``.docx``/``.xlsx``/``.pptx`` (or ODF) is stored as an
    OLE2 container rather than a ZIP. Nothing is parsed here: the result is
    always ``None`` and the scanner passes the file to the hachoir fallback,
    exactly as for an unrecognised file, so it is never reported corrupt.
    """

    file_types: ClassVar[frozenset[FileType]] = frozenset({FileType.OLE2})
    hachoir_fallback: ClassVar[bool] = True

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        """Return ``None``; the hachoir fallback handles OLE2 metadata.

        Args:
            source: The detected compound file.

        Returns:
            Always ``None``.
        """
        return None


class HachoirExtractor:
    """Fallback extractor reading dates through ``hachoir`` metadata."""

    def newest_timestamp(self, path: Path) -> float | None:
        """Return a modification or creation date for ``path``.

        The root metadata is tried first. For ``MultipleMetadata`` without a
        root date, the newest date across its groups is used. The parser is
        closed before returning.

        Args:
            path: The file to inspect.

        Returns:
            POSIX seconds, or ``None`` if unsupported or undated.

        Raises:
            OSError: If the file cannot be read.
        """
        try:
            parser = createParser(str(path))
            if not parser:
                return None
            with parser:
                metadata = extractMetadata(parser)
                if not metadata:
                    return None
                ts = self._date_of(metadata)
                if ts is None and isinstance(metadata, MultipleMetadata):
                    groups = islice(metadata.iterGroups(), MAX_ARCHIVE_ENTRIES)
                    ts = newest_valid(self._date_of(group) for group in groups)
                return ts
        except _HACHOIR_ERRORS as exc:
            logger.debug("Hachoir parse failed for %s: %s", path, exc)
            return None

    @staticmethod
    def _date_of(metadata: _DatedMetadata) -> float | None:
        """Return the first of last-modification or creation date, if set."""
        for name in _HACHOIR_DATE_FIELDS:
            if metadata.has(name):
                ts = datetime_to_timestamp(metadata.get(name))
                if ts is not None:
                    return ts
        return None


REGISTRY.fallback = HachoirExtractor()
