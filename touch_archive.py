#!/usr/bin/env python3
"""Set archive, document, and media file timestamps from internal dates.

Inspects file headers (magic bytes) to identify common archive, document,
disk-image, and image formats regardless of filename extension, then updates
each file's access and modification timestamps to match the newest internal
file or embedded metadata timestamp.

Original author: Stephen Genusa (2016-2026).
"""

from __future__ import annotations

import argparse
import datetime
import gzip
import logging
import os
import re
import struct
import sys
import tarfile
import time
import zipfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Final

import dateutil.parser
import exifread
import isoparser
import py7zr
import pypdf
import rarfile
from dateutil.tz import tzoffset, tzutc
from hachoir.core import config as hachoir_config
from hachoir.metadata import extractMetadata
from hachoir.parser import createParser

try:
    from compression import zstd  # Python 3.14+
except ImportError:
    try:
        from backports import zstd  # type: ignore[no-redef]
    except ImportError:
        zstd = None  # type: ignore[assignment]

logger: Final[logging.Logger] = logging.getLogger("touch_archive")

# Valid timestamp bounds: 1980-01-01 00:00:00 UTC through the current time.
MIN_VALID_TIMESTAMP: Final[float] = 315532800.0
MTIME_TOLERANCE_SECONDS: Final[float] = 1.0
DEFAULT_LOG_FILENAME: Final[str] = "file_errors.txt"

MULTI_PART_EXTENSIONS: Final[tuple[str, ...]] = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.lzma",
    ".tar.zst",
)

KNOWN_ZIP_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".zip",
        # Crestron / AV archives
        ".puf",
        ".lpz",
        ".cpz",
        ".vtz",
        ".clz",
        ".ch5z",
        ".spz",
        # Python / JVM / App / Package archives
        ".whl",
        ".egg",
        ".jar",
        ".war",
        ".ear",
        ".apk",
        ".aab",
        ".ipa",
        ".xpi",
        ".crx",
        ".vsix",
        ".nupkg",
        # Office / OpenDocument / Books / 3D / GIS
        ".docx",
        ".xlsx",
        ".pptx",
        ".docm",
        ".xlsm",
        ".pptm",
        ".odt",
        ".ods",
        ".odp",
        ".odg",
        ".epub",
        ".cbz",
        ".kmz",
        ".3mf",
    }
)

KNOWN_TAR_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".tar",
        ".tar.gz",
        ".tgz",
        ".tar.bz2",
        ".tbz",
        ".tbz2",
        ".tar.xz",
        ".txz",
        ".tar.lzma",
        ".tar.zst",
        ".tzst",
        ".gem",
    }
)

KNOWN_7Z_EXTENSIONS: Final[frozenset[str]] = frozenset({".7z"})
KNOWN_RAR_EXTENSIONS: Final[frozenset[str]] = frozenset({".rar", ".cbr"})
KNOWN_GZIP_EXTENSIONS: Final[frozenset[str]] = frozenset({".gz"})

KNOWN_ARCHIVE_EXTENSIONS: Final[frozenset[str]] = (
    KNOWN_ZIP_EXTENSIONS
    | KNOWN_TAR_EXTENSIONS
    | KNOWN_7Z_EXTENSIONS
    | KNOWN_RAR_EXTENSIONS
    | KNOWN_GZIP_EXTENSIONS
)

GITHUB_ARCHIVE_SUFFIXES: Final[tuple[str, ...]] = (
    "-main.zip",
    "-master.zip",
    "-develop.zip",
    "-devel.zip",
    "-gh-pages.zip",
)

HEIF_BRANDS: Final[frozenset[bytes]] = frozenset(
    {
        b"heic",
        b"heix",
        b"hevc",
        b"hevx",
        b"mif1",
        b"msf1",
        b"avif",
        b"avis",
    }
)

PDF_DATE_PATTERN: Final[re.Pattern[str]] = re.compile(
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

EXIF_DATETIME_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^(?P<year>\d{4}):(?P<month>\d{2}):(?P<day>\d{2})"
    r"[ T](?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})$"
)


class FileType(Enum):
    """Supported file formats detected via magic-byte header inspection."""

    ZIP = auto()
    TAR = auto()
    GZIP = auto()
    BZIP2 = auto()
    XZ = auto()
    ZSTD = auto()
    SEVENZIP = auto()
    RAR = auto()
    PDF = auto()
    ISO = auto()
    IMAGE_EXIF = auto()
    IOC = auto()


@dataclass
class TouchConfig:
    """Runtime configuration controlling archive scanning and file updates.

    Attributes:
        dry_run: Preview changes without modifying, renaming, or deleting files.
        delete_empty_files: Delete 0-byte files with known archive extensions.
        delete_invalid_archives: Prompt to trash or delete corrupt archives.
        use_trash: Prefer moving files to the OS trash via ``send2trash``.
        rename_github_archives: Append dates to GitHub branch ZIP downloads.
        recursive: Traverse subdirectories recursively when scanning directories.
        use_hachoir_fallback: Fall back to ``hachoir`` for unrecognized headers.
        interactive: Prompt for confirmation before deleting invalid archives.
    """

    dry_run: bool = False
    delete_empty_files: bool = False
    delete_invalid_archives: bool = False
    use_trash: bool = True
    rename_github_archives: bool = True
    recursive: bool = True
    use_hachoir_fallback: bool = True
    interactive: bool = True


@dataclass
class TouchStats:
    """Summary counters collected during a scan run.

    Attributes:
        processed: Total number of files inspected.
        touched: Number of files whose timestamps were (or would be) updated.
        skipped: Number of files skipped due to out-of-range timestamps.
        renamed: Number of GitHub branch archives renamed with a date stamp.
        deleted_empty: Number of empty archive files deleted (or matched).
        invalid_files: List of paths identified as corrupt or unreadable archives.
    """

    processed: int = 0
    touched: int = 0
    skipped: int = 0
    renamed: int = 0
    deleted_empty: int = 0
    invalid_files: list[Path] = field(default_factory=list)


def splitext(path: str | os.PathLike[str]) -> tuple[str, str]:
    """Split a path into root and extension, preserving multi-part archive suffixes.

    Handles compound extensions such as ``.tar.gz``, ``.tar.bz2``, ``.tar.xz``,
    ``.tar.lzma``, and ``.tar.zst`` case-insensitively.

    Args:
        path: File path to split.

    Returns:
        A ``(root, ext)`` tuple matching the original casing of ``path``.
    """
    path_str = os.fspath(path)
    lower_path = path_str.lower()
    for ext in MULTI_PART_EXTENSIONS:
        if lower_path.endswith(ext):
            return path_str[: -len(ext)], path_str[-len(ext) :]
    return os.path.splitext(path_str)


def datetime_to_timestamp(
    value: datetime.datetime | datetime.date | None,
) -> float | None:
    """Convert a naive or timezone-aware datetime/date to a POSIX timestamp.

    Args:
        value: A ``datetime``, ``date``, or ``None``.

    Returns:
        POSIX timestamp in seconds, or ``None`` if ``value`` cannot be converted.
    """
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        try:
            return value.timestamp()
        except (OSError, OverflowError, ValueError):
            return None
    if isinstance(value, datetime.date):
        try:
            return datetime.datetime(value.year, value.month, value.day).timestamp()
        except (OSError, OverflowError, ValueError):
            return None
    return None


def detect_file_type(file_path: Path) -> FileType | None:
    """Identify a file's format by inspecting magic bytes in its header.

    Reads the leading header bytes (and ISO 9660 volume descriptor offsets for
    sufficiently large files) rather than relying solely on file extensions.

    Args:
        file_path: Path to the file to inspect.

    Returns:
        The detected :class:`FileType`, or ``None`` if no known signature matches.
    """
    try:
        file_size = file_path.stat().st_size
        if file_size == 0:
            return None
        with file_path.open("rb") as fh:
            header = fh.read(1024)
            if not header:
                return None

            # ZIP (covers .zip, .puf, .lpz, .cpz, .vtz, .docx, .xlsx, .jar, .apk, etc.)
            if header[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
                return FileType.ZIP

            # 7-Zip
            if header[:6] == b"7z\xbc\xaf\x27\x1c":
                return FileType.SEVENZIP

            # RAR v1.5-4.x and RAR v5.0+
            if header[:7] == b"Rar!\x1a\x07\x00" or header[:8] == (
                b"Rar!\x1a\x07\x01\x00"
            ):
                return FileType.RAR

            # GZIP (.tar.gz/.tgz or standalone .gz)
            if header[:2] == b"\x1f\x8b":
                return FileType.GZIP

            # BZIP2 (.tar.bz2/.tbz2)
            if (
                len(header) >= 4
                and header[:3] == b"BZh"
                and header[3:4] in b"123456789"
            ):
                return FileType.BZIP2

            # XZ (.tar.xz/.txz)
            if header[:6] == b"\xfd7zXZ\x00":
                return FileType.XZ

            # Zstandard (.tar.zst/.tzst)
            if header[:4] == b"\x28\xb5\x2f\xfd":
                return FileType.ZSTD

            # POSIX / GNU TAR (including Ruby .gem archives)
            if len(header) >= 262 and header[257:262] == b"ustar":
                return FileType.TAR

            # PDF (specification permits %PDF- anywhere in the first 1024 bytes)
            if b"%PDF-" in header:
                return FileType.PDF

            # EXIF-capable image formats
            if header[:3] == b"\xff\xd8\xff":  # JPEG
                return FileType.IMAGE_EXIF
            if header[:4] in (b"II\x2a\x00", b"MM\x00\x2a"):  # TIFF / RAW
                return FileType.IMAGE_EXIF
            if header[:8] == b"\x89PNG\r\n\x1a\n":  # PNG
                return FileType.IMAGE_EXIF
            if header[:4] == b"RIFF" and header[8:12] == b"WEBP":  # WebP
                return FileType.IMAGE_EXIF
            if (
                len(header) >= 12
                and header[4:8] == b"ftyp"
                and header[8:12] in HEIF_BRANDS
            ):
                return FileType.IMAGE_EXIF

            # OpenIOC XML
            stripped = header.lstrip()
            if stripped.startswith((b"<?xml", b"<ioc")):
                lower_hdr = stripped.lower()
                if (
                    b"<authored_date>" in lower_hdr
                    or b"openioc" in lower_hdr
                    or file_path.suffix.lower() == ".ioc"
                ):
                    return FileType.IOC

            # ISO 9660 volume descriptor signature "CD001"
            if file_size >= 32774:
                for offset in (32769, 34817, 36865):
                    if file_size >= offset + 5:
                        fh.seek(offset)
                        if fh.read(5) == b"CD001":
                            return FileType.ISO
    except OSError as exc:
        logger.debug("Header read failed for %s: %s", file_path, exc)

    return None


def query_yes_no(question: str, default: str | None = "yes") -> bool:
    """Prompt the user with a yes/no question and return their choice.

    Args:
        question: Prompt text displayed to the user.
        default: Presumed answer if the user presses Enter without input.
            Must be ``"yes"``, ``"no"``, or ``None``.

    Returns:
        ``True`` for yes, ``False`` for no.

    Raises:
        ValueError: If ``default`` is not ``"yes"``, ``"no"``, or ``None``.
    """
    valid: dict[str, bool] = {
        "yes": True,
        "y": True,
        "ye": True,
        "no": False,
        "n": False,
    }
    if default is None:
        prompt = " [y/n] "
    elif default == "yes":
        prompt = " [Y/n] "
    elif default == "no":
        prompt = " [y/N] "
    else:
        raise ValueError(f"invalid default answer: {default!r}")

    while True:
        try:
            choice = input(question + prompt).strip().lower()
        except EOFError:
            return valid[default] if default is not None else False
        if default is not None and choice == "":
            return valid[default]
        if choice in valid:
            return valid[choice]
        sys.stdout.write("Please respond with 'yes' or 'no' (or 'y' or 'n').\n")


def touch_file(
    file_path: Path,
    mod_time: float | None,
    config: TouchConfig,
    stats: TouchStats,
) -> bool:
    """Update a file's access and modification timestamps if valid and changed.

    Args:
        file_path: Target file whose timestamps should be updated.
        mod_time: Desired POSIX timestamp, or ``None`` to do nothing.
        config: Active scan configuration.
        stats: Run statistics updated in place.

    Returns:
        ``True`` if the file was (or in dry-run mode would be) touched.
    """
    if mod_time is None:
        return False

    now = time.time()
    try:
        current_mtime = file_path.stat().st_mtime
    except OSError as exc:
        logger.warning("Failed to stat %s: %s", file_path, exc)
        return False

    if abs(current_mtime - mod_time) < MTIME_TOLERANCE_SECONDS:
        return False

    if MIN_VALID_TIMESTAMP < mod_time <= now:
        if config.dry_run:
            logger.info("  [dry-run] Would touch %s", file_path)
            stats.touched += 1
            return True
        try:
            os.utime(file_path, (mod_time, mod_time))
            logger.info("  Touched  %s", file_path)
            stats.touched += 1
            return True
        except OSError as exc:
            logger.warning("  Failed to touch %s: %s", file_path, exc)
            return False

    logger.debug("  Skipped (out-of-range timestamp %.0f) %s", mod_time, file_path)
    stats.skipped += 1
    return False


def _record_invalid(file_path: Path, stats: TouchStats) -> None:
    """Record a path in ``stats.invalid_files`` without duplicates.

    Args:
        file_path: Corrupt or unreadable archive path.
        stats: Run statistics updated in place.
    """
    if file_path not in stats.invalid_files:
        stats.invalid_files.append(file_path)


def get_time_for_zipfile(file_path: Path, stats: TouchStats) -> float | None:
    """Return the newest valid member timestamp from a ZIP-format archive.

    Individual members with invalid date tuples are skipped rather than
    invalidating the entire archive.

    Args:
        file_path: Path to the ZIP-based archive.
        stats: Run statistics updated if the archive is corrupt.

    Returns:
        Newest valid member POSIX timestamp, or ``None`` if unavailable.
    """
    newest_time: float | None = None
    try:
        with zipfile.ZipFile(file_path, "r") as zipped_file:
            for member in zipped_file.infolist():
                try:
                    dt = datetime.datetime(*member.date_time)
                    ts = datetime_to_timestamp(dt)
                except ValueError:
                    continue
                if ts is not None and (newest_time is None or ts > newest_time):
                    newest_time = ts
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as exc:
        logger.warning("%s: %s", file_path, exc)
        _record_invalid(file_path, stats)
        return None
    return newest_time


def _extract_gem_metadata_time(
    tarred_file: tarfile.TarFile,
    file_path: Path,
) -> float | None:
    """Extract the release date from a Ruby gem's ``metadata.gz`` in memory.

    Args:
        tarred_file: Open TAR archive representing a Ruby ``.gem`` file.
        file_path: Original path used for diagnostic logging.

    Returns:
        Parsed POSIX timestamp from ``metadata.gz``, or ``None`` if not found.
    """
    for member in tarred_file.getmembers():
        if member.name == "metadata.gz":
            extracted = tarred_file.extractfile(member)
            if extracted is None:
                continue
            try:
                with extracted, gzip.GzipFile(fileobj=extracted, mode="rb") as gz:
                    metadata = gz.read()
                match = re.search(rb"date:(.{0,50}?)\r?\n", metadata)
                if match:
                    date_str = match.group(1).decode("utf-8", errors="replace").strip()
                    if date_str:
                        dt = dateutil.parser.parse(date_str)
                        return datetime_to_timestamp(dt)
            except (OSError, ValueError, OverflowError) as exc:
                logger.warning("%s (metadata.gz): %s", file_path, exc)
    return None


def get_time_for_tarfile(
    file_path: Path,
    stats: TouchStats,
    *,
    mode: str = "r:*",
    mark_invalid_on_error: bool = True,
) -> float | None:
    """Return the newest member mtime from a TAR archive (including Ruby gems).

    Args:
        file_path: Path to the TAR archive.
        stats: Run statistics updated if the archive is corrupt.
        mode: Mode string passed to :func:`tarfile.open`.
        mark_invalid_on_error: Whether read failures should add the file to
            ``stats.invalid_files``.

    Returns:
        Newest member POSIX timestamp, or ``None`` if unavailable.
    """
    newest_time: float | None = None
    try:
        with tarfile.open(file_path, mode) as tarred_file:
            members = tarred_file.getmembers()
            for member in members:
                if member.mtime > 0 and (
                    newest_time is None or member.mtime > newest_time
                ):
                    newest_time = float(member.mtime)
            if newest_time is None:
                newest_time = _extract_gem_metadata_time(tarred_file, file_path)
    except (tarfile.TarError, EOFError, OSError) as exc:
        if mark_invalid_on_error:
            logger.warning("%s: %s", file_path, exc)
            _record_invalid(file_path, stats)
        return None
    return newest_time


def get_time_for_gzip_header(file_path: Path) -> float | None:
    """Read the 4-byte embedded ``MTIME`` field from a standalone GZIP header.

    Args:
        file_path: Path to the GZIP file.

    Returns:
        Header POSIX timestamp if non-zero, otherwise ``None``.
    """
    try:
        with file_path.open("rb") as fh:
            header = fh.read(10)
        if len(header) >= 8 and header[:2] == b"\x1f\x8b":
            mtime = struct.unpack("<I", header[4:8])[0]
            if mtime > 0:
                return float(mtime)
    except OSError as exc:
        logger.debug("Failed reading gzip header for %s: %s", file_path, exc)
    return None


def get_time_for_gzipfile(
    file_path: Path,
    ext: str,
    stats: TouchStats,
) -> float | None:
    """Extract a timestamp from a GZIP file (``.tar.gz`` or standalone ``.gz``).

    Args:
        file_path: Path to the GZIP file.
        ext: Lowercase extension from :func:`splitext`.
        stats: Run statistics updated if a known tarball is corrupt.

    Returns:
        Extracted POSIX timestamp, or ``None`` if unavailable.
    """
    is_known_tar = ext in KNOWN_TAR_EXTENSIONS
    tar_time = get_time_for_tarfile(
        file_path,
        stats,
        mode="r:gz",
        mark_invalid_on_error=is_known_tar,
    )
    if tar_time is not None:
        return tar_time
    if is_known_tar:
        return None
    return get_time_for_gzip_header(file_path)


def get_time_for_tar_zstd(
    file_path: Path,
    ext: str,
    stats: TouchStats,
) -> float | None:
    """Extract the newest member mtime from a zstd-compressed TAR archive.

    Args:
        file_path: Path to the Zstandard-compressed file.
        ext: Lowercase extension from :func:`splitext`.
        stats: Run statistics updated if a known ``.tar.zst`` is corrupt.

    Returns:
        Newest member POSIX timestamp, or ``None`` if unavailable or not a TAR.
    """
    if zstd is None:
        return None
    is_known_tar = ext in KNOWN_TAR_EXTENSIONS
    newest_time: float | None = None
    try:
        with zstd.open(file_path, "rb") as zf:
            with tarfile.open(fileobj=zf, mode="r|") as tarred_file:
                for member in tarred_file:
                    if member.mtime > 0 and (
                        newest_time is None or member.mtime > newest_time
                    ):
                        newest_time = float(member.mtime)
    except (tarfile.TarError, EOFError, OSError) as exc:
        if is_known_tar:
            logger.warning("%s: %s", file_path, exc)
            _record_invalid(file_path, stats)
        return None
    return newest_time


def get_time_for_7zfile(file_path: Path, stats: TouchStats) -> float | None:
    """Return the newest entry timestamp from a 7-Zip archive.

    Password-protected archives are skipped cleanly without being flagged as
    corrupt.

    Args:
        file_path: Path to the 7-Zip archive.
        stats: Run statistics updated if the archive is corrupt.

    Returns:
        Newest entry POSIX timestamp, or ``None`` if unavailable.
    """
    newest_time: float | None = None
    try:
        with py7zr.SevenZipFile(file_path, "r") as archive:
            for entry in archive.list():
                ts = datetime_to_timestamp(entry.creationtime)
                if ts is not None and (newest_time is None or ts > newest_time):
                    newest_time = ts
    except py7zr.PasswordRequired:
        logger.debug("Skipping password-protected 7z archive: %s", file_path)
        return None
    except (
        py7zr.Bad7zFile,
        py7zr.UnsupportedCompressionMethodError,
        OSError,
        EOFError,
    ) as exc:
        logger.warning("%s: %s", file_path, exc)
        _record_invalid(file_path, stats)
        return None
    return newest_time


def get_time_for_rarfile(file_path: Path, stats: TouchStats) -> float | None:
    """Return the newest member timestamp from a RAR archive.

    Reads RAR headers in pure Python without requiring an external ``unrar``
    binary. Encrypted or non-first multi-volume parts are skipped safely.

    Args:
        file_path: Path to the RAR archive.
        stats: Run statistics updated if the archive is corrupt.

    Returns:
        Newest member POSIX timestamp, or ``None`` if unavailable.
    """
    newest_time: float | None = None
    try:
        with rarfile.RarFile(file_path, errors="strict") as archive:
            for entry in archive.infolist():
                ts = datetime_to_timestamp(entry.mtime)
                if ts is None and entry.date_time:
                    try:
                        ts = datetime_to_timestamp(datetime.datetime(*entry.date_time))
                    except ValueError:
                        ts = None
                if ts is not None and (newest_time is None or ts > newest_time):
                    newest_time = ts
    except (rarfile.PasswordRequired, rarfile.NeedFirstVolume):
        logger.debug("Skipping encrypted or multi-volume RAR archive: %s", file_path)
        return None
    except (rarfile.BadRarFile, rarfile.NotRarFile, rarfile.Error, OSError) as exc:
        logger.warning("%s: %s", file_path, exc)
        _record_invalid(file_path, stats)
        return None
    return newest_time


def transform_pdf_date(date_str: str) -> datetime.datetime | None:
    """Parse a PDF date string into a timezone-aware ``datetime``.

    Supports formats like ``D:20120321183444+07'00'``, ``D:20200102030405Z``,
    and partial timezone offsets such as ``+07``.

    Args:
        date_str: Raw PDF date value (with or without enclosing parentheses).

    Returns:
        Parsed timezone-aware ``datetime``, or ``None`` if invalid.
    """
    cleaned = date_str.strip().strip("()")
    match = PDF_DATE_PATTERN.match(cleaned)
    if not match:
        return None

    groups = match.groupdict()
    year = int(groups["year"])
    month = int(groups["month"]) if groups["month"] else 1
    day = int(groups["day"]) if groups["day"] else 1
    hour = int(groups["hour"]) if groups["hour"] else 0
    minute = int(groups["minute"]) if groups["minute"] else 0
    second = int(groups["second"]) if groups["second"] else 0

    tz_offset = groups["tz_offset"]
    if tz_offset is None or tz_offset.lower() == "z":
        tzinfo: datetime.tzinfo = tzutc()
    else:
        multiplier = 1 if tz_offset == "+" else -1
        tz_hour = int(groups["tz_hour"]) if groups["tz_hour"] else 0
        tz_minute = int(groups["tz_minute"]) if groups["tz_minute"] else 0
        tzinfo = tzoffset(None, multiplier * (3600 * tz_hour + 60 * tz_minute))

    try:
        return datetime.datetime(year, month, day, hour, minute, second, tzinfo=tzinfo)
    except ValueError:
        return None


def get_time_for_pdffile(file_path: Path) -> float | None:
    """Extract modification or creation timestamp from a PDF's Info or XMP data.

    Args:
        file_path: Path to the PDF file.

    Returns:
        Extracted POSIX timestamp, or ``None`` if encrypted or unavailable.
    """
    try:
        reader = pypdf.PdfReader(str(file_path), strict=False)
        if reader.is_encrypted:
            return None

        meta = reader.metadata
        if meta is not None:
            for attr in ("modification_date", "creation_date"):
                try:
                    dt = getattr(meta, attr, None)
                except ValueError:
                    dt = None
                ts = datetime_to_timestamp(dt)
                if ts is not None:
                    return ts

            for raw_attr in ("modification_date_raw", "creation_date_raw"):
                raw_val = getattr(meta, raw_attr, None)
                if raw_val:
                    dt = transform_pdf_date(str(raw_val))
                    ts = datetime_to_timestamp(dt)
                    if ts is not None:
                        return ts

        xmp = reader.xmp_metadata
        if xmp is not None:
            for attr in ("xmp_modify_date", "xmp_create_date", "xmp_metadata_date"):
                try:
                    dt = getattr(xmp, attr, None)
                except (ValueError, TypeError):
                    dt = None
                ts = datetime_to_timestamp(dt)
                if ts is not None:
                    return ts
    except Exception as exc:
        logger.debug("PDF parse failed for %s: %s", file_path, exc)
    return None


def _iso_latest_timestamp(
    records: Iterable[object],
    latest_ts: float | None = None,
) -> float | None:
    """Recursively find the newest timestamp across ISO 9660 directory records.

    Args:
        records: Iterable of ``isoparser`` record objects.
        latest_ts: Current maximum POSIX timestamp seen so far.

    Returns:
        Maximum POSIX timestamp across all records and subdirectories.
    """
    for rec in records:
        rec_dt = getattr(rec, "datetime", None)
        if rec_dt:
            try:
                parsed = (
                    dateutil.parser.parse(rec_dt) if isinstance(rec_dt, str) else rec_dt
                )
                ts = datetime_to_timestamp(parsed)
                if ts is not None and (latest_ts is None or ts > latest_ts):
                    latest_ts = ts
            except (ValueError, TypeError, OverflowError):
                pass
        if getattr(rec, "is_directory", False):
            children = getattr(rec, "children", ())
            latest_ts = _iso_latest_timestamp(children, latest_ts)
    return latest_ts


def get_time_for_isofile(file_path: Path) -> float | None:
    """Return the newest file timestamp inside an ISO 9660 disk image.

    Args:
        file_path: Path to the ISO 9660 image.

    Returns:
        Newest record POSIX timestamp, or ``None`` if parsing fails.
    """
    try:
        iso = isoparser.parse(str(file_path))
        return _iso_latest_timestamp(iso.record().children)
    except Exception as exc:
        logger.debug("ISO parse failed for %s: %s", file_path, exc)
        return None


def get_time_for_iocfile(file_path: Path) -> float | None:
    """Extract the ``<authored_date>`` timestamp from an OpenIOC XML file.

    Args:
        file_path: Path to the OpenIOC XML file.

    Returns:
        Parsed POSIX timestamp, or ``None`` if not present or unreadable.
    """
    try:
        content = file_path.read_bytes()
        match = re.search(rb"<authored_date>(.{5,40}?)<", content, re.DOTALL)
        if match:
            date_str = match.group(1).decode("utf-8", errors="replace").strip()
            dt = dateutil.parser.parse(date_str)
            return datetime_to_timestamp(dt)
    except (OSError, ValueError, OverflowError) as exc:
        logger.debug("IOC parse failed for %s: %s", file_path, exc)
    return None


def _parse_exif_datetime(value: str, offset: str | None = None) -> float | None:
    """Parse an EXIF timestamp string with an optional UTC offset tag.

    Args:
        value: EXIF date string in ``YYYY:MM:DD HH:MM:SS`` format.
        offset: Optional EXIF offset string such as ``+02:00`` or ``-05:00``.

    Returns:
        POSIX timestamp, or ``None`` if the EXIF date is blank or invalid.
    """
    match = EXIF_DATETIME_PATTERN.match(value.strip())
    if not match:
        return None
    parts = {k: int(v) for k, v in match.groupdict().items()}
    if parts["year"] == 0 or parts["month"] == 0 or parts["day"] == 0:
        return None

    tzinfo: datetime.tzinfo | None = None
    if offset:
        tz_match = re.match(r"^([+-])(\d{2}):?(\d{2})$", offset.strip())
        if tz_match:
            sign = 1 if tz_match.group(1) == "+" else -1
            tzinfo = tzoffset(
                None,
                sign * (int(tz_match.group(2)) * 3600 + int(tz_match.group(3)) * 60),
            )
    try:
        dt = datetime.datetime(**parts, tzinfo=tzinfo)
    except ValueError:
        return None
    return datetime_to_timestamp(dt)


def get_time_for_exif_image(file_path: Path) -> float | None:
    """Extract capture or modification time from EXIF image metadata.

    Checks ``EXIF DateTimeOriginal``, ``EXIF DateTimeDigitized``, and
    ``Image DateTime`` in priority order.

    Args:
        file_path: Path to an EXIF-capable image file.

    Returns:
        Parsed POSIX timestamp, or ``None`` if no valid EXIF date is found.
    """
    try:
        with file_path.open("rb") as fh:
            tags = exifread.process_file(fh, details=False)
        for tag_name, offset_tag in (
            ("EXIF DateTimeOriginal", "EXIF OffsetTimeOriginal"),
            ("EXIF DateTimeDigitized", "EXIF OffsetTimeDigitized"),
            ("Image DateTime", "EXIF OffsetTime"),
        ):
            if tag_name in tags:
                offset_val = str(tags[offset_tag]) if offset_tag in tags else None
                ts = _parse_exif_datetime(str(tags[tag_name]), offset_val)
                if ts is not None:
                    return ts
    except Exception as exc:
        logger.debug("EXIF parse failed for %s: %s", file_path, exc)
    return None


def get_time_for_hachoir(file_path: Path) -> float | None:
    """Extract modification or creation date using ``hachoir`` metadata.

    Uses the parser as a context manager so file descriptors are closed
    before ``os.utime`` is called.

    Args:
        file_path: Path to the file to inspect.

    Returns:
        Extracted POSIX timestamp, or ``None`` if unsupported or no date found.
    """
    hachoir_config.quiet = True
    parser = createParser(str(file_path))
    if not parser:
        return None
    try:
        with parser:
            metadata = extractMetadata(parser)
            if not metadata:
                return None
            for field_name in ("last_modification", "creation_date"):
                if metadata.has(field_name):
                    value = metadata.get(field_name)
                    ts = datetime_to_timestamp(value)
                    if ts is not None:
                        return ts
    except (ValueError, TypeError, OSError) as exc:
        logger.debug("Hachoir parse failed for %s: %s", file_path, exc)
    return None


def rename_github_archives(
    file_path: Path,
    config: TouchConfig,
    stats: TouchStats,
) -> Path:
    """Append ``_YYYY_MM_DD`` from mtime to GitHub branch ZIP archives.

    Matches downloads ending in ``-main.zip``, ``-master.zip``, ``-develop.zip``,
    ``-devel.zip``, or ``-gh-pages.zip`` that do not already contain the date.

    Args:
        file_path: Path to a ZIP file (already touched with its archive mtime).
        config: Active scan configuration.
        stats: Run statistics updated when a rename occurs.

    Returns:
        The new path if renamed, otherwise the original ``file_path``.
    """
    name_lower = file_path.name.lower()
    for suffix in GITHUB_ARCHIVE_SUFFIXES:
        if name_lower.endswith(suffix):
            try:
                mod_time = time.localtime(file_path.stat().st_mtime)
            except OSError:
                return file_path
            time_stamp = time.strftime("%Y_%m_%d", mod_time)
            if time_stamp not in file_path.name:
                new_path = file_path.with_name(
                    f"{file_path.stem}_{time_stamp}{file_path.suffix}"
                )
                if not new_path.exists():
                    if config.dry_run:
                        logger.info(
                            "  [dry-run] Would rename %s -> %s", file_path, new_path
                        )
                    else:
                        file_path.rename(new_path)
                        logger.info("  Archive renamed %s", new_path)
                    stats.renamed += 1
                    return new_path
            break
    return file_path


def process_file(file_path: Path, config: TouchConfig, stats: TouchStats) -> None:
    """Detect a file's type by header, extract its internal date, and touch it.

    Files with unrecognized headers are only flagged as invalid archives if
    their extension belongs to :data:`KNOWN_ARCHIVE_EXTENSIONS`.

    Args:
        file_path: File to inspect and potentially touch.
        config: Active scan configuration.
        stats: Run statistics updated in place.
    """
    stats.processed += 1
    _, raw_ext = splitext(file_path)
    ext = raw_ext.lower()

    try:
        file_size = file_path.stat().st_size
    except OSError as exc:
        logger.warning("Unable to stat %s: %s", file_path, exc)
        return

    if file_size == 0:
        if ext in KNOWN_ARCHIVE_EXTENSIONS and config.delete_empty_files:
            if config.dry_run:
                logger.info("  [dry-run] Would delete empty archive: %s", file_path)
            else:
                logger.info("  Empty archive file deleted: %s", file_path)
                try:
                    file_path.unlink()
                except OSError as exc:
                    logger.warning(
                        "  Failed to delete empty archive %s: %s", file_path, exc
                    )
                    return
            stats.deleted_empty += 1
        return

    detected = detect_file_type(file_path)
    mod_time: float | None = None

    if detected is FileType.ZIP:
        mod_time = get_time_for_zipfile(file_path, stats)
        touch_file(file_path, mod_time, config, stats)
        if ext == ".zip" and config.rename_github_archives:
            rename_github_archives(file_path, config, stats)
        return

    if detected is FileType.TAR:
        mod_time = get_time_for_tarfile(file_path, stats, mode="r:")
    elif detected is FileType.GZIP:
        mod_time = get_time_for_gzipfile(file_path, ext, stats)
    elif detected is FileType.BZIP2:
        mod_time = get_time_for_tarfile(
            file_path,
            stats,
            mode="r:bz2",
            mark_invalid_on_error=ext in KNOWN_TAR_EXTENSIONS,
        )
    elif detected is FileType.XZ:
        mod_time = get_time_for_tarfile(
            file_path,
            stats,
            mode="r:xz",
            mark_invalid_on_error=ext in KNOWN_TAR_EXTENSIONS,
        )
    elif detected is FileType.ZSTD:
        mod_time = get_time_for_tar_zstd(file_path, ext, stats)
    elif detected is FileType.SEVENZIP:
        mod_time = get_time_for_7zfile(file_path, stats)
    elif detected is FileType.RAR:
        mod_time = get_time_for_rarfile(file_path, stats)
    elif detected is FileType.PDF:
        mod_time = get_time_for_pdffile(file_path)
    elif detected is FileType.ISO:
        mod_time = get_time_for_isofile(file_path)
    elif detected is FileType.IOC:
        mod_time = get_time_for_iocfile(file_path)
    elif detected is FileType.IMAGE_EXIF:
        mod_time = get_time_for_exif_image(file_path)
        if mod_time is None and config.use_hachoir_fallback:
            mod_time = get_time_for_hachoir(file_path)
    else:
        if ext in KNOWN_ARCHIVE_EXTENSIONS:
            logger.warning("%s: unrecognized or corrupt archive header", file_path)
            _record_invalid(file_path, stats)
            return
        if config.use_hachoir_fallback:
            mod_time = get_time_for_hachoir(file_path)

    touch_file(file_path, mod_time, config, stats)


def handle_invalid_archives(config: TouchConfig, stats: TouchStats) -> None:
    """Optionally prompt to move to trash or delete invalid archive files.

    Args:
        config: Active scan configuration.
        stats: Run statistics containing ``invalid_files``.
    """
    if not config.delete_invalid_archives or not stats.invalid_files:
        return

    if config.dry_run:
        for file_path in stats.invalid_files:
            logger.info("  [dry-run] Invalid archive detected: %s", file_path)
        return

    banner = "*" * 80
    sys.stdout.write(
        f"\n{banner}\n"
        "* WARNING: THE FOLLOWING INVALID ARCHIVES CAN BE DELETED:\n"
        f"{banner}"
    )
    for file_path in stats.invalid_files:
        sys.stdout.write(f"\n*   {file_path}")
    sys.stdout.write(f"\n{banner}\n")

    if config.interactive:
        confirmed = query_yes_no(
            f"DELETE ALL {len(stats.invalid_files)} (APPARENTLY) INVALID FILES?",
            default="no",
        )
        if not confirmed:
            logger.info("No file deletion has occurred.")
            return

    send2trash_module = None
    if config.use_trash:
        try:
            import send2trash as send2trash_module
        except ImportError:
            send2trash_module = None

    use_trash = False
    if send2trash_module is not None:
        if config.interactive:
            use_trash = query_yes_no(
                "Send to trash instead of permanent delete?",
                default="yes",
            )
        else:
            use_trash = True

    for file_path in stats.invalid_files:
        try:
            if use_trash and send2trash_module is not None:
                logger.info("Sending to Trash: %s", file_path)
                send2trash_module.send2trash(str(file_path))
            else:
                logger.info("DELETING: %s", file_path)
                file_path.unlink()
        except OSError as exc:
            logger.warning("Failed to remove %s: %s", file_path, exc)


def scan_path(target_path: Path, config: TouchConfig) -> TouchStats:
    """Scan a single file or directory tree and update file timestamps.

    Args:
        target_path: File or directory path to process.
        config: Active scan configuration.

    Returns:
        A :class:`TouchStats` instance summarizing the run.
    """
    stats = TouchStats()
    if target_path.is_file():
        process_file(target_path, config, stats)
    elif config.recursive:
        for root, _dirs, files in os.walk(target_path):
            logger.info("Processing path %s", root)
            root_path = Path(root)
            for name in files:
                try:
                    process_file(root_path / name, config, stats)
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    logger.warning(
                        "Unexpected error processing %s: %s", root_path / name, exc
                    )
    else:
        logger.info("Processing path %s", target_path)
        for entry in target_path.iterdir():
            if entry.is_file():
                try:
                    process_file(entry, config, stats)
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    logger.warning("Unexpected error processing %s: %s", entry, exc)

    handle_invalid_archives(config, stats)
    return stats


def configure_logging(
    *,
    enable_file_logging: bool = False,
    log_file: Path | None = None,
    verbose: bool = False,
    quiet: bool = False,
) -> None:
    """Configure console logging and optional file logging.

    Args:
        enable_file_logging: Whether to write logs to a file on disk.
            Defaults to ``False``.
        log_file: Custom log file path. When provided, implies file logging
            is enabled; defaults to :data:`DEFAULT_LOG_FILENAME` when
            ``enable_file_logging`` is ``True``.
        verbose: Enable ``DEBUG`` level output.
        quiet: Restrict output to ``WARNING`` and above.
    """
    level = logging.INFO
    if verbose:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING

    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    if enable_file_logging or log_file is not None:
        target_log = log_file if log_file is not None else Path(DEFAULT_LOG_FILENAME)
        handlers.append(logging.FileHandler(target_log, encoding="utf-8"))

    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=handlers,
        force=True,
    )
    logging.getLogger("pypdf").setLevel(logging.ERROR)
    logging.getLogger("exifread").setLevel(logging.ERROR)


def build_parser() -> argparse.ArgumentParser:
    """Build and return the CLI argument parser.

    Returns:
        Configured :class:`argparse.ArgumentParser` instance.
    """
    parser = argparse.ArgumentParser(
        prog="touch-archive",
        description=(
            "Set archive, document, and media file timestamps to the newest "
            "internal file or metadata date using file-header detection."
        ),
    )
    parser.add_argument("path", type=Path, help="File or directory path to process.")
    parser.add_argument(
        "-n",
        "--dry-run",
        action="store_true",
        default=False,
        help="Preview changes without modifying, renaming, or deleting files.",
    )
    parser.add_argument(
        "-l",
        "--logging",
        action="store_true",
        default=False,
        help=(
            "Enable writing log output to a file "
            f"(default: False; writes to {DEFAULT_LOG_FILENAME} unless "
            "--log-file is specified)."
        ),
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=None,
        help="Write log output to a specific file path (implies --logging).",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        default=False,
        help="Process only files in the top-level directory.",
    )
    parser.add_argument(
        "--delete-empty",
        action="store_true",
        default=False,
        help="Delete 0-byte files that have known archive extensions.",
    )
    parser.add_argument(
        "--delete-invalid",
        action="store_true",
        default=False,
        help="Prompt to trash or delete files detected as corrupt archives.",
    )
    parser.add_argument(
        "--no-trash",
        action="store_true",
        default=False,
        help="Permanently delete instead of using send2trash with --delete-invalid.",
    )
    parser.add_argument(
        "--no-rename-github",
        action="store_true",
        default=False,
        help=(
            "Do not append dates to GitHub branch download archives "
            "(-main.zip, -master.zip, -develop.zip, -devel.zip, -gh-pages.zip)."
        ),
    )
    parser.add_argument(
        "--no-hachoir",
        action="store_true",
        default=False,
        help="Disable hachoir metadata fallback for unrecognized file types.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        default=False,
        help="Enable debug logging.",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        default=False,
        help="Only output warnings and errors.",
    )
    return parser


def cli(argv: Sequence[str] | None = None) -> int:
    """Run the ``touch-archive`` command-line interface.

    Args:
        argv: Optional argument sequence; defaults to ``sys.argv[1:]``.

    Returns:
        Process exit code (``0`` on success, ``1`` if the target path does not
        exist).
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(
        enable_file_logging=args.logging,
        log_file=args.log_file,
        verbose=args.verbose,
        quiet=args.quiet,
    )

    if not args.path.exists():
        logger.error("Starting path %s not found", args.path)
        return 1

    config = TouchConfig(
        dry_run=args.dry_run,
        delete_empty_files=args.delete_empty,
        delete_invalid_archives=args.delete_invalid,
        use_trash=not args.no_trash,
        rename_github_archives=not args.no_rename_github,
        recursive=not args.no_recursive,
        use_hachoir_fallback=not args.no_hachoir,
        interactive=True,
    )

    stats = scan_path(args.path, config)
    logger.info(
        "\nArchive Re-Touch complete: %d processed, %d touched, %d renamed, "
        "%d invalid.",
        stats.processed,
        stats.touched,
        stats.renamed,
        len(stats.invalid_files),
    )
    return 0


def main(root_path: str | os.PathLike[str]) -> TouchStats:
    """Run a default scan against ``root_path`` for programmatic callers.

    Args:
        root_path: File or directory path to process.

    Returns:
        A :class:`TouchStats` summary of the scan.
    """
    configure_logging()
    return scan_path(Path(root_path), TouchConfig())


if __name__ == "__main__":
    raise SystemExit(cli())
