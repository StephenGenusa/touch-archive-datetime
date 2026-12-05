"""Shared data models, enums, limits and extension registries."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, auto
from pathlib import Path
from typing import Final

MIN_VALID_TIMESTAMP: Final[float] = 315532800.0
MTIME_TOLERANCE_SECONDS: Final[float] = 1.0
DEFAULT_LOG_FILENAME: Final[str] = "file_errors.txt"
MAX_HEADER_ALLOC_BYTES: Final[int] = 64 * 1024 * 1024
MAX_ARCHIVE_ENTRIES: Final[int] = 500_000
MAX_PURE_PYTHON_STREAM_BYTES: Final[int] = 256 * 1024 * 1024
# Decompression stops once the output exceeds both of these: the floor and the
# ratio times the compressed size. The file is then skipped, never flagged.
MAX_DECOMPRESSION_RATIO: Final[int] = 1000
DECOMPRESSION_RATIO_FLOOR_BYTES: Final[int] = 1 << 30


class FileType(Enum):
    """Supported file formats detected via header inspection."""

    ZIP = auto()
    CRX = auto()
    JMOD = auto()
    ZIP_SFX = auto()
    TAR = auto()
    GZIP = auto()
    BZIP2 = auto()
    XZ = auto()
    ZSTD = auto()
    LZMA = auto()
    LZIP = auto()
    LZ4 = auto()
    COMPRESS_Z = auto()
    SEVENZIP = auto()
    RAR = auto()
    CAB = auto()
    AR = auto()
    RPM = auto()
    CPIO = auto()
    XAR = auto()
    LZH = auto()
    ARJ = auto()
    ACE = auto()
    ARC = auto()
    ZOO = auto()
    SIT = auto()
    ALZ = auto()
    WARC = auto()
    ZPAQ = auto()
    ISO = auto()
    UDF = auto()
    SQUASHFS = auto()
    WIM = auto()
    VHD = auto()
    DMG = auto()
    PDF = auto()
    IMAGE_EXIF = auto()
    IOC = auto()
    OLE2 = auto()


@dataclass(frozen=True, slots=True)
class TouchConfig:
    """Runtime configuration controlling archive scanning and file updates.

    Attributes:
        dry_run: Preview changes without modifying, renaming, or deleting files.
        delete_empty_files: Delete 0-byte files whose extension is in
            ``EMPTY_DELETABLE_EXTENSIONS``.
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


@dataclass(slots=True)
class TouchStats:
    """Summary counters collected during a scan run.

    Attributes:
        processed: Total number of files inspected.
        touched: Number of files whose timestamps were (or would be) updated.
        skipped: Number of files skipped due to out-of-range timestamps.
        renamed: Number of GitHub branch archives renamed with a date stamp.
        deleted_empty: Number of empty archive files deleted (or matched).
        invalid_files: Paths identified as corrupt or unreadable archives.
    """

    processed: int = 0
    touched: int = 0
    skipped: int = 0
    renamed: int = 0
    deleted_empty: int = 0
    invalid_files: list[Path] = field(default_factory=list)

    def record_invalid(self, path: Path) -> None:
        """Record a corrupt archive path once.

        Args:
            path: Path of the invalid archive.
        """
        if path not in self.invalid_files:
            self.invalid_files.append(path)


@dataclass(frozen=True, slots=True)
class ArchiveSource:
    """A detected archive handed to a handler.

    Attributes:
        path: Location of the file.
        ext: Lower-case, compound-aware extension (for example ``.tar.gz``).
        file_type: Detected format.
        size: File size in bytes.
    """

    path: Path
    ext: str
    file_type: FileType
    size: int


MULTI_PART_EXTENSIONS: Final[tuple[str, ...]] = tuple(
    sorted(
        (
            ".pkg.tar.zst",
            ".pkg.tar.bz2",
            ".pkg.tar.xz",
            ".pkg.tar.gz",
            ".tar.lzma",
            ".tar.bz2",
            ".tar.lz4",
            ".tar.zst",
            ".tar.gz",
            ".tar.xz",
            ".tar.lz",
            ".tar.z",
            ".cpio.lzma",
            ".cpio.bz2",
            ".cpio.lz4",
            ".cpio.zst",
            ".cpio.gz",
            ".cpio.xz",
            ".warc.gz",
        ),
        key=len,
        reverse=True,
    )
)

_ZIP_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".zip", ".puf", ".lpz", ".cpz", ".vtz", ".clz", ".ch5z", ".spz",
        ".whl", ".egg", ".jar", ".war", ".ear", ".apk", ".aab", ".ipa",
        ".xpi", ".crx", ".vsix", ".nupkg",
        ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
        ".odt", ".ods", ".odp", ".odg", ".epub", ".cbz", ".kmz", ".3mf",
        ".jmod", ".msix", ".appx", ".conda", ".kra", ".ora",
        ".mcpack", ".mcworld",
    }
)  # fmt: skip

_TAR_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {
        ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tbz2", ".tar.xz",
        ".txz", ".tar.lzma", ".tar.zst", ".tzst", ".gem",
        ".tar.lz", ".tlz", ".tar.lz4", ".tlz4", ".tar.z", ".taz", ".crate",
        ".cbt", ".pkg.tar.zst", ".pkg.tar.bz2", ".pkg.tar.xz", ".pkg.tar.gz",
    }
)  # fmt: skip

_COMMON_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".7z", ".cb7", ".rar", ".cbr", ".gz"}
)

# Extensions recorded as invalid when their header is corrupt.
FLAGGABLE_EXTENSIONS: Final[frozenset[str]] = (
    _ZIP_EXTENSIONS
    | _TAR_EXTENSIONS
    | _COMMON_EXTENSIONS
    | frozenset(
        {
            ".cab", ".deb", ".rpm", ".cpio", ".cpio.gz", ".cpio.bz2",
            ".cpio.xz", ".cpio.zst", ".cpio.lzma", ".cpio.lz4", ".xar",
            ".xip", ".lzh", ".lha", ".arj", ".ace", ".cba", ".zoo", ".alz",
            ".warc", ".warc.gz", ".squashfs", ".wim", ".swm",
        }
    )
)  # fmt: skip

# Every archive extension. Excludes .exe and .appimage. ``.zpaq`` is not
# flaggable: an encrypted ZPAQ archive has no magic to recognise.
KNOWN_ARCHIVE_EXTENSIONS: Final[frozenset[str]] = FLAGGABLE_EXTENSIONS | frozenset(
    {
        ".a", ".ar", ".pkg", ".arc", ".sit", ".iso", ".udf", ".sfs", ".snap",
        ".esd", ".vhd", ".dmg", ".zpaq",
    }
)  # fmt: skip

# Zero-byte files deleted by --delete-empty. Extensions also used by
# non-archive files (.a, .pkg, .arc, .vhd, ...) are left alone.
EMPTY_DELETABLE_EXTENSIONS: Final[frozenset[str]] = FLAGGABLE_EXTENSIONS | frozenset(
    {".iso", ".dmg"}
)
