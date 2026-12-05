"""Header-based file-type detection.

Detection is driven by an ordered table of :class:`SignatureRule` objects that
:meth:`FileTypeDetector.sniff` evaluates against the first
:attr:`FileTypeDetector.HEADER_BYTES` bytes of a file. Rules that need seeks
(optical discs, trailer-based disk images, AppImage and ZIP self-extractors) are
applied by :meth:`FileTypeDetector.detect` after the header rules found nothing.
"""

from __future__ import annotations

import os
import re
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, ClassVar, Final

from touch_archive.models import MULTI_PART_EXTENSIONS, FileType

_ISO_OFFSETS: Final[tuple[int, ...]] = (32769, 34817, 36865)
_ISO_MIN_SIZE: Final[int] = 32774
_UDF_START: Final[int] = 32769
_UDF_END: Final[int] = 49153
_UDF_STEP: Final[int] = 2048
_TRAILER_SIZE: Final[int] = 512
_DMG_VERSION: Final[int] = 4
_VHD_FORMAT_VERSION: Final[int] = 0x00010000
_EOCD_MAGIC: Final[bytes] = b"PK\x05\x06"
_EOCD_SIZE: Final[int] = 22
_EOCD_SEARCH_BYTES: Final[int] = 65558
_APPIMAGE_SCAN_BYTES: Final[int] = 1024 * 1024
_HEIF_BRANDS: Final[frozenset[bytes]] = frozenset(
    {b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis"}
)
_LZH_RE: Final[re.Pattern[bytes]] = re.compile(rb"-(?:lh[0-7d]|lz[s45]|pm[0-2])-\Z")
_SIT_PREFIXES: Final[tuple[bytes, ...]] = (
    b"SIT!", b"ST46", b"ST50", b"ST60", b"ST65", b"STin", b"STi2", b"STi3", b"STi4",
)  # fmt: skip
_LZMA_EXTENSIONS: Final[frozenset[str]] = frozenset({".tar.lzma", ".tlz", ".cpio.lzma"})
# SquashFS superblock magics: little-endian ``hsqs`` and big-endian ``sqsh``
# (mainline), plus vendor LZMA variants. The value is the byte order of the
# version field; ``None`` means either order is accepted.
SQUASHFS_MAGICS: Final[dict[bytes, str | None]] = {
    b"hsqs": "<",
    b"sqsh": ">",
    b"shsq": "<",
    b"qshs": ">",
    b"hsqt": "<",
    b"tqsh": ">",
    b"sqlz": None,
}
_SQUASHFS_MAJORS: Final[range] = range(1, 5)
OLE2_MAGIC: Final[bytes] = bytes.fromhex("D0CF11E0A1B11AE1")

Validator = Callable[[bytes, str], bool]


def split_extension(path: str | os.PathLike[str]) -> tuple[str, str]:
    """Split a path into ``(root, extension)`` honouring multi-part extensions.

    Multi-part extensions such as ``.tar.gz`` or ``.pkg.tar.zst`` are matched
    case-insensitively against ``MULTI_PART_EXTENSIONS``; the original casing is
    preserved in the returned parts.

    Args:
        path: File name or path.

    Returns:
        A ``(root, extension)`` tuple whose concatenation equals the input.
    """
    text = os.fspath(path)
    name = os.path.basename(text)
    lowered = name.lower()
    for multi in MULTI_PART_EXTENSIONS:
        if lowered.endswith(multi) and len(name) > len(multi):
            cut = len(text) - len(multi)
            return text[:cut], text[cut:]
    return os.path.splitext(text)


@dataclass(frozen=True, slots=True)
class SignatureRule:
    """One header signature mapping bytes at an offset to a file type.

    Attributes:
        file_type: Type reported when the rule matches.
        magics: Alternative byte strings, any of which may match at ``offset``.
            An empty tuple means "no fixed magic"; only the validator decides.
        offset: Offset in the header where each magic must appear.
        validator: Optional extra check called with ``(head, ext)``.

    Raises:
        ValueError: If the rule has neither magics nor a validator.
    """

    file_type: FileType
    magics: tuple[bytes, ...] = ()
    offset: int = 0
    validator: Validator | None = None

    def __post_init__(self) -> None:
        """Reject rules that would match every file."""
        if not self.magics and self.validator is None:
            raise ValueError("a rule needs a magic or a validator")

    def matches(self, head: bytes, ext: str) -> bool:
        """Return whether ``head`` satisfies this rule.

        Args:
            head: Leading bytes of the file.
            ext: Lower-cased extension of the file, possibly empty.

        Returns:
            ``True`` if the magic (when given) and validator both accept.
        """
        if self.magics and not any(
            head.startswith(magic, self.offset) for magic in self.magics
        ):
            return False
        return self.validator is None or self.validator(head, ext)


def _is_compress_z(head: bytes, _ext: str) -> bool:
    if len(head) < 3:
        return False
    return 9 <= (head[2] & 0x1F) <= 16 and (head[2] & 0x60) == 0


def _is_xar(head: bytes, _ext: str) -> bool:
    return len(head) >= 6 and struct.unpack_from(">H", head, 4)[0] >= 28


def _is_binary_cpio(head: bytes, _ext: str) -> bool:
    if len(head) < 26:
        return False
    endian = "<" if head[:2] == b"\xc7\x71" else ">"
    mode: int = struct.unpack_from(f"{endian}H", head, 6)[0]
    namesize: int = struct.unpack_from(f"{endian}H", head, 20)[0]
    return 1 <= namesize <= 4096 and (mode & 0o170000) != 0


def _is_vhd_footer(head: bytes, _ext: str = "") -> bool:
    """Return whether ``head`` starts with a VHD footer cookie and version."""
    if len(head) < 16 or not head.startswith(b"conectix"):
        return False
    version: int = struct.unpack_from(">I", head, 12)[0]
    return version == _VHD_FORMAT_VERSION


def _is_squashfs(head: bytes, _ext: str) -> bool:
    """Accept a SquashFS magic followed by a plausible major version (1-4)."""
    if len(head) < 30 or head[:4] not in SQUASHFS_MAGICS:
        return False
    order = SQUASHFS_MAGICS[head[:4]]
    orders = (order,) if order is not None else ("<", ">")
    return any(
        struct.unpack_from(f"{end}H", head, 28)[0] in _SQUASHFS_MAJORS for end in orders
    )


def _is_arj(head: bytes, _ext: str) -> bool:
    if len(head) < 5:
        return False
    return struct.unpack_from("<H", head, 2)[0] <= 2600 and head[4] >= 30


def _is_zoo(head: bytes, _ext: str) -> bool:
    return head[20:24] == b"\xdc\xa7\xc4\xfd"


def _is_sit(head: bytes, _ext: str) -> bool:
    if head.startswith(b"StuffIt (c)1997-"):
        return True
    return head[:4] in _SIT_PREFIXES and head[10:14] == b"rLau"


def _is_lzh(head: bytes, _ext: str) -> bool:
    return len(head) >= 7 and _LZH_RE.match(head[2:7]) is not None


def _is_bzip2(head: bytes, _ext: str) -> bool:
    return len(head) >= 4 and head[3:4] in (
        b"1",
        b"2",
        b"3",
        b"4",
        b"5",
        b"6",
        b"7",
        b"8",
        b"9",
    )


def _is_tar(head: bytes, _ext: str) -> bool:
    return head[257:262] == b"ustar"


def _is_pdf(head: bytes, _ext: str) -> bool:
    if head.startswith((b"\x7fELF", b"MZ")):
        return False  # executables may embed the marker; let seek rules run
    # Leading junk before %PDF- is tolerated, as in v2.
    return b"%PDF-" in head[:1024]


def _is_webp(head: bytes, _ext: str) -> bool:
    return head[:4] == b"RIFF" and head[8:12] == b"WEBP"


def _is_heif(head: bytes, _ext: str) -> bool:
    return head[4:8] == b"ftyp" and head[8:12] in _HEIF_BRANDS


def _is_ioc(head: bytes, ext: str) -> bool:
    stripped = head.lstrip()
    if not stripped.startswith((b"<?xml", b"<ioc")):
        return False
    lowered = stripped.lower()
    return b"<authored_date>" in lowered or b"openioc" in lowered or ext == ".ioc"


def _is_arc(head: bytes, ext: str) -> bool:
    if ext != ".arc" or len(head) < 15:
        return False
    method = head[1]
    if not (1 <= method <= 11 or 20 <= method <= 39):
        return False
    name = head[2:15]
    stem = name.split(b"\x00", 1)[0]
    padding = name[len(stem) :]
    return (
        len(stem) > 0
        and all(0x20 <= b < 0x7F for b in stem)
        and not padding.strip(b"\x00")
    )


def _is_lzma_alone(head: bytes, ext: str) -> bool:
    if ext not in _LZMA_EXTENSIONS or len(head) < 13:
        return False
    if head[0] >= 225:
        return False
    dict_size: int = struct.unpack_from("<I", head, 1)[0]
    return 4096 <= dict_size <= 0x80000000


SIGNATURE_RULES: Final[tuple[SignatureRule, ...]] = (
    SignatureRule(FileType.ZIP, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")),
    SignatureRule(FileType.CRX, (b"Cr24",)),
    SignatureRule(FileType.JMOD, (b"JM\x01\x00",)),
    SignatureRule(FileType.SEVENZIP, (b"7z\xbc\xaf\x27\x1c",)),
    SignatureRule(FileType.RAR, (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")),
    SignatureRule(FileType.GZIP, (b"\x1f\x8b",)),
    SignatureRule(FileType.BZIP2, (b"BZh",), validator=_is_bzip2),
    SignatureRule(FileType.XZ, (b"\xfd7zXZ\x00",)),
    SignatureRule(FileType.ZSTD, (b"\x28\xb5\x2f\xfd",)),
    SignatureRule(FileType.LZIP, (b"LZIP\x01",)),
    SignatureRule(FileType.LZ4, (b"\x04\x22\x4d\x18",)),
    SignatureRule(FileType.COMPRESS_Z, (b"\x1f\x9d",), validator=_is_compress_z),
    SignatureRule(FileType.TAR, validator=_is_tar),
    SignatureRule(FileType.CAB, (b"MSCF\x00\x00\x00\x00", b"ISc(")),
    SignatureRule(FileType.AR, (b"!<arch>\n",)),
    SignatureRule(FileType.RPM, (b"\xed\xab\xee\xdb",)),
    SignatureRule(FileType.XAR, (b"xar!",), validator=_is_xar),
    SignatureRule(FileType.CPIO, (b"070701", b"070702", b"070707")),
    SignatureRule(FileType.CPIO, (b"\xc7\x71", b"\x71\xc7"), validator=_is_binary_cpio),
    SignatureRule(FileType.WIM, (b"MSWIM\x00\x00\x00", b"WLPWM\x00\x00\x00")),
    SignatureRule(FileType.SQUASHFS, tuple(SQUASHFS_MAGICS), validator=_is_squashfs),
    SignatureRule(FileType.ZPAQ, (b"7kSt", b"zPQ")),
    SignatureRule(FileType.WARC, (b"WARC/",)),
    SignatureRule(FileType.ACE, (b"**ACE**",), offset=7),
    SignatureRule(FileType.ARJ, (b"\x60\xea",), validator=_is_arj),
    SignatureRule(FileType.ALZ, (b"ALZ\x01",)),
    SignatureRule(FileType.ZOO, (b"ZOO ",), validator=_is_zoo),
    SignatureRule(FileType.SIT, validator=_is_sit),
    SignatureRule(FileType.LZH, validator=_is_lzh),
    SignatureRule(FileType.VHD, (b"conectix",), validator=_is_vhd_footer),
    SignatureRule(FileType.OLE2, (OLE2_MAGIC,)),
    SignatureRule(FileType.PDF, validator=_is_pdf),
    SignatureRule(FileType.IMAGE_EXIF, (b"\xff\xd8\xff",)),
    SignatureRule(FileType.IMAGE_EXIF, (b"II\x2a\x00", b"MM\x00\x2a")),
    SignatureRule(FileType.IMAGE_EXIF, (b"\x89PNG\r\n\x1a\n",)),
    SignatureRule(FileType.IMAGE_EXIF, validator=_is_webp),
    SignatureRule(FileType.IMAGE_EXIF, validator=_is_heif),
    SignatureRule(FileType.IOC, validator=_is_ioc),
    # Weak, extension-assisted rules come last.
    SignatureRule(FileType.ARC, (b"\x1a",), validator=_is_arc),
    SignatureRule(FileType.LZMA, validator=_is_lzma_alone),
)


def _squashfs_le_v4(data: bytes, at: int = 0) -> bool:
    """Return whether ``data`` holds a little-endian SquashFS 4 superblock at ``at``."""
    if data[at : at + 4] != b"hsqs" or len(data) < at + 30:
        return False
    version: int = struct.unpack_from("<H", data, at + 28)[0]
    return version == 4


class FileTypeDetector:
    """Identify file formats from header bytes, trailers and fixed offsets."""

    HEADER_BYTES: ClassVar[int] = 4096

    def sniff(self, head: bytes, *, ext: str = "") -> FileType | None:
        """Classify a file from its leading bytes only (no I/O).

        Args:
            head: Up to :attr:`HEADER_BYTES` leading bytes of the file.
            ext: Lower-cased extension (possibly multi-part) for the
                extension-assisted rules.

        Returns:
            The matching type, or ``None``.
        """
        if not head:
            return None
        for rule in SIGNATURE_RULES:
            if rule.matches(head, ext):
                return rule.file_type
        return None

    def detect(self, path: Path) -> FileType | None:
        """Identify the type of the file at ``path``.

        Args:
            path: File to inspect.

        Returns:
            The detected type, or ``None`` if unknown or empty.

        Raises:
            OSError: If the file cannot be opened or read.
        """
        ext = split_extension(path.name)[1].lower()
        with path.open("rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            head = fh.read(self.HEADER_BYTES)
            if not head:
                return None
            # Trailers win: a DMG or fixed VHD starts with arbitrary payload.
            trailer = self._trailer_image(fh, size)
            if trailer is not None:
                return trailer
            found = self.sniff(head, ext=ext)
            if found is not None:
                return found
            return self._detect_with_seeks(fh, head, size)

    def _detect_with_seeks(
        self, fh: BinaryIO, head: bytes, size: int
    ) -> FileType | None:
        if head.startswith(b"\x7fELF"):
            return self._appimage(fh, head, size)
        if head.startswith(b"MZ") and size >= 64 and self._has_zip_eocd(fh, size):
            return FileType.ZIP_SFX
        return self._optical(fh, size)

    @staticmethod
    def _read_at(fh: BinaryIO, offset: int, length: int) -> bytes:
        fh.seek(offset)
        return fh.read(length)

    def _optical(self, fh: BinaryIO, size: int) -> FileType | None:
        if size < _ISO_MIN_SIZE:
            return None
        for offset in _ISO_OFFSETS:
            if size >= offset + 5 and self._read_at(fh, offset, 5) == b"CD001":
                return FileType.ISO
        seen: set[bytes] = set()
        for offset in range(_UDF_START, _UDF_END + 1, _UDF_STEP):
            if size < offset + 5:
                break
            seen.add(self._read_at(fh, offset, 5))
        if b"BEA01" in seen and seen & {b"NSR02", b"NSR03"}:
            return FileType.UDF
        return None

    def _trailer_image(self, fh: BinaryIO, size: int) -> FileType | None:
        """Classify DMG (``koly``) and VHD footers from the last 512 bytes."""
        if size < _TRAILER_SIZE:
            return None
        block = self._read_at(fh, size - _TRAILER_SIZE, _TRAILER_SIZE)
        if block.startswith(b"koly") and len(block) >= 12:
            version, header_size = struct.unpack_from(">II", block, 4)
            if version == _DMG_VERSION and header_size == _TRAILER_SIZE:
                return FileType.DMG
        # 512-byte footer, or the 511-byte footer some old tools wrote.
        if _is_vhd_footer(block) or _is_vhd_footer(block[1:]):
            return FileType.VHD
        return None

    @staticmethod
    def _has_zip_eocd(fh: BinaryIO, size: int) -> bool:
        span = min(size, _EOCD_SEARCH_BYTES)
        fh.seek(size - span)
        tail = fh.read(span)
        pos = tail.rfind(_EOCD_MAGIC)
        while pos != -1:
            if pos + _EOCD_SIZE <= len(tail):
                comment_len = struct.unpack_from("<H", tail, pos + 20)[0]
                if comment_len == len(tail) - pos - _EOCD_SIZE:
                    return True
            pos = tail.rfind(_EOCD_MAGIC, 0, pos)
        return False

    def _appimage(self, fh: BinaryIO, head: bytes, size: int) -> FileType | None:
        if head[8:11] != b"AI\x02" or len(head) < 64:
            return None
        if head[4] not in (1, 2) or head[5] not in (1, 2):
            return None
        end = ">" if head[5] == 2 else "<"
        if head[4] == 2:
            shoff = struct.unpack_from(f"{end}Q", head, 40)[0]
            entsize, count = struct.unpack_from(f"{end}HH", head, 58)
        else:
            shoff = struct.unpack_from(f"{end}I", head, 32)[0]
            entsize, count = struct.unpack_from(f"{end}HH", head, 46)
        offset = shoff + entsize * count
        if offset + 30 <= size and _squashfs_le_v4(self._read_at(fh, offset, 30)):
            return FileType.SQUASHFS
        window = self._read_at(fh, 0, _APPIMAGE_SCAN_BYTES)
        pos = window.find(b"hsqs")
        while pos != -1:
            if _squashfs_le_v4(window, pos):
                return FileType.SQUASHFS
            pos = window.find(b"hsqs", pos + 1)
        return None
