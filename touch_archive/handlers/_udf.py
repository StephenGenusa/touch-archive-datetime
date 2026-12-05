"""Bounded ECMA-167 / UDF volume reader shared by the ISO and UDF handlers.

Private module: it registers no handlers. Layout notes: File Entry (tag 261)
modification time is at offset 84 (72 is the access time); Extended File
Entry (tag 266) modification time is at 92 (80 is the access time).
"""

from __future__ import annotations

import logging
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import ClassVar, Final

from touch_archive.binary import BinaryReader
from touch_archive.errors import CorruptArchiveError
from touch_archive.models import MAX_ARCHIVE_ENTRIES, MAX_HEADER_ALLOC_BYTES
from touch_archive.timestamps import ecma167_to_timestamp, newest_valid

logger: Final[logging.Logger] = logging.getLogger("touch_archive")


class _UdfUnsupportedError(Exception):
    """Internal: the volume uses a UDF feature this walker does not follow."""


class _UdfLimitError(Exception):
    """Internal: the walk reached its entry or directory-byte budget."""


@dataclass(frozen=True, slots=True)
class _Partition:
    start: int
    length: int


class UdfVolume:
    """Bounded ECMA-167 / UDF reader shared by the ISO and UDF handlers.

    Finds the anchor at sector 256 (2048-byte, then 512-byte sectors),
    validates every descriptor tag (identifier and checksum), reads the Main
    Volume Descriptor Sequence, resolves the File Set Descriptor through the
    Logical Volume Descriptor and walks directories from the root ICB.
    """

    _VRS_START: ClassVar[int] = 32768
    _VRS_COUNT: ClassVar[int] = 9
    _ANCHOR_SECTOR: ClassVar[int] = 256
    _MAX_VDS_SECTORS: ClassVar[int] = 4096
    _ENTRY_TAGS: ClassVar[frozenset[int]] = frozenset({261, 266})

    def __init__(self, reader: BinaryReader) -> None:
        """Wrap an open image.

        Args:
            reader: Reader over the whole image.
        """
        self._reader = reader
        self._sector = 2048
        self._partitions: dict[int, _Partition] = {}
        self._maps: list[int | None] = []
        self._budget = MAX_HEADER_ALLOC_BYTES

    @classmethod
    def has_recognition_sequence(cls, reader: BinaryReader) -> bool:
        """Return whether a ``BEA01`` plus ``NSR02``/``NSR03`` sequence exists.

        Args:
            reader: Reader over the image.
        """
        seen: set[bytes] = set()
        for index in range(cls._VRS_COUNT):
            offset = cls._VRS_START + index * 2048 + 1
            if offset + 5 > reader.size:
                break
            reader.seek(offset)
            seen.add(reader.read_exact(5))
        return b"BEA01" in seen and bool(seen & {b"NSR02", b"NSR03"})

    def newest_timestamp(self) -> float | None:
        """Return the newest file-entry modification time.

        Falls back to the Primary Volume Descriptor recording time when the
        walk is unavailable or finds nothing.

        Returns:
            POSIX seconds, or ``None``.

        Raises:
            CorruptArchiveError: If a parsed structure is bad or truncated.
        """
        anchor = self._find_anchor()
        if anchor is None:
            return None
        length, location = struct.unpack_from("<II", anchor, 16)
        recorded, lvd = self._scan_vds(location, length)
        try:
            walked = self._walk(lvd) if lvd is not None else None
        except _UdfUnsupportedError:
            walked = None
        return walked if walked is not None else newest_valid([recorded])

    @staticmethod
    def _tag_id(block: bytes) -> int | None:
        """Return the tag identifier if the 16-byte tag checksum is valid."""
        if len(block) < 16:
            return None
        if (sum(block[0:4]) + sum(block[5:16])) & 0xFF != block[4]:
            return None
        ident: int = struct.unpack_from("<H", block, 0)[0]
        return ident

    def _find_anchor(self) -> bytes | None:
        for sector in (2048, 512):
            offset = self._ANCHOR_SECTOR * sector
            if offset + sector > self._reader.size:
                continue
            self._reader.seek(offset)
            block = self._reader.read_exact(sector)
            if self._tag_id(block) == 2:
                self._sector = sector
                return block
        return None

    def _scan_vds(
        self, location: int, length: int
    ) -> tuple[float | None, bytes | None]:
        """Read the PVD time, partitions and the first LVD from the VDS."""
        sector = self._sector
        count = min(length // sector, self._MAX_VDS_SECTORS)
        if location * sector + count * sector > self._reader.size:
            raise CorruptArchiveError("UDF volume descriptor sequence truncated")
        recorded: float | None = None
        lvd: bytes | None = None
        for index in range(count):
            self._reader.seek((location + index) * sector)
            block = self._reader.read_exact(sector)
            ident = self._tag_id(block)
            if ident == 8:
                break
            if ident == 1 and recorded is None:
                recorded = ecma167_to_timestamp(block[376:388])
            elif ident == 5:
                number: int = struct.unpack_from("<H", block, 22)[0]
                start, plen = struct.unpack_from("<II", block, 188)
                self._partitions.setdefault(number, _Partition(start, plen))
            elif ident == 6 and lvd is None:
                lvd = block
        return recorded, lvd

    def _parse_maps(self, lvd: bytes) -> None:
        """Map partition reference numbers to partition numbers.

        Type 1 maps and sparable type 2 maps are readable; metadata and
        virtual maps are recorded as ``None`` (unsupported).
        """
        table_len, count = struct.unpack_from("<II", lvd, 264)
        if 440 + table_len > len(lvd) or count > table_len:
            raise CorruptArchiveError("UDF partition map table overruns the LVD")
        pos = 440
        end = 440 + table_len
        for _ in range(count):
            if pos + 2 > end:
                raise CorruptArchiveError("UDF partition map truncated")
            map_type, map_len = lvd[pos], lvd[pos + 1]
            if map_len < 6 or pos + map_len > end:
                raise CorruptArchiveError("bad UDF partition map length")
            if map_type == 1:
                self._maps.append(struct.unpack_from("<H", lvd, pos + 4)[0])
            elif (
                map_len >= 40 and lvd[pos + 5 : pos + 28] == b"*UDF Sparable Partition"
            ):
                self._maps.append(struct.unpack_from("<H", lvd, pos + 38)[0])
            else:
                self._maps.append(None)
            pos += map_len

    def _partition(self, ref: int) -> _Partition:
        """Return the partition that reference number ``ref`` maps to."""
        if self._maps:
            if ref >= len(self._maps):
                raise CorruptArchiveError(f"UDF partition reference {ref} unknown")
            number = self._maps[ref]
            if number is None:
                raise _UdfUnsupportedError("metadata or virtual partition")
        elif len(self._partitions) == 1 and ref == 0:
            number = next(iter(self._partitions))
        else:
            raise _UdfUnsupportedError("no partition map")
        partition = self._partitions.get(number)
        if partition is None:
            raise CorruptArchiveError(f"UDF partition {number} has no descriptor")
        return partition

    def _block_offset(self, ref: int, lbn: int) -> int:
        """Return the byte offset of logical block ``lbn`` in partition ``ref``."""
        partition = self._partition(ref)
        if lbn >= partition.length:
            raise CorruptArchiveError(f"UDF block {lbn} outside its partition")
        return (partition.start + lbn) * self._sector

    def _extent_fits(self, ref: int, lbn: int, length: int) -> bool:
        """Return whether an extent of ``length`` bytes ends inside its partition."""
        partition = self._partition(ref)
        return lbn * self._sector + length <= partition.length * self._sector

    def _read_descriptor(self, ref: int, lbn: int, idents: frozenset[int]) -> bytes:
        offset = self._block_offset(ref, lbn)
        if offset + self._sector > self._reader.size:
            raise CorruptArchiveError("UDF descriptor beyond end of image")
        self._reader.seek(offset)
        block = self._reader.read_exact(self._sector)
        if self._tag_id(block) not in idents:
            raise CorruptArchiveError(f"bad UDF descriptor tag at block {lbn}")
        return block

    def _walk(self, lvd: bytes) -> float | None:
        block_size: int = struct.unpack_from("<I", lvd, 212)[0]
        if block_size != self._sector:
            raise _UdfUnsupportedError("logical block size differs from sector size")
        self._parse_maps(lvd)
        _, fsd_lbn, fsd_ref = struct.unpack_from("<IIH", lvd, 248)
        fsd = self._read_descriptor(fsd_ref, fsd_lbn, frozenset({256}))
        _, root_lbn, root_ref = struct.unpack_from("<IIH", fsd, 400)
        root = (root_ref, root_lbn)
        visited: set[tuple[int, int]] = {root}
        stack = [root]
        candidates: list[float | None] = []
        count = 0
        try:
            while stack:
                ref, lbn = stack.pop()
                entry = self._read_descriptor(ref, lbn, self._ENTRY_TAGS)
                for chars, child in self._fids(self._directory_data(entry, ref)):
                    count += 1
                    if count > MAX_ARCHIVE_ENTRIES:
                        raise _UdfLimitError("entry limit")
                    if chars & 0x0C:  # deleted (0x04) or parent (0x08)
                        continue
                    child_entry = self._read_descriptor(*child, self._ENTRY_TAGS)
                    candidates.append(self._modification_time(child_entry))
                    if chars & 0x02 and child not in visited:
                        visited.add(child)
                        stack.append(child)
        except _UdfLimitError as exc:
            logger.debug("UDF %s reached; stopping the walk", exc)
        return newest_valid(candidates)

    @staticmethod
    def _modification_time(entry: bytes) -> float | None:
        offset = 84 if struct.unpack_from("<H", entry, 0)[0] == 261 else 92
        return ecma167_to_timestamp(entry[offset : offset + 12])

    def _directory_data(self, entry: bytes, ref: int) -> bytes:
        """Return a directory's data (its File Identifier Descriptors)."""
        strategy: int = struct.unpack_from("<H", entry, 20)[0]
        if strategy != 4:
            raise _UdfUnsupportedError(f"ICB strategy {strategy}")
        ad_type = struct.unpack_from("<H", entry, 34)[0] & 0x07
        info_len: int = struct.unpack_from("<Q", entry, 56)[0]
        if struct.unpack_from("<H", entry, 0)[0] == 261:
            ea_len, ad_len = struct.unpack_from("<II", entry, 168)
            start = 176 + ea_len
        else:
            ea_len, ad_len = struct.unpack_from("<II", entry, 208)
            start = 216 + ea_len
        if start + ad_len > len(entry):
            raise CorruptArchiveError("UDF allocation descriptors overrun the ICB")
        ads = entry[start : start + ad_len]
        if ad_type == 3 and info_len > ad_len:
            raise CorruptArchiveError("UDF embedded data shorter than its length")
        if info_len > self._budget:
            raise _UdfLimitError("directory byte budget")
        self._budget -= info_len
        if ad_type == 3:
            return ads[:info_len]
        if ad_type not in (0, 1):
            raise _UdfUnsupportedError(f"allocation descriptor type {ad_type}")
        return self._read_extents(ads, ad_type, ref, info_len)

    def _read_extents(self, ads: bytes, ad_type: int, ref: int, info_len: int) -> bytes:
        size = 8 if ad_type == 0 else 16
        parts: list[bytes] = []
        remaining = info_len
        skipped = False
        for pos in range(0, len(ads) - size + 1, size):
            if remaining <= 0:
                break
            raw_len, lbn = struct.unpack_from("<II", ads, pos)
            ext_ref = ref if ad_type == 0 else struct.unpack_from("<H", ads, pos + 8)[0]
            extent_len = raw_len & 0x3FFFFFFF
            if extent_len == 0:
                break
            if raw_len >> 30 != 0:
                raise _UdfUnsupportedError("unrecorded or continuation extent")
            take = min(extent_len, remaining)
            if not self._extent_fits(ext_ref, lbn, take):
                logger.debug("UDF extent at block %d leaves its partition", lbn)
                skipped = True
                continue
            self._reader.seek(self._block_offset(ext_ref, lbn))
            parts.append(self._reader.read_exact(take))
            remaining -= take
        if remaining > 0 and not skipped:
            raise CorruptArchiveError("UDF directory extents shorter than its length")
        return b"".join(parts)

    def _fids(self, data: bytes) -> Iterator[tuple[int, tuple[int, int]]]:
        """Yield ``(characteristics, (ref, lbn))`` for every FID, live or not."""
        pos = 0
        while pos + 38 <= len(data):
            if self._tag_id(data[pos : pos + 16]) != 257:
                raise CorruptArchiveError(f"bad UDF file identifier at {pos}")
            chars, fi_len = data[pos + 18], data[pos + 19]
            lbn, ref = struct.unpack_from("<IH", data, pos + 24)
            iu_len: int = struct.unpack_from("<H", data, pos + 36)[0]
            yield chars, (ref, lbn)
            pos += (38 + iu_len + fi_len + 3) & ~3
