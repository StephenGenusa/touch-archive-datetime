"""Streaming decompressors for the compressed wrappers around TAR and CPIO.

The stdlib covers gzip, bzip2, xz and lzma-alone, and zstd when
``compression.zstd`` (Python 3.14+) or ``backports.zstd`` is importable. Lzip,
the LZ4 frame format and Unix ``compress`` (``.Z``) are decoded here in pure
Python. Every reader decodes incrementally: it reads its input in chunks of at
most 64 KiB and keeps only the state its format needs (the LZMA decoder for
lzip, a 64 KiB history window plus the current block for LZ4, the string table
for LZW), so ``tarfile.open(fileobj=reader, mode="r|")`` can stream an archive
without holding it in memory.

The caller enforces ``MAX_PURE_PYTHON_STREAM_BYTES``; these readers do not.
:func:`open_decompressed` enforces the decompression work budget for every
format: once the output exceeds both ``DECOMPRESSION_RATIO_FLOOR_BYTES`` and
``MAX_DECOMPRESSION_RATIO`` times the compressed size, reading raises
:class:`DecompressionLimitError`.
"""

from __future__ import annotations

import bz2
import gzip
import importlib
import io
import lzma
import struct
import zlib
from abc import abstractmethod
from collections.abc import Buffer, Callable
from types import ModuleType
from typing import BinaryIO, Final, cast

import touch_archive.models as models
from touch_archive.errors import CorruptArchiveError
from touch_archive.models import FileType

_CHUNK: Final[int] = 64 * 1024


class DecompressionLimitError(Exception):
    """Decompressed output exceeded the work budget of its compressed input.

    Deliberately not an ``OSError``, ``CorruptArchiveError``, ``ValueError``
    or ``EOFError``, so neither ``tarfile`` nor a handler's corrupt-data
    handling can turn it into a "corrupt" verdict. Handlers catch it and skip
    the file.
    """


# --- shared plumbing --------------------------------------------------------


class _Input:
    """Chunked reader over a binary stream with a small look-ahead buffer.

    Reads the underlying stream in chunks of at most 64 KiB and serves exact
    byte counts from the buffered chunk.
    """

    def __init__(self, raw: BinaryIO) -> None:
        self.raw = raw
        self._buf = b""
        self._off = 0

    def _refill(self) -> bool:
        chunk = self.raw.read(_CHUNK)
        if not chunk:
            return False
        rest = self._buf[self._off :]
        self._buf = rest + chunk if rest else chunk
        self._off = 0
        return True

    def read(self, size: int) -> bytes:
        """Return up to ``size`` bytes; fewer only at end of input."""
        if len(self._buf) - self._off >= size:
            data = self._buf[self._off : self._off + size]
            self._off += size
            return data
        collected = bytearray(self._buf[self._off :])
        self._buf = b""
        self._off = 0
        while len(collected) < size:
            chunk = self.raw.read(_CHUNK)
            if not chunk:
                break
            collected += chunk
        if len(collected) > size:
            self._buf = bytes(collected[size:])
            del collected[size:]
        return bytes(collected)

    def read_chunk(self) -> bytes:
        """Return the buffered bytes, or the next chunk if none are buffered."""
        if self._off >= len(self._buf) and not self._refill():
            return b""
        data = self._buf[self._off :]
        self._buf = b""
        self._off = 0
        return data

    def unread(self, data: bytes) -> None:
        """Push ``data`` back so the next read returns it first."""
        self._buf = data + self._buf[self._off :]
        self._off = 0

    def read_exact(self, size: int, what: str) -> bytes:
        """Return exactly ``size`` bytes.

        Raises:
            CorruptArchiveError: If the input ends first.
        """
        data = self.read(size)
        if len(data) != size:
            raise CorruptArchiveError(f"truncated {what}")
        return data

    def skip(self, size: int, what: str) -> None:
        """Discard exactly ``size`` bytes.

        Raises:
            CorruptArchiveError: If the input ends first.
        """
        while size > 0:
            step = min(size, _CHUNK)
            self.read_exact(step, what)
            size -= step


class _DecodingReader(io.RawIOBase):
    """Base for readers that decode into a pending output buffer."""

    def __init__(self, raw: BinaryIO) -> None:
        super().__init__()
        self._in = _Input(raw)
        self._pending = bytearray()
        self._pending_off = 0
        self._eof = False
        self._owns_raw = True

    def readable(self) -> bool:
        """Return ``True``: the reader supports reading."""
        return True

    def readinto(self, buffer: Buffer) -> int:
        """Decode into ``buffer``.

        Args:
            buffer: Writable buffer to fill.

        Returns:
            The number of bytes written, ``0`` at end of stream.

        Raises:
            CorruptArchiveError: If the compressed data is malformed or truncated.
        """
        view = memoryview(buffer).cast("B")
        while len(self._pending) - self._pending_off == 0 and not self._eof:
            self._pending.clear()
            self._pending_off = 0
            if not self._fill():
                self._eof = True
        start = self._pending_off
        count = min(len(view), len(self._pending) - start)
        view[:count] = self._pending[start : start + count]
        self._pending_off += count
        return count

    def close(self) -> None:
        """Close the reader and the underlying stream."""
        if not self.closed and self._owns_raw:
            self._in.raw.close()
        super().close()

    def _release_raw(self) -> None:
        """Stop owning the underlying stream: ``close()`` leaves it open."""
        self._owns_raw = False

    @abstractmethod
    def _fill(self) -> bool:
        """Append decoded bytes to ``self._pending``.

        Returns:
            ``False`` at a clean end of stream, else ``True``.
        """


# --- lzip -------------------------------------------------------------------

_LZIP_MAGIC: Final[bytes] = b"LZIP"
_LZIP_HEADER_SIZE: Final[int] = 6
_LZIP_TRAILER: Final[struct.Struct] = struct.Struct("<IQQ")
_LZIP_MIN_DICT: Final[int] = 4 * 1024
_LZIP_MAX_DICT: Final[int] = 512 * 1024 * 1024


class LzipReader(_DecodingReader):
    """Decode an lzip stream (one or more members) incrementally.

    Each member is a 6-byte header (``LZIP``, version 1, coded dictionary
    size), a raw LZMA1 stream (lc=3, lp=0, pb=2) ending with an end-of-stream
    marker, and a 20-byte trailer (CRC32, data size, member size). The trailer
    is verified. Bytes after the last member that do not start with ``LZIP``
    are ignored, as ``lzip`` does.
    """

    def __init__(self, raw: BinaryIO) -> None:
        """Initialise the reader.

        Args:
            raw: Binary stream positioned at the first member header.
        """
        super().__init__(raw)
        self._decoder: lzma.LZMADecompressor | None = None
        self._members = 0
        self._crc = 0
        self._data_size = 0
        self._packed_size = 0

    def _fill(self) -> bool:
        if self._decoder is None and not self._start_member():
            return False
        decoder = self._decoder
        assert decoder is not None
        data = b""
        if decoder.needs_input:
            data = self._in.read_chunk()
            if not data:
                raise CorruptArchiveError("truncated lzip member")
        try:
            out = decoder.decompress(data, _CHUNK)
        except lzma.LZMAError as exc:
            raise CorruptArchiveError(f"bad lzip data: {exc}") from exc
        self._packed_size += len(data)
        self._crc = zlib.crc32(out, self._crc)
        self._data_size += len(out)
        self._pending += out
        if decoder.eof:
            unused = decoder.unused_data
            self._packed_size -= len(unused)
            self._in.unread(unused)
            self._finish_member()
        return True

    def _start_member(self) -> bool:
        header = self._in.read(_LZIP_HEADER_SIZE)
        if self._members:
            magic = header[: len(_LZIP_MAGIC)]
            if not header or magic != _LZIP_MAGIC[: len(magic)]:
                return False  # end of input, or trailing data after the last member
        elif not header:
            raise CorruptArchiveError("empty lzip stream")
        if len(header) < _LZIP_HEADER_SIZE:
            raise CorruptArchiveError("truncated lzip header")
        if header[:4] != _LZIP_MAGIC:
            raise CorruptArchiveError("bad lzip magic")
        if header[4] != 1:
            raise CorruptArchiveError(f"unsupported lzip version {header[4]}")
        dict_size = _lzip_dict_size(header[5])
        self._decoder = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[
                {
                    "id": lzma.FILTER_LZMA1,
                    "dict_size": dict_size,
                    "lc": 3,
                    "lp": 0,
                    "pb": 2,
                }
            ],
        )
        self._crc = 0
        self._data_size = 0
        self._packed_size = 0
        return True

    def _finish_member(self) -> None:
        trailer = self._in.read_exact(_LZIP_TRAILER.size, "lzip trailer")
        crc, data_size, member_size = _LZIP_TRAILER.unpack(trailer)
        if data_size != self._data_size:
            raise CorruptArchiveError("lzip data size mismatch")
        if crc != self._crc:
            raise CorruptArchiveError("lzip CRC mismatch")
        expected = _LZIP_HEADER_SIZE + self._packed_size + _LZIP_TRAILER.size
        if member_size != expected:
            raise CorruptArchiveError("lzip member size mismatch")
        self._decoder = None
        self._members += 1


def _lzip_dict_size(code: int) -> int:
    """Decode the lzip coded dictionary size byte.

    Raises:
        CorruptArchiveError: If the size is outside 4 KiB..512 MiB.
    """
    base = 1 << (code & 0x1F)
    size = base - (base // 16) * ((code >> 5) & 7)
    if not _LZIP_MIN_DICT <= size <= _LZIP_MAX_DICT:
        raise CorruptArchiveError(f"bad lzip dictionary size {size}")
    return size


# --- LZ4 frame ----------------------------------------------------------------

_LZ4_MAGIC: Final[int] = 0x184D2204
_LZ4_SKIPPABLE_MASK: Final[int] = 0xFFFFFFF0
_LZ4_SKIPPABLE: Final[int] = 0x184D2A50
_LZ4_WINDOW: Final[int] = 64 * 1024
_LZ4_BLOCK_SIZES: Final[dict[int, int]] = {
    4: 64 * 1024,
    5: 256 * 1024,
    6: 1024 * 1024,
    7: 4 * 1024 * 1024,
}


class Lz4FrameReader(_DecodingReader):
    """Decode LZ4 frames (one or more, concatenated) incrementally.

    Implements the LZ4 frame format only; the legacy frame is rejected.
    Skippable frames are skipped. The content checksum (xxHash32 of the
    decoded frame) and the declared content size are verified when present.
    The header checksum and block checksums are skipped, not verified.
    """

    def __init__(self, raw: BinaryIO) -> None:
        """Initialise the reader.

        Args:
            raw: Binary stream positioned at the first frame.
        """
        super().__init__(raw)
        self._in_frame = False
        self._frames = 0
        self._independent = True
        self._block_checksum = False
        self._content_checksum = False
        self._content_size: int | None = None
        self._block_max = 0
        self._produced = 0
        self._hasher: _Xxh32 | None = None
        self._history = b""

    def _fill(self) -> bool:
        if not self._in_frame and not self._start_frame():
            return False
        word = self._in.read_exact(4, "LZ4 block size")
        (value,) = struct.unpack("<I", word)
        if value == 0:
            self._end_frame()
            return True
        size = value & 0x7FFFFFFF
        if size > self._block_max:
            raise CorruptArchiveError("LZ4 block larger than the frame maximum")
        data = self._in.read_exact(size, "LZ4 block")
        if self._block_checksum:
            self._in.read_exact(4, "LZ4 block checksum")
        history = b"" if self._independent else self._history
        if value & 0x80000000:
            block = data
        else:
            block = _lz4_decode_block(data, history, self._block_max)
        self._produced += len(block)
        if self._hasher is not None:
            self._hasher.update(block)
        self._pending += block
        if not self._independent:
            self._history = (history + block)[-_LZ4_WINDOW:]
        return True

    def _start_frame(self) -> bool:
        while True:
            word = self._in.read(4)
            if not word:
                if self._frames:
                    return False
                raise CorruptArchiveError("empty LZ4 stream")
            if len(word) < 4:
                raise CorruptArchiveError("truncated LZ4 magic")
            (magic,) = struct.unpack("<I", word)
            if magic & _LZ4_SKIPPABLE_MASK == _LZ4_SKIPPABLE:
                (size,) = struct.unpack("<I", self._in.read_exact(4, "LZ4 frame"))
                self._in.skip(size, "LZ4 skippable frame")
                continue
            if magic != _LZ4_MAGIC:
                raise CorruptArchiveError(f"bad LZ4 frame magic {magic:#010x}")
            break
        flg, bd = self._in.read_exact(2, "LZ4 frame descriptor")
        if flg >> 6 != 1 or flg & 0x02 or bd & 0x8F:
            raise CorruptArchiveError("unsupported LZ4 frame descriptor")
        block_max = _LZ4_BLOCK_SIZES.get(bd >> 4)
        if block_max is None:
            raise CorruptArchiveError("bad LZ4 block maximum size")
        self._content_size = None
        if flg & 0x08:
            raw_size = self._in.read_exact(8, "LZ4 content size")
            (self._content_size,) = struct.unpack("<Q", raw_size)
        if flg & 0x01:
            self._in.read_exact(4, "LZ4 dictionary ID")
        self._in.read_exact(1, "LZ4 header checksum")
        self._independent = bool(flg & 0x20)
        self._block_checksum = bool(flg & 0x10)
        self._content_checksum = bool(flg & 0x04)
        self._block_max = block_max
        self._produced = 0
        self._hasher = _Xxh32() if self._content_checksum else None
        self._history = b""
        self._in_frame = True
        return True

    def _end_frame(self) -> None:
        if self._content_checksum:
            stored = self._in.read_exact(4, "LZ4 content checksum")
            assert self._hasher is not None
            if struct.unpack("<I", stored)[0] != self._hasher.digest():
                raise CorruptArchiveError("LZ4 content checksum mismatch")
        if self._content_size is not None and self._content_size != self._produced:
            raise CorruptArchiveError("LZ4 content size mismatch")
        self._in_frame = False
        self._history = b""
        self._frames += 1


_XXH_P1: Final[int] = 2654435761
_XXH_P2: Final[int] = 2246822519
_XXH_P3: Final[int] = 3266489917
_XXH_P4: Final[int] = 668265263
_XXH_P5: Final[int] = 374761393
_U32: Final[int] = 0xFFFFFFFF
_XXH_STRIPE: Final[struct.Struct] = struct.Struct("<4I")


def _rotl32(value: int, bits: int) -> int:
    return ((value << bits) | (value >> (32 - bits))) & _U32


class _Xxh32:
    """Streaming xxHash32 (seed 0), as used by the LZ4 content checksum."""

    def __init__(self) -> None:
        self._acc = [
            (_XXH_P1 + _XXH_P2) & _U32,
            _XXH_P2,
            0,
            (-_XXH_P1) & _U32,
        ]
        self._tail = b""
        self._total = 0

    def update(self, data: bytes) -> None:
        """Add ``data`` to the hash."""
        self._total += len(data)
        data = self._tail + data if self._tail else data
        whole = len(data) - len(data) % 16
        v1, v2, v3, v4 = self._acc
        p1, p2 = _XXH_P1, _XXH_P2
        for a, b, c, d in _XXH_STRIPE.iter_unpack(memoryview(data)[:whole]):
            v1 = (v1 + a * p2) & _U32
            v1 = (((v1 << 13) | (v1 >> 19)) * p1) & _U32
            v2 = (v2 + b * p2) & _U32
            v2 = (((v2 << 13) | (v2 >> 19)) * p1) & _U32
            v3 = (v3 + c * p2) & _U32
            v3 = (((v3 << 13) | (v3 >> 19)) * p1) & _U32
            v4 = (v4 + d * p2) & _U32
            v4 = (((v4 << 13) | (v4 >> 19)) * p1) & _U32
        self._acc = [v1, v2, v3, v4]
        self._tail = bytes(data[whole:])

    def digest(self) -> int:
        """Return the 32-bit hash of the data added so far."""
        v1, v2, v3, v4 = self._acc
        if self._total >= 16:
            value = _rotl32(v1, 1) + _rotl32(v2, 7) + _rotl32(v3, 12)
            value += _rotl32(v4, 18)
        else:
            value = _XXH_P5
        value = (value + self._total) & _U32
        tail = self._tail
        pos = 0
        while pos + 4 <= len(tail):
            (lane,) = struct.unpack_from("<I", tail, pos)
            value = (_rotl32((value + lane * _XXH_P3) & _U32, 17) * _XXH_P4) & _U32
            pos += 4
        for byte in tail[pos:]:
            value = (_rotl32((value + byte * _XXH_P5) & _U32, 11) * _XXH_P1) & _U32
        value ^= value >> 15
        value = (value * _XXH_P2) & _U32
        value ^= value >> 13
        value = (value * _XXH_P3) & _U32
        value ^= value >> 16
        return value


def _lz4_decode_block(src: bytes, history: bytes, limit: int) -> bytes:
    """Decode one LZ4 block.

    Args:
        src: Compressed block.
        history: Up to 64 KiB of preceding output that matches may refer to.
        limit: Maximum decoded size.

    Returns:
        The decoded bytes, without ``history``.

    Raises:
        CorruptArchiveError: If the block is malformed or decodes past ``limit``.
    """
    out = bytearray(history)
    base = len(history)
    end = len(src)
    pos = 0
    while True:
        if pos >= end:
            raise CorruptArchiveError("truncated LZ4 sequence")
        token = src[pos]
        pos += 1
        literals = token >> 4
        if literals == 15:
            while True:
                if pos >= end:
                    raise CorruptArchiveError("truncated LZ4 literal length")
                extra = src[pos]
                pos += 1
                literals += extra
                if extra != 255:
                    break
        if pos + literals > end:
            raise CorruptArchiveError("truncated LZ4 literals")
        out += src[pos : pos + literals]
        pos += literals
        if pos == end:
            break
        if pos + 2 > end:
            raise CorruptArchiveError("truncated LZ4 match offset")
        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise CorruptArchiveError("LZ4 match before start of history")
        length = (token & 0x0F) + 4
        if length == 19:
            while True:
                if pos >= end:
                    raise CorruptArchiveError("truncated LZ4 match length")
                extra = src[pos]
                pos += 1
                length += extra
                if extra != 255:
                    break
        if len(out) - base + length > limit:
            raise CorruptArchiveError("LZ4 block exceeds maximum size")
        start = len(out) - offset
        if offset >= length:
            out += out[start : start + length]
        else:
            pattern = bytes(out[start:])
            out += (pattern * (length // offset + 1))[:length]
        if len(out) - base > limit:
            raise CorruptArchiveError("LZ4 block exceeds maximum size")
    if len(out) - base > limit:
        raise CorruptArchiveError("LZ4 block exceeds maximum size")
    return bytes(out[base:])


# --- Unix compress (LZW) ------------------------------------------------------

_LZW_MAGIC: Final[bytes] = b"\x1f\x9d"
_LZW_INIT_BITS: Final[int] = 9
_LZW_CLEAR: Final[int] = 256
_LZW_CACHE_MAX: Final[int] = 256


class LzwReader(_DecodingReader):
    """Decode a Unix ``compress`` (``.Z``) stream incrementally.

    Reproduces ``ncompress``: LSB-first codes of 9 to ``max_bits`` bits, code
    256 clears the table in block mode, and every change of code width (growth
    or clear) skips to the end of the current group of eight codes. The format
    has no end marker or checksum, so truncation inside the code stream cannot
    be detected; it yields shorter output.

    Attributes:
        clear_count: Number of clear codes decoded so far.
    """

    def __init__(self, raw: BinaryIO) -> None:
        """Initialise the reader.

        Args:
            raw: Binary stream positioned at the ``compress`` magic.
        """
        super().__init__(raw)
        self.clear_count = 0
        self._started = False
        self._max_bits = 0
        self._block_mode = False
        self._n_bits = _LZW_INIT_BITS
        self._max_code = (1 << _LZW_INIT_BITS) - 1
        self._max_max_code = 0
        self._free_ent = 0
        self._prefix: list[int] = []
        self._suffix = bytearray()
        # Strings of short entries; ``None`` means rebuild via prefix links.
        self._strings: list[bytes | None] = []
        self._prev: bytes | None = None
        self._prev_code = 0

    def _start(self) -> None:
        header = self._in.read(3)
        if len(header) < 3:
            raise CorruptArchiveError("truncated compress header")
        if header[:2] != _LZW_MAGIC:
            raise CorruptArchiveError("bad compress magic")
        self._max_bits = header[2] & 0x1F
        self._block_mode = bool(header[2] & 0x80)
        if not _LZW_INIT_BITS <= self._max_bits <= 16:
            raise CorruptArchiveError(f"bad compress max bits {self._max_bits}")
        self._max_max_code = 1 << self._max_bits
        size = self._max_max_code
        self._prefix = [0] * size
        self._suffix = bytearray(size)
        self._suffix[:256] = bytes(range(256))
        self._strings = [None] * size
        for code in range(256):
            self._strings[code] = bytes((code,))
        self._free_ent = 257 if self._block_mode else 256
        self._started = True

    def _fill(self) -> bool:
        if not self._started:
            self._start()
        while len(self._pending) < _CHUNK:
            if not self._decode_group():
                return bool(self._pending)
        return True

    def _decode_group(self) -> bool:
        """Decode one group of up to eight codes at the current width.

        Returns:
            ``False`` at end of input, else ``True``.
        """
        if self._free_ent > self._max_code:
            self._widen()
        n_bits = self._n_bits
        group = self._in.read(n_bits)
        count = len(group) * 8 // n_bits
        if count == 0:
            return False
        value = int.from_bytes(group, "little")
        mask = (1 << n_bits) - 1
        for index in range(count):
            if index and self._free_ent > self._max_code:
                self._widen()
                break
            code = (value >> (index * n_bits)) & mask
            if code == _LZW_CLEAR and self._block_mode and self._prev is not None:
                self._clear()
                break
            self._decode_code(code)
        return True

    def _widen(self) -> None:
        self._n_bits += 1
        if self._n_bits == self._max_bits:
            self._max_code = self._max_max_code
        else:
            self._max_code = (1 << self._n_bits) - 1

    def _clear(self) -> None:
        self.clear_count += 1
        self._free_ent = 256
        self._n_bits = _LZW_INIT_BITS
        self._max_code = (1 << _LZW_INIT_BITS) - 1

    def _decode_code(self, code: int) -> None:
        prev = self._prev
        if prev is None:
            if code >= 256:
                raise CorruptArchiveError("bad first compress code")
            string = self._strings[code]
            assert string is not None
            self._pending += string
            self._prev = string
            self._prev_code = code
            return
        free = self._free_ent
        if code < free:
            string = self._expand(code)
        elif code == free:
            string = prev + prev[:1]
        else:
            raise CorruptArchiveError("compress code beyond table")
        self._pending += string
        if free < self._max_max_code:
            self._prefix[free] = self._prev_code
            self._suffix[free] = string[0]
            cached = prev + string[:1] if len(prev) < _LZW_CACHE_MAX else None
            self._strings[free] = cached
            self._free_ent = free + 1
        self._prev = string
        self._prev_code = code

    def _expand(self, code: int) -> bytes:
        string = self._strings[code]
        if string is not None:
            return string
        tail = bytearray()
        while True:
            cached = self._strings[code]
            if cached is not None:
                tail.reverse()
                return cached + bytes(tail)
            tail.append(self._suffix[code])
            code = self._prefix[code]


# --- dispatch -------------------------------------------------------------------


def _zstd_module() -> ModuleType | None:
    """Return the zstd module: ``compression.zstd``, else ``backports.zstd``."""
    for name in ("compression.zstd", "backports.zstd"):
        try:
            return importlib.import_module(name)
        except ImportError:
            continue
    return None


ZSTD_AVAILABLE: Final[bool] = _zstd_module() is not None

_STDLIB_ERRORS: Final[tuple[type[Exception], ...]] = (
    OSError,
    EOFError,
    lzma.LZMAError,
    zlib.error,
)


class _RawReadError(Exception):
    """Marker carrying an ``OSError`` raised by the underlying raw stream.

    It is deliberately not an ``OSError`` so the decompressor-error handling
    cannot mistake a failing file for corrupt data.

    Attributes:
        original: The ``OSError`` raised by the raw stream.
    """

    def __init__(self, original: OSError) -> None:
        super().__init__(str(original))
        self.original = original


class _GuardedRaw:
    """Wrap a raw stream so its ``OSError`` becomes ``_RawReadError``.

    Everything except ``read``/``readinto`` is delegated unchanged.
    """

    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw

    def read(self, size: int = -1) -> bytes:
        """Read from the raw stream, marking I/O errors."""
        try:
            return self._raw.read(size)
        except OSError as exc:
            raise _RawReadError(exc) from None

    def readinto(self, buffer: Buffer) -> int:
        """Read into ``buffer``, marking I/O errors."""
        try:
            return self._raw.readinto(buffer)  # type: ignore[attr-defined,no-any-return]
        except OSError as exc:
            raise _RawReadError(exc) from None

    def __getattr__(self, name: str) -> object:
        return getattr(self._raw, name)


class _StdlibReader(io.RawIOBase):
    """Raw adapter over a stdlib decompressor file object.

    Translates the decompressor's errors into ``CorruptArchiveError`` and
    closes both the decompressor and the underlying stream on ``close()``.
    """

    def __init__(
        self,
        raw: BinaryIO,
        stream: io.BufferedIOBase,
        errors: tuple[type[Exception], ...],
    ) -> None:
        super().__init__()
        self._raw = raw
        self._stream = stream
        self._errors = errors
        self._owns_raw = True

    def readable(self) -> bool:
        """Return ``True``: the reader supports reading."""
        return True

    def readinto(self, buffer: Buffer) -> int:
        """Decode into ``buffer``.

        Args:
            buffer: Writable buffer to fill.

        Returns:
            The number of bytes written, ``0`` at end of stream.

        Raises:
            CorruptArchiveError: If the compressed data is malformed or truncated.
        """
        view = memoryview(buffer).cast("B")
        try:
            return self._stream.readinto(view)
        except _RawReadError as exc:
            raise exc.original from None
        except self._errors as exc:
            raise CorruptArchiveError(f"bad compressed stream: {exc}") from exc

    def close(self) -> None:
        """Close the decompressor and the underlying stream."""
        if not self.closed:
            try:
                self._stream.close()
            finally:
                if self._owns_raw:
                    self._raw.close()
        super().close()

    def _release_raw(self) -> None:
        """Stop owning the underlying stream: ``close()`` leaves it open."""
        self._owns_raw = False


def _stdlib_stream(raw: BinaryIO, file_type: FileType) -> _StdlibReader:
    errors = _STDLIB_ERRORS
    guarded = cast(BinaryIO, _GuardedRaw(raw))
    stream: io.BufferedIOBase
    if file_type is FileType.GZIP:
        stream = gzip.GzipFile(fileobj=guarded, mode="rb")
    elif file_type is FileType.BZIP2:
        stream = bz2.BZ2File(guarded, mode="rb")
    elif file_type is FileType.XZ:
        stream = lzma.LZMAFile(guarded, mode="rb", format=lzma.FORMAT_XZ)  # noqa: SIM115
    elif file_type is FileType.LZMA:
        stream = lzma.LZMAFile(guarded, mode="rb", format=lzma.FORMAT_ALONE)  # noqa: SIM115
    else:
        module = _zstd_module()
        if module is None:
            raise LookupError("zstd needs compression.zstd or backports.zstd")
        stream = module.ZstdFile(guarded, mode="rb")
        errors = (*errors, module.ZstdError)
    return _StdlibReader(raw, stream, errors)


_PURE_READERS: Final[dict[FileType, Callable[[BinaryIO], _DecodingReader]]] = {
    FileType.LZIP: LzipReader,
    FileType.LZ4: Lz4FrameReader,
    FileType.COMPRESS_Z: LzwReader,
}

_STDLIB_TYPES: Final[frozenset[FileType]] = frozenset(
    {FileType.GZIP, FileType.BZIP2, FileType.XZ, FileType.LZMA, FileType.ZSTD}
)


class _BudgetedReader(io.RawIOBase):
    """Count decoded bytes and stop once they exceed the work budget."""

    def __init__(self, inner: _DecodingReader | _StdlibReader, limit: int) -> None:
        super().__init__()
        self._inner = inner
        self._limit = limit
        self._produced = 0

    def readable(self) -> bool:
        """Return ``True``: the reader supports reading."""
        return True

    def readinto(self, buffer: Buffer) -> int:
        """Decode into ``buffer``, charging the output to the budget.

        Raises:
            DecompressionLimitError: If the total output exceeds the budget.
        """
        count = self._inner.readinto(buffer)
        self._produced += count
        if self._produced > self._limit:
            raise DecompressionLimitError(
                f"decompressed output passed {self._limit} bytes"
            )
        return count

    def close(self) -> None:
        """Close the decoder (and, unless released, the underlying stream)."""
        if not self.closed:
            self._inner.close()
        super().close()

    def _release_raw(self) -> None:
        """Stop owning the underlying stream: ``close()`` leaves it open."""
        self._inner._release_raw()


def decompression_budget(compressed_size: int | None) -> int:
    """Return the most output allowed for ``compressed_size`` input bytes.

    Args:
        compressed_size: Size of the compressed data in bytes, or ``None``
            if unknown (the floor alone applies).

    Returns:
        ``max(DECOMPRESSION_RATIO_FLOOR_BYTES,
        MAX_DECOMPRESSION_RATIO * compressed_size)``.
    """
    return max(
        models.DECOMPRESSION_RATIO_FLOOR_BYTES,
        models.MAX_DECOMPRESSION_RATIO * (compressed_size or 0),
    )


def open_decompressed(
    raw: BinaryIO, file_type: FileType, compressed_size: int | None = None
) -> io.BufferedReader:
    """Open a decompressing reader over ``raw``.

    The header is checked before returning. On success the returned reader
    owns ``raw``: closing it closes ``raw``. If this function raises, the
    caller still owns ``raw`` and nothing has been closed.

    Args:
        raw: Binary stream positioned at the start of the compressed data.
        file_type: One of ``GZIP``, ``BZIP2``, ``XZ``, ``LZMA`` (lzma-alone),
            ``ZSTD``, ``LZIP``, ``LZ4`` or ``COMPRESS_Z``.
        compressed_size: Size of the compressed data, which sets the
            decompression work budget (see :func:`decompression_budget`);
            ``None`` applies only ``DECOMPRESSION_RATIO_FLOOR_BYTES``.

    Returns:
        A buffered reader yielding the decompressed bytes. Reading from it
        raises ``DecompressionLimitError`` once the budget is exceeded.

    Raises:
        CorruptArchiveError: If the header is malformed.
        LookupError: If ``file_type`` is ``ZSTD`` and no zstd module is available.
        ValueError: If ``file_type`` is not a compressed-stream format.
    """
    decoder: _DecodingReader | _StdlibReader
    pure = _PURE_READERS.get(file_type)
    if pure is not None:
        decoder = pure(raw)
    elif file_type in _STDLIB_TYPES:
        decoder = _stdlib_stream(raw, file_type)
    else:
        raise ValueError(f"{file_type.name} is not a compressed stream format")
    reader = _BudgetedReader(decoder, decompression_budget(compressed_size))
    buffered: io.BufferedReader = io.BufferedReader(reader, _CHUNK)
    try:
        buffered.peek(1)
    except BaseException:
        reader._release_raw()
        buffered.close()
        raise
    return buffered
