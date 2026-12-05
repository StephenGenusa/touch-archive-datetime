"""Tests for the pure-Python stream decoders in ``touch_archive.streams``."""

from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import random
import shutil
import struct
import subprocess
import tarfile
from pathlib import Path

import pytest
from conftest import NEW_TS, OLD_TS, data_path

from touch_archive import streams
from touch_archive.errors import CorruptArchiveError
from touch_archive.models import FileType
from touch_archive.streams import (
    Lz4FrameReader,
    LzipReader,
    LzwReader,
    open_decompressed,
)

PAYLOAD_SHA256 = "8028ccc7d77b95173e0b3a92b83c5c92e4f1304d0238802c06296063b03b8976"
TAR_SHA256 = "19cb581dfd2989219451ed3ecc05296ec1174b71df922558ede3982845d2967e"
RAND_SHA256 = "6e213fcc6b57c4d26b504d141e33820fe639df4248021e78aa7a401313877254"
CLEAR_SHA256 = "ff6032e338981229e72ca00676b13645adef549ab3132ab69f2bbcbaefa07deb"
LZ4_MAGIC = b"\x04\x22\x4d\x18"


def make_payload() -> bytes:
    """Rebuild the fixture payload: 100 KiB of text plus 4 KiB of random bytes."""
    text = b"The quick brown fox jumps over the lazy dog. 0123456789\n"
    size = 100 * 1024
    body = (text * (size // len(text) + 1))[:size]
    return body + random.Random(0).randbytes(4096)


PAYLOAD = make_payload()

READERS = {
    "hello.lz": LzipReader,
    "hello.lz4": Lz4FrameReader,
    "hello_bx.lz4": Lz4FrameReader,
    "hello.Z": LzwReader,
    "hello_b12.Z": LzwReader,
}

TAR_FIXTURES = {
    "hello.tar.lz": (LzipReader, FileType.LZIP),
    "hello.tar.lz4": (Lz4FrameReader, FileType.LZ4),
    "hello.tar.Z": (LzwReader, FileType.COMPRESS_Z),
}


def read_all(stream: io.RawIOBase | io.BufferedIOBase, chunk: int = -1) -> bytes:
    if chunk < 0:
        data = stream.read()
        assert data is not None
        return data
    parts = []
    while True:
        part = stream.read(chunk)
        assert part is not None
        if not part:
            return b"".join(parts)
        parts.append(part)


def decode(reader_cls: type[io.RawIOBase], data: bytes, chunk: int = -1) -> bytes:
    reader = reader_cls(io.BytesIO(data))  # type: ignore[call-arg]
    return read_all(reader, chunk)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_payload_matches_fixture_source() -> None:
    assert sha(PAYLOAD) == PAYLOAD_SHA256


@pytest.mark.parametrize("name", sorted(READERS))
def test_fixture_decodes_to_payload(name: str) -> None:
    data = data_path(name).read_bytes()
    assert sha(decode(READERS[name], data)) == PAYLOAD_SHA256


@pytest.mark.parametrize("name", sorted(READERS))
@pytest.mark.parametrize("chunk", [1, 65536])
def test_chunked_reads_match(name: str, chunk: int) -> None:
    data = data_path(name).read_bytes()
    assert decode(READERS[name], data, chunk) == PAYLOAD


@pytest.mark.parametrize("name", sorted(TAR_FIXTURES))
def test_tarfile_streams_members(name: str) -> None:
    reader_cls, _ = TAR_FIXTURES[name]
    with (
        data_path(name).open("rb") as raw,
        tarfile.open(fileobj=reader_cls(raw), mode="r|") as tar,  # type: ignore[call-arg]
    ):
        members = {m.name: m.mtime for m in tar}
    assert members == {"old.txt": OLD_TS, "new.txt": NEW_TS}


@pytest.mark.parametrize("name", sorted(TAR_FIXTURES))
def test_open_decompressed_tar(name: str) -> None:
    _, file_type = TAR_FIXTURES[name]
    with data_path(name).open("rb") as raw:
        stream = open_decompressed(raw, file_type)
        assert isinstance(stream, io.BufferedReader)
        assert sha(stream.read()) == TAR_SHA256


def test_readers_do_not_read_whole_input_up_front() -> None:
    class CountingIO(io.BytesIO):
        largest = 0

        def read(self, size: int | None = -1, /) -> bytes:
            assert size is not None and size >= 0
            CountingIO.largest = max(CountingIO.largest, size)
            return super().read(size)

    for name, reader_cls in READERS.items():
        CountingIO.largest = 0
        reader = reader_cls(CountingIO(data_path(name).read_bytes()))  # type: ignore[call-arg]
        assert reader.read(10) == PAYLOAD[:10]
        assert 0 < CountingIO.largest <= 1 << 16


# --- lzip ------------------------------------------------------------------


def test_lzip_multi_member() -> None:
    data = data_path("hello.lz").read_bytes()
    assert decode(LzipReader, data + data) == PAYLOAD + PAYLOAD


def test_lzip_bad_magic() -> None:
    with pytest.raises(CorruptArchiveError):
        decode(LzipReader, b"LZIQ\x01\x0c" + b"\x00" * 32)


def test_lzip_bad_version() -> None:
    data = bytearray(data_path("hello.lz").read_bytes())
    data[4] = 2
    with pytest.raises(CorruptArchiveError):
        decode(LzipReader, bytes(data))


def test_lzip_bad_trailer_size() -> None:
    data = bytearray(data_path("hello.lz").read_bytes())
    data[-16] ^= 0x01  # low byte of the data size field
    with pytest.raises(CorruptArchiveError):
        decode(LzipReader, bytes(data))


def test_lzip_bad_crc() -> None:
    data = bytearray(data_path("hello.lz").read_bytes())
    data[-20] ^= 0x01
    with pytest.raises(CorruptArchiveError):
        decode(LzipReader, bytes(data))


def test_lzip_empty_input() -> None:
    with pytest.raises(CorruptArchiveError):
        decode(LzipReader, b"")


@pytest.mark.parametrize("cut", [3, 6, 100, 2000, -21, -1])
def test_lzip_truncated(cut: int) -> None:
    data = data_path("hello.lz").read_bytes()
    with pytest.raises(CorruptArchiveError):
        decode(LzipReader, data[:cut])


def test_lzip_truncated_second_member() -> None:
    data = data_path("hello.lz").read_bytes()
    with pytest.raises(CorruptArchiveError):
        decode(LzipReader, data + data[:50])


def test_lzip_ignores_trailing_non_member_data() -> None:
    data = data_path("hello.lz").read_bytes()
    assert decode(LzipReader, data + b"\x00" * 64) == PAYLOAD


# --- LZ4 -------------------------------------------------------------------


def lz4_frame(
    blocks: list[bytes], *, independent: bool = True, flags: int = 0
) -> bytes:
    """Build an LZ4 frame from raw (already encoded) block records."""
    flg = 0x40 | (0x20 if independent else 0) | flags
    header = LZ4_MAGIC + bytes([flg, 0x40]) + b"\x00"  # checksum not verified
    return header + b"".join(blocks) + struct.pack("<I", 0)


def stored_block(data: bytes) -> bytes:
    return struct.pack("<I", 0x80000000 | len(data)) + data


def compressed_block(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def test_lz4_concatenated_frames() -> None:
    hello = data_path("hello.lz4").read_bytes()
    rand = data_path("rand_stored.lz4").read_bytes()
    out = decode(Lz4FrameReader, hello + rand)
    assert sha(out[: len(PAYLOAD)]) == PAYLOAD_SHA256
    assert sha(out[len(PAYLOAD) :]) == RAND_SHA256


def test_lz4_block_checksums() -> None:
    data = data_path("hello_bx.lz4").read_bytes()
    assert data[4] & 0x10  # block checksum flag set by the lz4 CLI
    assert decode(Lz4FrameReader, data) == PAYLOAD


def test_lz4_uncompressed_block() -> None:
    data = data_path("rand_stored.lz4").read_bytes()
    (block_size,) = struct.unpack_from("<I", data, 7)
    assert block_size & 0x80000000
    assert sha(decode(Lz4FrameReader, data)) == RAND_SHA256


def test_lz4_synthetic_stored_and_compressed_blocks() -> None:
    # Literal "abc", then match offset 3 length 9 -> "abcabcabcabc", then literal "!"
    seq = bytes([0x35]) + b"abc" + struct.pack("<H", 3) + bytes([0x10]) + b"!"
    frame = lz4_frame([stored_block(b"xyz"), compressed_block(seq)])
    assert decode(Lz4FrameReader, frame) == b"xyz" + b"abc" * 4 + b"!"


def test_lz4_dependent_blocks_use_history() -> None:
    # Second block copies 4 bytes from 6 bytes back, inside the previous block.
    seq = bytes([0x00]) + struct.pack("<H", 6) + bytes([0x10]) + b"!"
    frame = lz4_frame(
        [stored_block(b"hello!"), compressed_block(seq)], independent=False
    )
    assert decode(Lz4FrameReader, frame) == b"hello!hell!"


def test_lz4_independent_blocks_reject_cross_block_reference() -> None:
    seq = bytes([0x00]) + struct.pack("<H", 6) + bytes([0x10]) + b"!"
    frame = lz4_frame([stored_block(b"hello!"), compressed_block(seq)])
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, frame)


def test_lz4_reference_before_history_rejected() -> None:
    seq = bytes([0x10]) + b"a" + struct.pack("<H", 2) + bytes([0x10]) + b"!"
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, lz4_frame([compressed_block(seq)]))


def test_lz4_skippable_frame_is_skipped() -> None:
    skippable = struct.pack("<II", 0x184D2A5A, 5) + b"junk!"
    frame = lz4_frame([stored_block(b"data")])
    assert decode(Lz4FrameReader, skippable + frame + skippable) == b"data"


def test_lz4_legacy_frame_rejected() -> None:
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, b"\x02\x21\x4c\x18" + b"\x00" * 16)


def test_lz4_bad_version_rejected() -> None:
    data = bytearray(lz4_frame([stored_block(b"data")]))
    data[4] = 0x80 | 0x20
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, bytes(data))


def test_lz4_oversized_block_rejected() -> None:
    frame = lz4_frame([struct.pack("<I", 0x80000000 | (65536 + 1)) + b"\x00" * 65537])
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, frame)


def test_lz4_content_size_mismatch_rejected() -> None:
    header = LZ4_MAGIC + bytes([0x60 | 0x08, 0x40]) + struct.pack("<Q", 5) + b"\x00"
    frame = header + stored_block(b"data") + struct.pack("<I", 0)
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, frame)


def test_lz4_empty_input() -> None:
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, b"")


@pytest.mark.parametrize("cut", [2, 5, 8, 12, 500, -5, -1])
def test_lz4_truncated(cut: int) -> None:
    data = data_path("hello.lz4").read_bytes()
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, data[:cut])


def test_lz4_truncated_block_sequence() -> None:
    seq = bytes([0x50]) + b"abc"  # claims 5 literals, has 3
    with pytest.raises(CorruptArchiveError):
        decode(Lz4FrameReader, lz4_frame([compressed_block(seq)]))


# --- LZW (.Z) --------------------------------------------------------------


def test_lzw_header_flags() -> None:
    assert data_path("hello.Z").read_bytes()[2] == 0x90  # block mode, 16 bits
    assert data_path("hello_b12.Z").read_bytes()[2] == 0x8C  # block mode, 12 bits


@pytest.mark.parametrize("data", [b"", b"\x1f", b"\x1f\x9d"])
def test_lzw_truncated_header(data: bytes) -> None:
    with pytest.raises(CorruptArchiveError):
        decode(LzwReader, data)


@pytest.mark.parametrize("flags", [0x88, 0x91, 0x80])
def test_lzw_bad_max_bits(flags: int) -> None:
    with pytest.raises(CorruptArchiveError):
        decode(LzwReader, b"\x1f\x9d" + bytes([flags]) + b"\x41\x00")


def test_lzw_bad_magic() -> None:
    with pytest.raises(CorruptArchiveError):
        decode(LzwReader, b"\x1f\x8b\x90AAAA")


def test_lzw_invalid_code_rejected() -> None:
    # First code 65 ('A'), then code 300 while next free entry is 257.
    codes = [65, 300]
    value = sum(code << (9 * i) for i, code in enumerate(codes))
    body = value.to_bytes(3, "little")
    with pytest.raises(CorruptArchiveError):
        decode(LzwReader, b"\x1f\x9d\x90" + body)


def test_lzw_first_code_above_255_rejected() -> None:
    body = (300).to_bytes(2, "little")
    with pytest.raises(CorruptArchiveError):
        decode(LzwReader, b"\x1f\x9d\x90" + body)


def test_lzw_header_only_is_empty() -> None:
    assert decode(LzwReader, b"\x1f\x9d\x90") == b""


def test_lzw_committed_fixture_with_table_clear() -> None:
    rng = random.Random(3)
    expected = rng.randbytes(48 * 1024) + b"abcdefgh" * (8 * 1024)
    reader = LzwReader(io.BytesIO(data_path("clear_b10.Z").read_bytes()))
    out = read_all(reader, 1000)
    assert sha(out) == CLEAR_SHA256
    assert out == expected
    assert reader.clear_count == 1


def compress_tool() -> str:
    path = shutil.which("compress")
    if path is None:
        pytest.skip("ncompress 'compress' is not on PATH")
    return path


def run_compress(data: bytes, *args: str) -> bytes:
    result = subprocess.run(
        [compress_tool(), "-c", *args], input=data, capture_output=True, check=False
    )
    assert result.returncode in (0, 2), result.stderr  # 2: output not smaller
    return result.stdout


# ncompress 4.2.4 cannot decompress its own ``-b 9`` output, so 9 is not tested.
@pytest.mark.parametrize("bits", ["10", "12", "16"])
def test_lzw_table_clear_against_compress(bits: str) -> None:
    rng = random.Random(2)
    data = rng.randbytes(2 * 1024 * 1024) + b"abcdefgh" * (256 * 1024)
    compressed = run_compress(data, "-b", bits)
    reader = LzwReader(io.BytesIO(compressed))
    assert read_all(reader) == data
    assert reader.clear_count > 0


@pytest.mark.parametrize("bits", ["10", "11", "13", "15"])
def test_lzw_widths_against_compress(bits: str) -> None:
    data = PAYLOAD * 3 + bytes(range(256)) * 64
    compressed = run_compress(data, "-b", bits)
    assert decode(LzwReader, compressed, 4093) == data


# --- open_decompressed -----------------------------------------------------


STDLIB_CASES = {
    FileType.GZIP: lambda d: gzip.compress(d),
    FileType.BZIP2: lambda d: bz2.compress(d),
    FileType.XZ: lambda d: lzma.compress(d, format=lzma.FORMAT_XZ),
    FileType.LZMA: lambda d: lzma.compress(d, format=lzma.FORMAT_ALONE),
}


@pytest.mark.parametrize("file_type", list(STDLIB_CASES), ids=lambda t: t.name)
def test_open_decompressed_stdlib(file_type: FileType) -> None:
    compressed = STDLIB_CASES[file_type](PAYLOAD)
    stream = open_decompressed(io.BytesIO(compressed), file_type)
    assert isinstance(stream, io.BufferedReader)
    assert stream.read() == PAYLOAD


@pytest.mark.parametrize("file_type", list(STDLIB_CASES), ids=lambda t: t.name)
def test_open_decompressed_stdlib_bad_header(file_type: FileType) -> None:
    with pytest.raises(CorruptArchiveError):
        open_decompressed(io.BytesIO(b"\x00garbage" * 8), file_type)


@pytest.mark.parametrize("file_type", list(STDLIB_CASES), ids=lambda t: t.name)
def test_open_decompressed_stdlib_truncated(file_type: FileType) -> None:
    compressed = STDLIB_CASES[file_type](PAYLOAD)
    truncated = io.BytesIO(compressed[: len(compressed) // 2])
    with pytest.raises(CorruptArchiveError):  # bzip2 fails already at open
        open_decompressed(truncated, file_type).read()


@pytest.mark.parametrize(
    ("name", "file_type"),
    [
        ("hello.lz", FileType.LZIP),
        ("hello.lz4", FileType.LZ4),
        ("hello.Z", FileType.COMPRESS_Z),
    ],
)
def test_open_decompressed_pure_python(name: str, file_type: FileType) -> None:
    with data_path(name).open("rb") as raw:
        assert sha(open_decompressed(raw, file_type).read()) == PAYLOAD_SHA256


@pytest.mark.parametrize(
    "file_type", [FileType.LZIP, FileType.LZ4, FileType.COMPRESS_Z]
)
def test_open_decompressed_pure_python_bad_header(file_type: FileType) -> None:
    with pytest.raises(CorruptArchiveError):
        open_decompressed(io.BytesIO(b"\x00garbage" * 8), file_type)


def test_open_decompressed_zstd() -> None:
    if not streams.ZSTD_AVAILABLE:
        pytest.skip("no zstd module (compression.zstd or backports.zstd)")
    module = streams._zstd_module()
    assert module is not None
    compressed = module.compress(PAYLOAD)
    assert open_decompressed(io.BytesIO(compressed), FileType.ZSTD).read() == PAYLOAD


def test_open_decompressed_zstd_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(streams, "_zstd_module", lambda: None)
    with pytest.raises(LookupError):
        open_decompressed(io.BytesIO(b"\x28\xb5\x2f\xfd"), FileType.ZSTD)


def test_open_decompressed_unsupported_type() -> None:
    with pytest.raises(ValueError, match="ZIP"):
        open_decompressed(io.BytesIO(b"PK\x03\x04"), FileType.ZIP)


def test_close_closes_raw(tmp_path: Path) -> None:
    raw = data_path("hello.lz4").open("rb")
    reader = Lz4FrameReader(raw)
    assert reader.readable()
    reader.close()
    assert raw.closed
