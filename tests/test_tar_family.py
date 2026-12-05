"""Tests for the TAR handler and the compressed-stream dispatcher."""

from __future__ import annotations

import bz2
import gzip
import importlib
import io
import lzma
import tarfile
from pathlib import Path
from typing import BinaryIO, ClassVar

import pytest
from conftest import (
    NEW_TS,
    OLD_TS,
    assert_robust,
    data_path,
    make_source,
    write_file,
)

import touch_archive.models as models
from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import REGISTRY, HandlerRegistry, StreamHandler
from touch_archive.handlers.tar_family import CompressedStreamHandler, TarHandler
from touch_archive.models import ArchiveSource, FileType
from touch_archive.streams import ZSTD_AVAILABLE

FAR_FUTURE_TS = 4_300_000_000


def build_tar(members: list[tuple[str, bytes, int]]) -> bytes:
    """Build an uncompressed TAR from ``(name, data, mtime)`` members."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, payload, mtime in members:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            info.mtime = mtime
            archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def canonical_tar() -> bytes:
    """Return a TAR holding ``old.txt`` and ``new.txt``."""
    return build_tar([("old.txt", b"old\n", OLD_TS), ("new.txt", b"new\n", NEW_TS)])


def zstd_compress(data: bytes) -> bytes:
    """Compress with whichever zstd module is available."""
    for name in ("compression.zstd", "backports.zstd"):
        try:
            module = importlib.import_module(name)
        except ImportError:
            continue
        compressed: bytes = module.compress(data)
        return compressed
    raise LookupError("no zstd")


def lzma_alone(data: bytes) -> bytes:
    """Compress to the lzma-alone format."""
    return lzma.compress(data, format=lzma.FORMAT_ALONE)


def run(
    handler: CompressedStreamHandler, path: Path, file_type: FileType
) -> float | None:
    """Run a handler over a file."""
    return handler.newest_timestamp(make_source(path, file_type))


@pytest.fixture
def tar_handler() -> TarHandler:
    """Return a TAR handler."""
    return TarHandler()


@pytest.fixture
def comp_handler() -> CompressedStreamHandler:
    """Return a compressed-stream handler on the global registry."""
    return CompressedStreamHandler()


def test_registered() -> None:
    assert isinstance(REGISTRY.get(FileType.TAR), TarHandler)
    for file_type in (
        FileType.GZIP,
        FileType.BZIP2,
        FileType.XZ,
        FileType.ZSTD,
        FileType.LZMA,
        FileType.LZIP,
        FileType.LZ4,
        FileType.COMPRESS_Z,
    ):
        assert isinstance(REGISTRY.get(file_type), CompressedStreamHandler)


def test_plain_tar(tmp_path: Path, tar_handler: TarHandler) -> None:
    path = write_file(tmp_path, "a.tar", canonical_tar())
    assert tar_handler.newest_timestamp(make_source(path, FileType.TAR)) == NEW_TS


def test_tar_ignores_far_future(tmp_path: Path, tar_handler: TarHandler) -> None:
    data = build_tar([("a", b"a", FAR_FUTURE_TS), ("b", b"b", OLD_TS)])
    path = write_file(tmp_path, "a.tar", data)
    assert tar_handler.newest_timestamp(make_source(path, FileType.TAR)) == OLD_TS


def test_tar_all_zero_returns_none(tmp_path: Path, tar_handler: TarHandler) -> None:
    path = write_file(tmp_path, "a.tar", build_tar([("a", b"a", 0)]))
    assert tar_handler.newest_timestamp(make_source(path, FileType.TAR)) is None


def test_gem_metadata_fallback(tmp_path: Path, tar_handler: TarHandler) -> None:
    meta = gzip.compress(b"--- !ruby/object:Gem::Specification\ndate: 2015-06-07\n")
    path = write_file(tmp_path, "x.gem", build_tar([("metadata.gz", meta, 0)]))
    result = tar_handler.newest_timestamp(make_source(path, FileType.TAR))
    assert result is not None
    assert abs(result - 1433635200) < 86400


def test_gem_bad_metadata_returns_none(tmp_path: Path, tar_handler: TarHandler) -> None:
    path = write_file(tmp_path, "x.gem", build_tar([("metadata.gz", b"junk", 0)]))
    assert tar_handler.newest_timestamp(make_source(path, FileType.TAR)) is None


def test_gem_inside_gzip_streams(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    meta = gzip.compress(b"date: 2015-06-07 00:00:00.000000000 Z\n")
    data = gzip.compress(
        build_tar([("data.tar.gz", b"x", 0), ("metadata.gz", meta, 0)])
    )
    path = write_file(tmp_path, "x.gem.gz", data)
    result = run(comp_handler, path, FileType.GZIP)
    assert result is not None
    assert abs(result - 1433635200) < 86400


def test_truncated_plain_tar_is_corrupt(
    tmp_path: Path, tar_handler: TarHandler
) -> None:
    data = canonical_tar()
    path = write_file(tmp_path, "a.tar", data[:700])
    with pytest.raises(CorruptArchiveError):
        tar_handler.newest_timestamp(make_source(path, FileType.TAR))


def test_missing_file_propagates_oserror(
    tmp_path: Path, tar_handler: TarHandler
) -> None:
    source = ArchiveSource(tmp_path / "gone.tar", ".tar", FileType.TAR, 10)
    with pytest.raises(OSError):
        tar_handler.newest_timestamp(source)


def test_matches_stream(tar_handler: TarHandler) -> None:
    head = canonical_tar()[:512]
    assert tar_handler.matches_stream(head)
    assert not tar_handler.matches_stream(b"\0" * 512)
    assert not tar_handler.matches_stream(b"hello" * 100)
    assert not tar_handler.matches_stream(b"")


def test_matches_v7_checksum(tar_handler: TarHandler) -> None:
    block = bytearray(512)
    block[:5] = b"a.txt"
    block[100:107] = b"0000644"
    block[148:156] = b"        "
    checksum = sum(block)
    block[148:156] = f"{checksum:06o}\0 ".encode()
    assert tar_handler.matches_stream(bytes(block))
    block[0] ^= 0xFF
    assert not tar_handler.matches_stream(bytes(block))


COMPRESSORS = [
    ("gz", FileType.GZIP, gzip.compress),
    ("bz2", FileType.BZIP2, bz2.compress),
    ("xz", FileType.XZ, lzma.compress),
    ("lzma", FileType.LZMA, lzma_alone),
    pytest.param(
        "zst",
        FileType.ZSTD,
        zstd_compress,
        marks=pytest.mark.skipif(not ZSTD_AVAILABLE, reason="zstd unavailable"),
    ),
]


@pytest.mark.parametrize(("ext", "file_type", "compress"), COMPRESSORS)
def test_compressed_tar(
    tmp_path: Path,
    comp_handler: CompressedStreamHandler,
    ext: str,
    file_type: FileType,
    compress: object,
) -> None:
    assert callable(compress)
    path = write_file(tmp_path, f"a.tar.{ext}", compress(canonical_tar()))
    assert run(comp_handler, path, file_type) == NEW_TS


@pytest.mark.parametrize(
    ("name", "file_type"),
    [
        ("hello.tar.lz", FileType.LZIP),
        ("hello.tar.lz4", FileType.LZ4),
        ("hello.tar.Z", FileType.COMPRESS_Z),
    ],
)
def test_real_fixture_tars(
    comp_handler: CompressedStreamHandler, name: str, file_type: FileType
) -> None:
    assert run(comp_handler, data_path(name), file_type) == NEW_TS


def test_standalone_gzip_header_mtime(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    data = gzip.compress(b"plain log text\n", mtime=NEW_TS)
    path = write_file(tmp_path, "log.txt.gz", data)
    assert run(comp_handler, path, FileType.GZIP) == NEW_TS


def test_standalone_gzip_zero_mtime(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    path = write_file(tmp_path, "log.gz", gzip.compress(b"text\n", mtime=0))
    assert run(comp_handler, path, FileType.GZIP) is None


def test_empty_gzip_content(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    path = write_file(tmp_path, "e.gz", gzip.compress(b"", mtime=NEW_TS))
    assert run(comp_handler, path, FileType.GZIP) is None


def test_unrecognised_bz2_content_returns_none(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    path = write_file(tmp_path, "t.bz2", bz2.compress(b"just text\n" * 100))
    assert run(comp_handler, path, FileType.BZIP2) is None


def test_truncated_tar_gz_is_corrupt(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    data = gzip.compress(canonical_tar())
    path = write_file(tmp_path, "a.tar.gz", data[: len(data) // 2])
    with pytest.raises(CorruptArchiveError):
        run(comp_handler, path, FileType.GZIP)


def test_broken_tar_structure_in_gzip_is_corrupt(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    data = canonical_tar()[:700]
    path = write_file(tmp_path, "a.tar.gz", gzip.compress(data))
    with pytest.raises(CorruptArchiveError):
        run(comp_handler, path, FileType.GZIP)


def test_bad_gzip_header_is_corrupt(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    path = write_file(tmp_path, "a.gz", b"\x1f\x8b\x09" + b"\0" * 20)
    with pytest.raises(CorruptArchiveError):
        run(comp_handler, path, FileType.GZIP)


def test_dispatches_to_registered_stream_handler(tmp_path: Path) -> None:
    seen: list[bytes] = []

    class FakeHandler(StreamHandler):
        file_types: ClassVar[frozenset[FileType]] = frozenset()

        def matches_stream(self, head: bytes) -> bool:
            return head.startswith(b"FAKE!")

        def newest_from_stream(self, stream: BinaryIO) -> float | None:
            seen.append(stream.read(10))
            return 1234567890.0

        def newest_timestamp(self, source: ArchiveSource) -> float | None:
            return None

    registry = HandlerRegistry()
    registry.register(FakeHandler)
    handler = CompressedStreamHandler(registry=registry)
    path = write_file(tmp_path, "f.gz", gzip.compress(b"FAKE! payload", mtime=0))
    assert run(handler, path, FileType.GZIP) == 1234567890.0
    assert seen == [b"FAKE! payl"]
    # A TAR is not known to the temporary registry, so it falls to the header.
    path = write_file(tmp_path, "t.gz", gzip.compress(canonical_tar(), mtime=OLD_TS))
    assert run(handler, path, FileType.GZIP) == OLD_TS


@pytest.mark.parametrize(
    ("name", "file_type"),
    [
        ("hello.tar.lz", FileType.LZIP),
        ("hello.tar.lz4", FileType.LZ4),
        ("hello.tar.Z", FileType.COMPRESS_Z),
    ],
)
def test_pure_python_size_cap(
    comp_handler: CompressedStreamHandler,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    file_type: FileType,
) -> None:
    monkeypatch.setattr(models, "MAX_PURE_PYTHON_STREAM_BYTES", 10)
    assert run(comp_handler, data_path(name), file_type) is None


def test_size_cap_does_not_apply_to_gzip(
    tmp_path: Path,
    comp_handler: CompressedStreamHandler,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(models, "MAX_PURE_PYTHON_STREAM_BYTES", 10)
    path = write_file(tmp_path, "a.tar.gz", gzip.compress(canonical_tar()))
    assert run(comp_handler, path, FileType.GZIP) == NEW_TS


def test_zstd_missing_returns_none(
    tmp_path: Path,
    comp_handler: CompressedStreamHandler,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import touch_archive.streams as streams

    monkeypatch.setattr(streams, "_zstd_module", lambda: None)
    path = write_file(tmp_path, "a.tar.zst", b"\x28\xb5\x2f\xfd" + b"\0" * 20)
    assert run(comp_handler, path, FileType.ZSTD) is None


def test_missing_file_oserror_in_dispatcher(
    tmp_path: Path, comp_handler: CompressedStreamHandler
) -> None:
    source = ArchiveSource(tmp_path / "gone.gz", ".gz", FileType.GZIP, 10)
    with pytest.raises(OSError):
        comp_handler.newest_timestamp(source)


def test_robust_plain_tar(tmp_path: Path, tar_handler: TarHandler) -> None:
    assert_robust(tar_handler, FileType.TAR, canonical_tar(), tmp_path, name="r.tar")


def test_robust_tar_gz(tmp_path: Path, comp_handler: CompressedStreamHandler) -> None:
    data = gzip.compress(canonical_tar())
    assert_robust(comp_handler, FileType.GZIP, data, tmp_path, name="r.tar.gz")
