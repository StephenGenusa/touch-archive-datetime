from typing import BinaryIO

import pytest

from touch_archive.handlers.base import (
    REGISTRY,
    ArchiveHandler,
    HandlerRegistry,
    StreamHandler,
)
from touch_archive.models import ArchiveSource, FileType, TouchStats


class DummyHandler(ArchiveHandler):
    file_types = frozenset({FileType.ZIP, FileType.CRX})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        return None


class OtherDummy(ArchiveHandler):
    file_types = frozenset({FileType.ZIP})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        return None


class MagicStream(StreamHandler):
    file_types = frozenset({FileType.GZIP})

    def matches_stream(self, head: bytes) -> bool:
        return head.startswith(b"MAGIC")

    def newest_from_stream(self, stream: BinaryIO) -> float | None:
        return None

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        return None


class AlwaysStream(MagicStream):
    file_types = frozenset({FileType.BZIP2})

    def matches_stream(self, head: bytes) -> bool:
        return True


def test_register_and_get() -> None:
    registry = HandlerRegistry()
    registry.register(DummyHandler)
    first = registry.get(FileType.ZIP)
    assert first is not None
    assert registry.get(FileType.CRX) is first
    assert registry.get(FileType.TAR) is None


def test_duplicate_registration_raises() -> None:
    registry = HandlerRegistry()
    registry.register(DummyHandler)
    with pytest.raises(ValueError):
        registry.register(OtherDummy)


def test_find_stream_handler() -> None:
    registry = HandlerRegistry()
    registry.register(DummyHandler)
    registry.register(MagicStream)
    registry.register(AlwaysStream)
    found = registry.find_stream_handler(b"MAGIC123")
    assert isinstance(found, MagicStream)
    assert type(found) is MagicStream
    other = registry.find_stream_handler(b"other")
    assert type(other) is AlwaysStream
    assert HandlerRegistry().find_stream_handler(b"MAGIC") is None


def test_record_invalid_deduplicates(tmp_path) -> None:
    stats = TouchStats()
    path = tmp_path / "a.zip"
    stats.record_invalid(path)
    stats.record_invalid(path)
    assert stats.invalid_files == [path]


def test_handlers_package_imports() -> None:
    import touch_archive.handlers  # noqa: F401

    assert isinstance(REGISTRY, HandlerRegistry)
