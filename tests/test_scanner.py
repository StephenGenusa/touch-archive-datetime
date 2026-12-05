"""Tests for Scanner using fake handlers and a stub detector."""

from __future__ import annotations

import logging
import os
import sys
import zipfile
from pathlib import Path

import pytest

from touch_archive.errors import CorruptArchiveError
from touch_archive.handlers.base import (
    ArchiveHandler,
    FallbackExtractor,
    HandlerRegistry,
)
from touch_archive.models import ArchiveSource, FileType, TouchConfig
from touch_archive.scanner import Scanner

OLD = 981173106.0


class StubDetector:
    """Returns a fixed type, or looks one up by file name."""

    def __init__(self, mapping: dict[str, FileType | None]) -> None:
        self.mapping = mapping

    def detect(self, path: Path) -> FileType | None:
        return self.mapping.get(path.name)


class OkHandler(ArchiveHandler):
    file_types = frozenset({FileType.ZIP})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        return OLD


class CorruptHandler(ArchiveHandler):
    file_types = frozenset({FileType.ZIP})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        raise CorruptArchiveError("bad")


class BoomHandler(ArchiveHandler):
    file_types = frozenset({FileType.ZIP})

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        if source.path.name.startswith("a"):
            raise RuntimeError("boom")
        return OLD


class NoneHandler(ArchiveHandler):
    file_types = frozenset({FileType.PDF})
    hachoir_fallback = True

    def newest_timestamp(self, source: ArchiveSource) -> float | None:
        return None


class Fallback:
    def __init__(self) -> None:
        self.calls: list[Path] = []

    def newest_timestamp(self, path: Path) -> float | None:
        self.calls.append(path)
        return OLD


def _scanner(
    handler: type[ArchiveHandler] | None,
    mapping: dict[str, FileType | None],
    config: TouchConfig | None = None,
    fallback: FallbackExtractor | None = None,
) -> Scanner:
    registry = HandlerRegistry()
    if handler is not None:
        registry.register(handler)
    registry.fallback = fallback
    return Scanner(
        config or TouchConfig(),
        registry=registry,
        detector=StubDetector(mapping),
    )


def _mk(path: Path, data: bytes = b"data", mtime: float = OLD + 10_000) -> Path:
    path.write_bytes(data)
    os.utime(path, (mtime, mtime))
    return path


def test_scan_touches_file(tmp_path: Path) -> None:
    path = _mk(tmp_path / "a.zip")
    stats = _scanner(OkHandler, {"a.zip": FileType.ZIP}).scan(path)
    assert path.stat().st_mtime == OLD
    assert (stats.processed, stats.touched) == (1, 1)


def test_scan_dry_run(tmp_path: Path) -> None:
    path = _mk(tmp_path / "a.zip")
    scanner = _scanner(OkHandler, {"a.zip": FileType.ZIP}, TouchConfig(dry_run=True))
    stats = scanner.scan(path)
    assert path.stat().st_mtime == OLD + 10_000
    assert stats.touched == 1


def test_empty_zip_deleted_only_when_enabled(tmp_path: Path) -> None:
    path = _mk(tmp_path / "a.zip", b"")
    _scanner(OkHandler, {}).scan(path)
    assert path.exists()
    stats = _scanner(OkHandler, {}, TouchConfig(delete_empty_files=True)).scan(path)
    assert not path.exists()
    assert stats.deleted_empty == 1


def test_empty_zip_dry_run_counts_only(tmp_path: Path) -> None:
    path = _mk(tmp_path / "a.zip", b"")
    config = TouchConfig(delete_empty_files=True, dry_run=True)
    stats = _scanner(OkHandler, {}, config).scan(path)
    assert path.exists()
    assert stats.deleted_empty == 1


def test_empty_non_archive_kept(tmp_path: Path) -> None:
    path = _mk(tmp_path / "a.txt", b"")
    stats = _scanner(None, {}, TouchConfig(delete_empty_files=True)).scan(path)
    assert path.exists()
    assert stats.deleted_empty == 0


def test_corrupt_zip_recorded_invalid(tmp_path: Path) -> None:
    path = _mk(tmp_path / "a.zip")
    stats = _scanner(CorruptHandler, {"a.zip": FileType.ZIP}).scan(path)
    assert stats.invalid_files == [path]
    assert path.stat().st_mtime == OLD + 10_000


@pytest.mark.parametrize("name", ["a.vhd", "a.pkg", "a.arc", "a.a"])
def test_corrupt_non_flaggable_not_invalid(
    tmp_path: Path, name: str, caplog: pytest.LogCaptureFixture
) -> None:
    path = _mk(tmp_path / name)
    fb = Fallback()
    scanner = _scanner(CorruptHandler, {name: FileType.ZIP}, fallback=fb)
    with caplog.at_level(logging.DEBUG):
        stats = scanner.scan(path)
    assert stats.invalid_files == []
    assert fb.calls == []
    assert path.stat().st_mtime == OLD + 10_000


def test_undetected_vhd_text_untouched(tmp_path: Path) -> None:
    path = _mk(tmp_path / "design.vhd", b"entity foo is end;")
    stats = _scanner(None, {}, fallback=None).scan(path)
    assert stats.invalid_files == []
    assert path.stat().st_mtime == OLD + 10_000


def test_undetected_zip_invalid(tmp_path: Path) -> None:
    path = _mk(tmp_path / "x.zip")
    stats = _scanner(None, {}, fallback=Fallback()).scan(path)
    assert stats.invalid_files == [path]


def test_undetected_other_uses_fallback(tmp_path: Path) -> None:
    path = _mk(tmp_path / "x.dat")
    fb = Fallback()
    stats = _scanner(None, {}, fallback=fb).scan(path)
    assert fb.calls == [path]
    assert stats.touched == 1


def test_fallback_disabled(tmp_path: Path) -> None:
    path = _mk(tmp_path / "x.dat")
    fb = Fallback()
    _scanner(None, {}, TouchConfig(use_hachoir_fallback=False), fb).scan(path)
    assert fb.calls == []


def test_handler_none_uses_fallback_when_allowed(tmp_path: Path) -> None:
    path = _mk(tmp_path / "x.pdf")
    fb = Fallback()
    stats = _scanner(NoneHandler, {"x.pdf": FileType.PDF}, fallback=fb).scan(path)
    assert fb.calls == [path]
    assert stats.touched == 1


def test_handler_none_without_fallback_object(tmp_path: Path) -> None:
    path = _mk(tmp_path / "x.pdf")
    stats = _scanner(NoneHandler, {"x.pdf": FileType.PDF}).scan(path)
    assert stats.touched == 0


def test_handler_error_warns_and_continues(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    a = _mk(tmp_path / "a.zip")
    b = _mk(tmp_path / "b.zip")
    mapping: dict[str, FileType | None] = {
        "a.zip": FileType.ZIP,
        "b.zip": FileType.ZIP,
    }
    with caplog.at_level(logging.WARNING):
        stats = _scanner(BoomHandler, mapping).scan(tmp_path)
    assert "a.zip" in caplog.text
    assert b.stat().st_mtime == OLD
    assert a.stat().st_mtime == OLD + 10_000
    assert stats.processed == 2


@pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permissions and a non-root user",
)
def test_unreadable_file_does_not_stop_scan(tmp_path: Path) -> None:
    locked = _mk(tmp_path / "a.zip")
    good = _mk(tmp_path / "b.zip")
    locked.chmod(0)
    try:
        stats = _scanner(OkHandler, {"b.zip": FileType.ZIP}).scan(tmp_path)
    finally:
        locked.chmod(0o644)
    assert good.stat().st_mtime == OLD
    assert stats.processed == 2


def test_recursive_and_non_recursive(tmp_path: Path) -> None:
    sub = tmp_path / "sub"
    sub.mkdir()
    top = _mk(tmp_path / "a.zip")
    deep = _mk(sub / "b.zip")
    mapping: dict[str, FileType | None] = {
        "a.zip": FileType.ZIP,
        "b.zip": FileType.ZIP,
    }
    flat = _scanner(OkHandler, mapping, TouchConfig(recursive=False)).scan(tmp_path)
    assert flat.processed == 1
    assert top.stat().st_mtime == OLD
    assert deep.stat().st_mtime == OLD + 10_000
    full = _scanner(OkHandler, mapping).scan(tmp_path)
    assert full.processed == 2
    assert deep.stat().st_mtime == OLD


@pytest.mark.parametrize("suffix", ["-main", "-master"])
def test_github_rename(tmp_path: Path, suffix: str) -> None:
    path = _mk(tmp_path / f"proj{suffix}.zip")
    stats = _scanner(OkHandler, {path.name: FileType.ZIP}).scan(path)
    assert stats.renamed == 1
    assert not path.exists()
    assert len(list(tmp_path.glob(f"proj{suffix}_*.zip"))) == 1


def test_github_rename_disabled(tmp_path: Path) -> None:
    path = _mk(tmp_path / "proj-main.zip")
    config = TouchConfig(rename_github_archives=False)
    stats = _scanner(OkHandler, {path.name: FileType.ZIP}, config).scan(path)
    assert stats.renamed == 0
    assert path.exists()


def test_scan_runs_cleaner_on_invalid(tmp_path: Path) -> None:
    path = _mk(tmp_path / "a.zip")
    config = TouchConfig(
        delete_invalid_archives=True, use_trash=False, interactive=False
    )
    _scanner(CorruptHandler, {"a.zip": FileType.ZIP}, config).scan(path)
    assert not path.exists()


def test_keyboard_interrupt_propagates(tmp_path: Path) -> None:
    class Interrupt(ArchiveHandler):
        file_types = frozenset({FileType.ZIP})

        def newest_timestamp(self, source: ArchiveSource) -> float | None:
            raise KeyboardInterrupt

    _mk(tmp_path / "a.zip")
    with pytest.raises(KeyboardInterrupt):
        _scanner(Interrupt, {"a.zip": FileType.ZIP}).scan(tmp_path)


_NEEDS_POSIX_USER = pytest.mark.skipif(
    sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="needs POSIX permissions and a non-root user",
)


def _real_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(zipfile.ZipInfo("m.txt", (2001, 2, 3, 4, 5, 6)), "x")
    os.utime(path, (OLD + 10_000, OLD + 10_000))
    return path


@_NEEDS_POSIX_USER
def test_real_unreadable_zip_not_invalid(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    import touch_archive.handlers  # noqa: F401  (ensure real handlers)

    locked = _real_zip(tmp_path / "a.zip")
    good = _real_zip(tmp_path / "b.zip")
    locked.chmod(0)
    try:
        with caplog.at_level(logging.WARNING):
            stats = Scanner(TouchConfig(rename_github_archives=False)).scan(tmp_path)
    finally:
        locked.chmod(0o644)
    assert stats.invalid_files == []
    assert "Unable to read" in caplog.text
    assert good.stat().st_mtime != OLD + 10_000
    assert stats.touched == 1


def test_vanished_file_not_invalid(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    class Vanishing:
        def detect(self, path: Path) -> FileType | None:
            raise FileNotFoundError(path)

    path = _mk(tmp_path / "a.zip")
    scanner = Scanner(TouchConfig(), registry=HandlerRegistry(), detector=Vanishing())
    with caplog.at_level(logging.WARNING):
        stats = scanner.scan(path)
    assert stats.invalid_files == []
    assert "Unable to read" in caplog.text


def test_handler_oserror_not_invalid(tmp_path: Path) -> None:
    class Denied(ArchiveHandler):
        file_types = frozenset({FileType.ZIP})

        def newest_timestamp(self, source: ArchiveSource) -> float | None:
            raise PermissionError("denied")

    path = _mk(tmp_path / "a.zip")
    stats = _scanner(Denied, {"a.zip": FileType.ZIP}).scan(path)
    assert stats.invalid_files == []


_SYMLINKS = pytest.mark.skipif(
    sys.platform == "win32", reason="symlinks need privileges on Windows"
)


@_SYMLINKS
@pytest.mark.parametrize("recursive", [True, False])
def test_symlink_to_file_never_followed(tmp_path: Path, recursive: bool) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    real = _mk(outside / "a.zip")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    (scan_dir / "link.zip").symlink_to(real)
    mapping: dict[str, FileType | None] = {"link.zip": FileType.ZIP}
    config = TouchConfig(recursive=recursive)
    stats = _scanner(OkHandler, mapping, config).scan(scan_dir)
    assert stats.touched == 0
    assert stats.processed == 0
    assert stats.invalid_files == []
    assert real.stat().st_mtime == OLD + 10_000


@_SYMLINKS
def test_symlink_to_empty_zip_not_deleted(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    real = _mk(outside / "a.zip", b"")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    link = scan_dir / "link.zip"
    link.symlink_to(real)
    config = TouchConfig(delete_empty_files=True)
    _scanner(OkHandler, {}, config).scan(scan_dir)
    assert link.is_symlink()
    assert real.exists()


@_SYMLINKS
def test_symlink_scan_target_ignored(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    real = _mk(tmp_path / "a.zip")
    link = tmp_path / "link.zip"
    link.symlink_to(real)
    real_dir = tmp_path / "d"
    real_dir.mkdir()
    dir_link = tmp_path / "dlink"
    dir_link.symlink_to(real_dir, target_is_directory=True)
    scanner = _scanner(OkHandler, {"link.zip": FileType.ZIP, "a.zip": FileType.ZIP})
    with caplog.at_level(logging.WARNING):
        assert scanner.scan(link).processed == 0
        assert scanner.scan(dir_link).processed == 0
    assert caplog.text.count("symlink") >= 2
    assert real.stat().st_mtime == OLD + 10_000


@_SYMLINKS
def test_symlinked_directory_not_followed(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real = _mk(real_dir / "a.zip")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    (scan_dir / "linkdir").symlink_to(real_dir, target_is_directory=True)
    stats = _scanner(OkHandler, {"a.zip": FileType.ZIP}).scan(scan_dir)
    assert stats.processed == 0
    assert real.stat().st_mtime == OLD + 10_000


@_NEEDS_POSIX_USER
def test_unreadable_directory_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    locked = tmp_path / "locked"
    locked.mkdir()
    good = _mk(tmp_path / "b.zip")
    locked.chmod(0)
    try:
        with caplog.at_level(logging.WARNING):
            stats = _scanner(OkHandler, {"b.zip": FileType.ZIP}).scan(tmp_path)
    finally:
        locked.chmod(0o755)
    assert "Unable to read directory" in caplog.text
    assert good.stat().st_mtime == OLD
    assert stats.processed == 1
