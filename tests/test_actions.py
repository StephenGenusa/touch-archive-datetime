"""Tests for file actions: touching, renaming and invalid-archive cleanup."""

from __future__ import annotations

import logging
import os
import time
from pathlib import Path

import pytest

from touch_archive.actions import (
    FileToucher,
    GithubArchiveRenamer,
    InvalidArchiveCleaner,
    query_yes_no,
)
from touch_archive.models import TouchConfig, TouchStats

OLD = 981173106.0


def _file(tmp_path: Path, name: str = "a.zip", mtime: float | None = None) -> Path:
    path = tmp_path / name
    path.write_bytes(b"x")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def test_touch_sets_mtime_and_counts(tmp_path: Path) -> None:
    path = _file(tmp_path)
    stats = TouchStats()
    assert FileToucher(TouchConfig(), stats).touch(path, OLD) is True
    assert path.stat().st_mtime == OLD
    assert stats.touched == 1


def test_touch_none_is_noop(tmp_path: Path) -> None:
    stats = TouchStats()
    assert FileToucher(TouchConfig(), stats).touch(_file(tmp_path), None) is False
    assert stats.touched == 0


def test_touch_within_tolerance_is_noop(tmp_path: Path) -> None:
    path = _file(tmp_path, mtime=OLD)
    stats = TouchStats()
    assert FileToucher(TouchConfig(), stats).touch(path, OLD + 0.5) is False
    assert stats.touched == 0
    assert path.stat().st_mtime == OLD


@pytest.mark.parametrize("ts", [1000.0, time.time() + 10_000_000])
def test_touch_out_of_range_counts_skipped(tmp_path: Path, ts: float) -> None:
    path = _file(tmp_path, mtime=OLD)
    stats = TouchStats()
    assert FileToucher(TouchConfig(), stats).touch(path, ts) is False
    assert stats.skipped == 1
    assert path.stat().st_mtime == OLD


def test_touch_dry_run_changes_nothing(tmp_path: Path) -> None:
    path = _file(tmp_path, mtime=OLD + 1000)
    stats = TouchStats()
    assert FileToucher(TouchConfig(dry_run=True), stats).touch(path, OLD) is True
    assert path.stat().st_mtime == OLD + 1000
    assert stats.touched == 1


def test_touch_missing_file_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    stats = TouchStats()
    with caplog.at_level(logging.WARNING):
        assert FileToucher(TouchConfig(), stats).touch(tmp_path / "no", OLD) is False
    assert "Failed to stat" in caplog.text


def _renamed(tmp_path: Path, name: str, config: TouchConfig) -> tuple[Path, TouchStats]:
    path = _file(tmp_path, name, mtime=OLD)
    stats = TouchStats()
    return GithubArchiveRenamer(config, stats).rename(path), stats


@pytest.mark.parametrize("suffix", ["-main.zip", "-master.zip"])
def test_rename_appends_date(tmp_path: Path, suffix: str) -> None:
    new, stats = _renamed(tmp_path, f"proj{suffix}", TouchConfig())
    stamp = time.strftime("%Y_%m_%d", time.localtime(OLD))
    assert new.name == f"proj{suffix[:-4]}_{stamp}.zip"
    assert new.exists()
    assert stats.renamed == 1


def test_rename_skips_when_date_present(tmp_path: Path) -> None:
    stamp = time.strftime("%Y_%m_%d", time.localtime(OLD))
    name = f"proj_{stamp}-main.zip"
    new, stats = _renamed(tmp_path, name, TouchConfig())
    assert new.name == name
    assert stats.renamed == 0


def test_rename_ignores_other_names(tmp_path: Path) -> None:
    new, stats = _renamed(tmp_path, "plain.zip", TouchConfig())
    assert new.name == "plain.zip"
    assert stats.renamed == 0


def test_rename_dry_run(tmp_path: Path) -> None:
    new, stats = _renamed(tmp_path, "p-main.zip", TouchConfig(dry_run=True))
    assert not new.exists()
    assert (tmp_path / "p-main.zip").exists()
    assert stats.renamed == 1


def test_rename_skips_existing_target(tmp_path: Path) -> None:
    stamp = time.strftime("%Y_%m_%d", time.localtime(OLD))
    (tmp_path / f"p-main_{stamp}.zip").write_bytes(b"y")
    new, stats = _renamed(tmp_path, "p-main.zip", TouchConfig())
    assert new.name == "p-main.zip"
    assert stats.renamed == 0


def test_cleaner_noop_without_flag(tmp_path: Path) -> None:
    path = _file(tmp_path)
    InvalidArchiveCleaner(TouchConfig(), confirm=lambda q, d: True).clean([path])
    assert path.exists()


def test_cleaner_declined_deletes_nothing(tmp_path: Path) -> None:
    path = _file(tmp_path)
    config = TouchConfig(delete_invalid_archives=True)
    InvalidArchiveCleaner(config, confirm=lambda q, d: False).clean([path])
    assert path.exists()


def test_cleaner_prompt_defaults(tmp_path: Path) -> None:
    path = _file(tmp_path)
    asked: list[tuple[str, str]] = []

    def confirm(question: str, default: str) -> bool:
        asked.append((question, default))
        return True

    config = TouchConfig(delete_invalid_archives=True)
    cleaner = InvalidArchiveCleaner(config, confirm=confirm)
    cleaner._load_trash = lambda: lambda p: None  # type: ignore[method-assign]
    cleaner.clean([path])
    assert [d for _q, d in asked] == ["no", "yes"]


def test_cleaner_trash_path(tmp_path: Path) -> None:
    path = _file(tmp_path)
    trashed: list[str] = []
    config = TouchConfig(delete_invalid_archives=True, interactive=False)
    cleaner = InvalidArchiveCleaner(config)
    cleaner._load_trash = lambda: trashed.append  # type: ignore[method-assign]
    cleaner.clean([path])
    assert trashed == [str(path)]
    assert path.exists()


def test_cleaner_confirmed_unlinks(tmp_path: Path) -> None:
    path = _file(tmp_path)
    config = TouchConfig(delete_invalid_archives=True, use_trash=False)
    InvalidArchiveCleaner(config, confirm=lambda q, d: True).clean([path])
    assert not path.exists()


def test_cleaner_non_interactive_unlinks(tmp_path: Path) -> None:
    path = _file(tmp_path)
    config = TouchConfig(
        delete_invalid_archives=True, use_trash=False, interactive=False
    )

    def refuse(question: str, default: str) -> bool:
        raise AssertionError("must not prompt")

    InvalidArchiveCleaner(config, confirm=refuse).clean([path])
    assert not path.exists()


def test_cleaner_dry_run_only_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    path = _file(tmp_path)
    config = TouchConfig(delete_invalid_archives=True, dry_run=True)
    with caplog.at_level(logging.INFO):
        InvalidArchiveCleaner(config, confirm=lambda q, d: True).clean([path])
    assert path.exists()
    assert "Invalid archive detected" in caplog.text


def test_query_yes_no(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = iter(["maybe", "y"])
    monkeypatch.setattr("builtins.input", lambda _prompt: next(answers))
    assert query_yes_no("ok?", default=None) is True
    monkeypatch.setattr("builtins.input", lambda _prompt: "")
    assert query_yes_no("ok?", default="no") is False
    assert query_yes_no("ok?", default="yes") is True
    with pytest.raises(ValueError):
        query_yes_no("ok?", default="bogus")


def test_query_yes_no_eof(monkeypatch: pytest.MonkeyPatch) -> None:
    def eof(_prompt: str) -> str:
        raise EOFError

    monkeypatch.setattr("builtins.input", eof)
    assert query_yes_no("ok?", default="yes") is True
    assert query_yes_no("ok?", default=None) is False


@pytest.mark.skipif(
    not hasattr(os, "symlink") or os.utime not in os.supports_follow_symlinks,
    reason="needs symlink-aware utime",
)
def test_touch_does_not_follow_symlink(tmp_path: Path) -> None:
    real = _file(tmp_path, "real.zip", mtime=OLD + 1000)
    link = tmp_path / "link.zip"
    link.symlink_to(real)
    stats = TouchStats()
    FileToucher(TouchConfig(), stats).touch(link, OLD)
    assert real.stat().st_mtime == OLD + 1000


def test_send2trash_import_is_static() -> None:
    """PyInstaller only bundles modules it sees in import statements."""
    import ast

    import send2trash

    import touch_archive.actions as actions

    tree = ast.parse(Path(actions.__file__).read_text(encoding="utf-8"))
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    }
    assert "send2trash" in imported
    assert "importlib" not in imported
    assert InvalidArchiveCleaner._load_trash() is send2trash.send2trash
