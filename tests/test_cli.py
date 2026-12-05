"""Tests for the command-line interface."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from touch_archive import cli
from touch_archive.models import TouchConfig, TouchStats


def test_missing_path_returns_one(tmp_path: Path) -> None:
    assert cli.main([str(tmp_path / "nope")]) == 1


def test_help_exits_zero(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--help"])
    assert exc.value.code == 0
    assert "--delete-invalid" in capsys.readouterr().out


def test_logging_flag_creates_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "data"
    target.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    assert cli.main([str(target)]) == 0
    assert not (work / "file_errors.txt").exists()
    assert cli.main(["-l", str(target)]) == 0
    assert (work / "file_errors.txt").exists()
    cli.configure_logging()


def test_log_file_option(tmp_path: Path) -> None:
    log = tmp_path / "custom.log"
    assert cli.main(["--log-file", str(log), str(tmp_path)]) == 0
    assert log.exists()
    cli.configure_logging()


@pytest.mark.parametrize(
    ("flags", "field", "value"),
    [
        (["-n"], "dry_run", True),
        (["--delete-empty"], "delete_empty_files", True),
        (["--delete-invalid"], "delete_invalid_archives", True),
        (["--no-trash"], "use_trash", False),
        (["--no-rename-github"], "rename_github_archives", False),
        (["--no-recursive"], "recursive", False),
        (["--no-hachoir"], "use_hachoir_fallback", False),
        ([], "interactive", True),
    ],
)
def test_flags_map_to_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    flags: list[str],
    field: str,
    value: bool,
) -> None:
    seen: list[TouchConfig] = []

    class FakeScanner:
        def __init__(self, config: TouchConfig | None = None) -> None:
            assert config is not None
            seen.append(config)

        def scan(self, target: Path) -> TouchStats:
            return TouchStats()

    monkeypatch.setattr(cli, "Scanner", FakeScanner)
    assert cli.main([*flags, str(tmp_path)]) == 0
    assert getattr(seen[0], field) is value
    cli.configure_logging()


def test_summary_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([str(tmp_path)]) == 0
    assert "Archive Re-Touch complete: 0 processed" in capsys.readouterr().out
    cli.configure_logging(quiet=True)


def test_python_dash_m_help() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "touch_archive", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert "touch-archive" in result.stdout
